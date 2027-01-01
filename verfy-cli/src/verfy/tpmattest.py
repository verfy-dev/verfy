"""TPM remote attestation for the hardware key (0.72.0): show someone else that ``verfy hwkey``'s key is in a TPM.

A checkpoint signed by ``verfy hwkey`` shows it was signed by the key pinned for a computer; this shows that key was
made inside a real TPM and cannot leave it, to someone who does not trust that computer. The standard TCG way, in
four messages:

1. ``verfy hwkey attest``, on the computer: the TPM's endorsement key (EK) and its certificate, which the TPM's maker
   signed when it was made; a new attestation key (AK) made under the EK; and the TPM's signed statement, made with
   the AK, that the signing key is one of its own (TPM2_Certify). Freshness comes from step 2's challenge, which holds
   a new random secret each time: an old bundle replayed without the TPM cannot answer it.
2. ``verfy hwkey attest-check BUNDLE --ca MAKER_CA``, by the verifier: the EK certificate leads to the maker's CA
   (``openssl verify``) and holds the same key as the EK; the AK is a restricted signing key that cannot leave the TPM;
   the Certify statement is a genuine TPM structure signed by the AK and names the signing key; the signing
   key was made in the TPM (fixedTPM, fixedParent, sensitiveDataOrigin). Then a challenge only the TPM holding that EK
   can open, for that AK (TPM2_MakeCredential, done with no TPM by ``tpm2_makecredential -T none``).
3. ``verfy hwkey attest-answer CHALLENGE``, on the computer: the TPM opens it (TPM2_ActivateCredential).
4. ``verfy hwkey attest-check BUNDLE --answer ANSWER``: the secret is the one the verifier made. Only then is the
   signing key attested: in a TPM whose maker is the CA given.

What it needs: tpm2-tools on the computer; tpm2-tools and OpenSSL for the verifier. Which CA to trust (the TPM
maker's: Infineon, STMicro, Nuvoton, Intel, AMD...) is the verifier's choice; Verfy ships none. A TPM with no EK
certificate in its memory (some firmware TPMs keep it online) cannot be attested this way yet. Steps 1 and 3 must
happen in the same boot. Tested in CI against swtpm with an EK certificate from swtpm's own local CA.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import hwkey

FORMAT = "verfy.tpm-attestation/1"
TPM_GENERATED = 0xFF544347
ST_ATTEST_CERTIFY = 0x8017
ALG_RSA, ALG_ECC, ALG_NULL, ALG_SHA256 = 0x0001, 0x0023, 0x0010, 0x000B
FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN, RESTRICTED, SIGN = 0x2, 0x10, 0x20, 0x10000, 0x40000
EK_CERT_RSA = "0x01c00002"


class AttestError(RuntimeError):
    pass


# ---------------------------------------------------------------- TPM structures

class _Reader:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise AttestError("a TPM structure ends too soon")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def tpm2b(self) -> bytes:
        return self.take(self.u16())


def tpmt_public(blob: bytes) -> bytes:
    """The TPMT_PUBLIC inside a TPM2B_PUBLIC file (what ``tpm2_* -u`` writes), or the blob when it is one already."""
    if len(blob) >= 2 and struct.unpack(">H", blob[:2])[0] == len(blob) - 2:
        return blob[2:]
    return blob


def parse_public(blob: bytes) -> dict:
    t = tpmt_public(blob)
    r = _Reader(t)
    out: dict[str, Any] = {"type": r.u16(), "name_alg": r.u16(), "attributes": r.u32()}
    r.tpm2b()  # authPolicy
    sym = r.u16()
    if sym != ALG_NULL:
        r.u16()
        r.u16()
    if out["type"] == ALG_RSA:
        scheme = r.u16()
        if scheme != ALG_NULL:
            r.u16()
        out["bits"] = r.u16()
        out["exponent"] = r.u32() or 65537
        out["modulus"] = r.tpm2b()
    elif out["type"] == ALG_ECC:
        scheme = r.u16()
        if scheme != ALG_NULL:
            r.u16()
        out["curve"] = r.u16()
        kdf = r.u16()
        if kdf != ALG_NULL:
            r.u16()
        x, y = r.tpm2b(), r.tpm2b()
        out["point"] = b"\x04" + x.rjust(32, b"\0") + y.rjust(32, b"\0")
    else:
        raise AttestError(f"a key of type {out['type']:#06x}, which Verfy does not read")
    if r.i != len(t):
        raise AttestError("trailing bytes after a TPM public key")
    if out["name_alg"] != ALG_SHA256:
        raise AttestError("a TPM key named with a hash other than SHA-256")
    out["name"] = struct.pack(">H", ALG_SHA256) + hashlib.sha256(t).digest()
    return out


def parse_certify(attest: bytes) -> dict:
    """TPMS_ATTEST of TPM2_Certify (the bare structure, or inside a TPM2B)."""
    if len(attest) >= 6 and struct.unpack(">I", attest[2:6])[0] == TPM_GENERATED and struct.unpack(">H", attest[:2])[0] == len(attest) - 2:
        attest = attest[2:]
    r = _Reader(attest)
    if r.u32() != TPM_GENERATED:
        raise AttestError("the statement was not made by a TPM (its magic number is wrong)")
    if r.u16() != ST_ATTEST_CERTIFY:
        raise AttestError("the statement is not a TPM2_Certify")
    out = {"signer": r.tpm2b(), "extra": r.tpm2b()}
    out["clock"], out["resets"], out["restarts"], out["safe"] = r.u64(), r.u32(), r.u32(), r.take(1)[0]
    out["firmware"] = r.u64()
    out["name"], out["qualified_name"] = r.tpm2b(), r.tpm2b()
    if r.i != len(attest):
        raise AttestError("trailing bytes after the TPM's statement")
    return out


def _has(attrs: int, *bits: int) -> bool:
    return all(attrs & b for b in bits)


# ---------------------------------------------------------------- the computer's side

def _dir(home: Path) -> Path:
    return hwkey._dir(home) / "tpm" / "attest"


def _ek_session(work: Path) -> str:
    """A policy session that satisfies the EK's policy (PolicySecret on the endorsement hierarchy)."""
    s = work / "session.ctx"
    hwkey._run([hwkey._tool("tpm2_startauthsession"), "--policy-session", "-S", str(s)])
    hwkey._run([hwkey._tool("tpm2_policysecret"), "-S", str(s), "-c", "e"])
    return f"session:{s}"


def attest(home: Path) -> dict:
    key = hwkey.load_key(home)
    if key is None or key.get("kind") != "tpm":
        raise AttestError("no TPM key: verfy hwkey init --tpm")
    d = _dir(home)
    d.mkdir(parents=True, exist_ok=True)
    tpm_dir = Path(key["where"])
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        hwkey._tpm_flush()
        hwkey._tpm([hwkey._tool("tpm2_createek"), "-c", str(d / "ek.ctx"), "-G", "rsa", "-u", str(d / "ek.pub")])
        try:
            hwkey._run([hwkey._tool("tpm2_nvread"), EK_CERT_RSA, "-o", str(d / "ek.crt")])
            ek_cert = (d / "ek.crt").read_bytes()
        except hwkey.HwKeyError:
            ek_cert = b""
        finally:
            hwkey._tpm_flush()
        hwkey._tpm([hwkey._tool("tpm2_createak"), "-C", str(d / "ek.ctx"), "-c", str(d / "ak.ctx"), "-G", "ecc", "-g", "sha256",
                    "-s", "ecdsa", "-u", str(d / "ak.pub"), "-n", str(d / "ak.name"), "-r", str(d / "ak.priv")])
        key_ctx = hwkey._tpm_load(work, tpm_dir)
        hwkey._tpm([hwkey._tool("tpm2_certify"), "-c", str(key_ctx), "-C", str(d / "ak.ctx"), "-g", "sha256",
                    "-o", str(work / "attest"), "-s", str(work / "sig"), "-f", "plain"])
        bundle = {"format": FORMAT, "jwk": key["jwk"], "thumbprint": key["thumbprint"],
                  "ek_cert": base64.b64encode(ek_cert).decode("ascii") if ek_cert else None,
                  "ek_pub": base64.b64encode((d / "ek.pub").read_bytes()).decode("ascii"),
                  "ak_pub": base64.b64encode((d / "ak.pub").read_bytes()).decode("ascii"),
                  "key_pub": base64.b64encode((tpm_dir / "key.pub").read_bytes()).decode("ascii"),
                  "attest": base64.b64encode((work / "attest").read_bytes()).decode("ascii"),
                  "signature": base64.b64encode(hwkey.to_der((work / "sig").read_bytes())).decode("ascii")}
    return bundle


def answer(home: Path, challenge: dict) -> dict:
    d = _dir(home)
    if not (d / "ak.ctx").is_file():
        raise AttestError("no attestation started here: verfy hwkey attest first (in this boot)")
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        (work / "cred").write_bytes(base64.b64decode(challenge["credential"]))
        hwkey._tpm_flush()
        try:
            session = _ek_session(work)
            hwkey._run([hwkey._tool("tpm2_activatecredential"), "-c", str(d / "ak.ctx"), "-C", str(d / "ek.ctx"),
                        "-i", str(work / "cred"), "-o", str(work / "secret"), "-P", session])
            proof = hashlib.sha256((work / "secret").read_bytes()).hexdigest()
            (work / "secret").unlink()
        finally:
            hwkey._tpm_flush()
    # the secret's hash proves the TPM opened it as well as the secret would, and keeps the secret itself off the disk
    return {"format": FORMAT + "#answer", "sha256": proof}


# ---------------------------------------------------------------- the verifier's side

def _openssl() -> str:
    path = shutil.which("openssl")
    if not path:
        raise AttestError("OpenSSL is not installed; the EK certificate's chain is checked with it")
    return path


def _ek_cert_checks(cert_der: bytes, ca: Path, ek: dict) -> list[str]:
    problems = []
    with tempfile.TemporaryDirectory() as t:
        der, pem = Path(t) / "ek.der", Path(t) / "ek.pem"
        der.write_bytes(cert_der)
        conv = subprocess.run([_openssl(), "x509", "-inform", "DER", "-in", str(der), "-out", str(pem)], capture_output=True)  # noqa: S603
        if conv.returncode != 0:
            return ["the EK certificate is not a certificate OpenSSL can read"]
        # EK certificates mark their subject alternative name critical, which OpenSSL does not handle: ignored here only
        v = subprocess.run([_openssl(), "verify", "-ignore_critical", "-CAfile", str(ca), str(pem)], capture_output=True, text=True, errors="replace")  # noqa: S603
        if v.returncode != 0 or ": OK" not in v.stdout:
            problems.append("the EK certificate does not lead to the CA given: " + (v.stderr or v.stdout).strip().splitlines()[-1:][0]
                            if (v.stderr or v.stdout).strip() else "the EK certificate does not lead to the CA given")
        m = subprocess.run([_openssl(), "x509", "-in", str(pem), "-noout", "-modulus"], capture_output=True, text=True, errors="replace")  # noqa: S603
        mod = m.stdout.strip().split("=", 1)[-1].lower() if m.returncode == 0 else ""
        if not mod or mod.lstrip("0") != ek.get("modulus", b"").hex().lstrip("0"):
            problems.append("the EK certificate holds another key than the TPM's EK")
    return problems


def check_bundle(bundle: dict, ca: Path | None) -> dict:
    """Everything that can be checked before the challenge."""
    out: dict[str, Any] = {"ok": False, "problems": [], "steps": []}

    def step(name: str, ok: bool, why: str = "") -> None:
        out["steps"].append({"step": name, "ok": ok})
        if not ok:
            out["problems"].append(why or name)
    try:
        if bundle.get("format") != FORMAT:
            raise AttestError("not a Verfy TPM attestation")
        ek = parse_public(base64.b64decode(bundle["ek_pub"]))
        ak = parse_public(base64.b64decode(bundle["ak_pub"]))
        key = parse_public(base64.b64decode(bundle["key_pub"]))
        attest_b = base64.b64decode(bundle["attest"])
        cert = parse_certify(attest_b)
    except (AttestError, KeyError, ValueError, TypeError) as e:
        out["problems"].append(str(e))
        return out
    if not bundle.get("ek_cert"):
        step("the TPM's EK certificate", False, "this TPM has no EK certificate in its memory, so who made it cannot be checked")
    elif ca is None:
        step("the EK certificate leads to the TPM maker's CA", False, "no CA given (--ca): which TPM maker to trust is yours to say")
    else:
        probs = _ek_cert_checks(base64.b64decode(bundle["ek_cert"]), ca, ek)
        step("the EK certificate leads to the CA given and holds the EK", not probs, "; ".join(probs))
    step("the EK is an RSA storage key", ek["type"] == ALG_RSA and _has(ek["attributes"], FIXED_TPM, FIXED_PARENT, RESTRICTED))
    step("the AK is a restricted signing key that cannot leave the TPM",
         ak["type"] == ALG_ECC and _has(ak["attributes"], FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN, RESTRICTED, SIGN))
    ak_jwk = hwkey.point_to_jwk(ak["point"])
    step("the TPM's statement is signed by the AK", hwkey.verify(ak_jwk, attest_b, base64.b64decode(bundle["signature"])))
    step("the statement names the signing key", cert["name"] == key["name"])
    step("the signing key was made in the TPM and cannot leave it",
         key["type"] == ALG_ECC and _has(key["attributes"], FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN, SIGN))
    step("the signing key is the one in the checkpoints", hwkey.point_to_jwk(key["point"]) == bundle.get("jwk")
         and hwkey.thumbprint(bundle["jwk"]) == bundle.get("thumbprint"))
    out["ak_name"] = ak["name"].hex()
    out["thumbprint"] = bundle.get("thumbprint")
    out["firmware"] = cert["firmware"]
    out["ok"] = not out["problems"]
    return out


def challenge(bundle: dict) -> tuple[dict, bytes]:
    """(the challenge for the computer, the secret the verifier keeps): TPM2_MakeCredential to the EK, for the AK."""
    ak = parse_public(base64.b64decode(bundle["ak_pub"]))
    secret = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        (work / "ek.pub").write_bytes(base64.b64decode(bundle["ek_pub"]))
        try:
            # the secret goes in on stdin: it is never written to a file on the verifier's side
            hwkey._run([hwkey._tool("tpm2_makecredential"), "-T", "none", "-e", str(work / "ek.pub"), "-s", "-",
                        "-n", ak["name"].hex(), "-o", str(work / "cred")], input=secret)
        except hwkey.HwKeyError as e:
            raise AttestError(str(e)) from None
        cred = (work / "cred").read_bytes()
    return {"format": FORMAT + "#challenge", "ak_name": ak["name"].hex(), "credential": base64.b64encode(cred).decode("ascii")}, secret


def keep_secret(path: Path, secret: bytes) -> None:
    from .fileio import atomic_write
    atomic_write(path, json.dumps({"sha256": hashlib.sha256(secret).hexdigest()}), mode=0o600)


def check_answer(answer_doc: dict, secret_file: Path) -> bool:
    want = json.loads(secret_file.read_text("utf-8"))["sha256"]
    got = answer_doc.get("sha256") if isinstance(answer_doc, dict) else None
    if not isinstance(got, str):
        return False
    return secrets.compare_digest(got.lower(), want)
