"""Signing keys held in hardware, for the receipt ledger (0.70.0): ``verfy hwkey``.

Verfy's own receipt key is a file on this computer: whoever copies it can sign receipts as this computer. A key held
in hardware cannot be copied out. ``verfy hwkey`` makes (or uses) an ECDSA P-256 key in

- a **TPM 2.0** (``--tpm``), through ``tpm2-tools``: the key is created inside the TPM with ``fixedtpm`` and
  ``fixedparent``, so it can sign only on this TPM; what is kept on disk is the TPM's own encrypted blob of it.
- any **PKCS #11** token (``--pkcs11 MODULE``), through OpenSC's ``pkcs11-tool``: a YubiKey (its PIV applet with
  ``libykcs11`` or OpenSC), a smart card, a Nitrokey or an HSM. The token's PIN is asked by ``pkcs11-tool`` itself, or
  read from ``VERFY_PKCS11_PIN`` when set.

and signs **checkpoints**: a short statement naming the ledger's head (the hash of its newest receipt, which covers
every receipt before it), its sequence number and the time. One signature covers the whole ledger up to there, so the
hardware is used once a checkpoint, never on the path of a tool call (a TPM takes tens of milliseconds a signature).

``verfy hwkey verify FILE`` checks a checkpoint with no hardware and no dependency: the P-256 signature, the key it
was made with (pinned when the key was made), and that the head is a receipt of this ledger. With ``--rekor`` the
checkpoint is also written to Sigstore's public transparency log (rekor.py), which an outside party runs: from then
on nobody, this computer included, can say the ledger head was different at that time.

Not here: proving to someone else that the key is in a TPM (that needs the TPM's endorsement certificate chain and a
remote attestation protocol), Apple's Secure Enclave (it needs a signed app with Apple's entitlement), and Windows'
TPM through its own key storage provider (the TPM of the computer this was built on reported "not ready", and a
signing path never run against real hardware is not shipped). On Windows a YubiKey works through PKCS #11.
Tested in CI against swtpm (a TPM 2.0 that runs in software, built from the TCG reference) and SoftHSM2.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

STATEMENT = "verfy.hw-checkpoint/1"
KINDS = ("tpm", "pkcs11")
P256_OID = bytes.fromhex("06082a8648ce3d030107")
SPKI_P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
TPM_ATTRS = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign"


class HwKeyError(RuntimeError):
    pass


def _dir(home: Path) -> Path:
    return home / "hwkey"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------- keys and signatures as bytes

def point_to_jwk(der_or_point: bytes) -> dict:
    """A P-256 public key from a SubjectPublicKeyInfo (DER), a DER OCTET STRING holding the point, or the bare
    uncompressed point (04 || x || y)."""
    b = bytes(der_or_point)
    if len(b) < 65 or b[-65] != 0x04:
        raise HwKeyError("not an uncompressed P-256 public key")
    if len(b) > 67 and P256_OID not in b:
        raise HwKeyError("the public key is not on the P-256 curve")
    pt = b[-65:]
    return {"kty": "EC", "crv": "P-256", "x": _b64u(pt[1:33]), "y": _b64u(pt[33:])}


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwk_to_der(jwk: dict) -> bytes:
    return SPKI_P256 + b"\x04" + _unb64u(jwk["x"]) + _unb64u(jwk["y"])


def jwk_to_pem(jwk: dict) -> str:
    b = base64.b64encode(jwk_to_der(jwk)).decode("ascii")
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n-----END PUBLIC KEY-----\n"


def pem_to_der(text: str) -> bytes:
    return base64.b64decode("".join(line for line in text.strip().splitlines() if not line.startswith("-----")))


def thumbprint(jwk: dict) -> str:
    """RFC 7638: the SHA-256 of the key's required members, as base64url."""
    return _b64u(hashlib.sha256(canonical({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]})).digest())


def _der_int(n: int) -> bytes:
    b = n.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def raw_to_der(sig: bytes) -> bytes:
    """r || s (64 bytes) as an ASN.1 DER ECDSA signature."""
    if len(sig) != 64:
        raise HwKeyError("not a 64-byte P-256 signature")
    body = _der_int(int.from_bytes(sig[:32], "big")) + _der_int(int.from_bytes(sig[32:], "big"))
    return b"\x30" + bytes([len(body)]) + body


def to_der(sig: bytes) -> bytes:
    """A signature as DER, whether a tool wrote DER or r || s."""
    from .passkeys import ProofError, _der_ints
    if sig[:1] == b"\x30":
        try:
            _der_ints(sig)
            return sig
        except ProofError:
            pass
    return raw_to_der(sig)


def verify(jwk: dict, msg: bytes, sig_der: bytes) -> bool:
    from .passkeys import verify_es256
    return verify_es256(jwk, msg, sig_der)


# ---------------------------------------------------------------- the tools

def _tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        hint = {"tpm2_create": "tpm2-tools (apt install tpm2-tools; dnf install tpm2-tools)",
                "pkcs11-tool": "OpenSC (apt install opensc; brew install opensc; or the OpenSC installer on Windows)"}
        raise HwKeyError(f"{name} is not installed; install {hint.get('tpm2_create' if name.startswith('tpm2_') else name, name)}")
    return path


def _run(argv: list[str], timeout: float = 60, input: bytes | None = None) -> subprocess.CompletedProcess:  # noqa: A002
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, input=input)  # noqa: S603 - fixed tools, no shell
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HwKeyError(f"{Path(argv[0]).name} did not run: {e}") from e
    if r.returncode != 0:
        tail = (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip().splitlines()[-3:]
        # never print a PIN that was on the command line
        shown = [("***" if i > 0 and argv[i - 1] == "--pin" else a) for i, a in enumerate(argv)]
        raise HwKeyError(f"{Path(shown[0]).name} failed: {' | '.join(tail) or 'exit ' + str(r.returncode)}")
    return r


# TPM 2.0 ------------------------------------------------------------

def _tpm_flush() -> None:
    """Without a resource manager (tpm2-abrmd, the kernel's /dev/tpmrm0) each tool leaves what it loaded in the TPM,
    which holds only a few objects at a time: flush them after each step. What the next step needs it loads again from
    its saved context file."""
    for kind in ("-t", "-l"):
        try:
            _run([_tool("tpm2_flushcontext"), kind], timeout=20)
        except HwKeyError:
            pass


def _tpm(argv: list[str]) -> None:
    try:
        _run(argv)
    finally:
        _tpm_flush()


def _tpm_load(work: Path, d: Path) -> Path:
    primary, key = work / "primary.ctx", work / "key.ctx"
    _tpm([_tool("tpm2_createprimary"), "-C", "o", "-g", "sha256", "-G", "ecc", "-c", str(primary)])
    if not (d / "key.pub").is_file():
        _tpm([_tool("tpm2_create"), "-C", str(primary), "-G", "ecc256:ecdsa-sha256", "-a", TPM_ATTRS,
              "-u", str(d / "key.pub"), "-r", str(d / "key.priv")])
    _tpm([_tool("tpm2_load"), "-C", str(primary), "-u", str(d / "key.pub"), "-r", str(d / "key.priv"), "-c", str(key)])
    return key


def tpm_init(home: Path) -> dict:
    d = _dir(home) / "tpm"
    d.mkdir(parents=True, exist_ok=True)
    for f in ("key.pub", "key.priv"):
        (d / f).unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        _tpm_flush()
        key = _tpm_load(work, d)
        _tpm([_tool("tpm2_readpublic"), "-c", str(key), "-f", "der", "-o", str(work / "key.der")])
        jwk = point_to_jwk((work / "key.der").read_bytes())
    return _save_key(home, {"kind": "tpm", "attributes": TPM_ATTRS, "where": str(d)}, jwk)


def _tpm_sign(home: Path, key: dict, msg: bytes) -> bytes:
    d = Path(key["where"])
    if not (d / "key.pub").is_file():
        raise HwKeyError(f"the TPM key's blobs are not in {d}")
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        (work / "msg").write_bytes(msg)
        _tpm_flush()
        ctx = _tpm_load(work, d)
        _tpm([_tool("tpm2_sign"), "-c", str(ctx), "-g", "sha256", "-s", "ecdsa", "-f", "plain", "-o", str(work / "sig"), str(work / "msg")])
        return to_der((work / "sig").read_bytes())


# PKCS #11 -----------------------------------------------------------

def _p11_base(key: dict) -> list[str]:
    argv = [_tool("pkcs11-tool"), "--module", key["module"]]
    if key.get("token"):
        argv += ["--token-label", key["token"]]
    return argv


def _p11_login(argv: list[str]) -> list[str]:
    pin = os.environ.get("VERFY_PKCS11_PIN")
    return argv + ["--login"] + (["--pin", pin] if pin else [])


def pkcs11_init(home: Path, module: str, key_id: str = "5646", label: str = "verfy", token: str | None = None,
                existing: bool = False) -> dict:
    if not Path(module).is_file():
        raise HwKeyError(f"no PKCS #11 module at {module} (a YubiKey: libykcs11 from Yubico or opensc-pkcs11 from OpenSC)")
    if not all(c in "0123456789abcdefABCDEF" for c in key_id) or len(key_id) % 2:
        raise HwKeyError("--id is the key's id in hex, an even number of digits (the YubiKey PIV slot 9c is 02)")
    key = {"kind": "pkcs11", "module": str(Path(module).resolve()), "id": key_id.lower(), "label": label, "token": token}
    if not existing:
        _run(_p11_login(_p11_base(key)) + ["--keypairgen", "--key-type", "EC:prime256v1", "--id", key["id"], "--label", label], timeout=120)
    with tempfile.TemporaryDirectory() as t:
        out = Path(t) / "pub.der"
        _run(_p11_base(key) + ["--read-object", "--type", "pubkey", "--id", key["id"], "-o", str(out)])
        jwk = point_to_jwk(out.read_bytes())
    return _save_key(home, key, jwk)


def _p11_sign(key: dict, msg: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        # the token signs the SHA-256 digest (CKM_ECDSA), which every token that holds a P-256 key can do
        (work / "digest").write_bytes(hashlib.sha256(msg).digest())
        _run(_p11_login(_p11_base(key)) + ["--sign", "--id", key["id"], "--mechanism", "ECDSA", "--signature-format", "openssl",
                                           "-i", str(work / "digest"), "-o", str(work / "sig")], timeout=120)
        return to_der((work / "sig").read_bytes())


# ---------------------------------------------------------------- the key Verfy uses, and checkpoints

def _save_key(home: Path, key: dict, jwk: dict) -> dict:
    key = {**key, "jwk": jwk, "thumbprint": thumbprint(jwk), "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    from .fileio import atomic_write
    _dir(home).mkdir(parents=True, exist_ok=True)
    atomic_write(_dir(home) / "key.json", json.dumps(key, indent=2))
    (_dir(home) / "key.pem").write_text(jwk_to_pem(jwk), "utf-8")
    return key


def load_key(home: Path) -> dict | None:
    try:
        key = json.loads((_dir(home) / "key.json").read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return key if isinstance(key, dict) and key.get("kind") in KINDS and isinstance(key.get("jwk"), dict) else None


def sign_bytes(home: Path, key: dict, msg: bytes) -> bytes:
    if key["kind"] == "tpm":
        return _tpm_sign(home, key, msg)
    return _p11_sign(key, msg)


def checkpoint(home: Path, receipts: list[dict], key: dict | None = None, signer=None) -> dict:
    """Sign the ledger's head with the hardware key; the checkpoint, also saved under ~/.verfy/hwkey/checkpoints.
    ``signer`` (msg -> DER signature) stands in for the hardware in tests."""
    from .receipts import receipt_hash
    key = key or load_key(home)
    if key is None:
        raise HwKeyError("no hardware key yet: verfy hwkey init --tpm, or verfy hwkey init --pkcs11 MODULE")
    if not receipts:
        raise HwKeyError("the ledger is empty; nothing to sign yet")
    last = receipts[-1]
    statement = {"type": STATEMENT, "head": receipt_hash(last), "seq": last.get("seq"), "receipts": len(receipts),
                 "key": key["thumbprint"], "key_kind": key["kind"], "signed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    msg = canonical(statement)
    sig = signer(msg) if signer else sign_bytes(home, key, msg)
    if not verify(key["jwk"], msg, sig):
        raise HwKeyError("the hardware's signature does not check against its own public key")
    doc = {"statement": statement, "signature": base64.b64encode(sig).decode("ascii"), "jwk": key["jwk"]}
    d = _dir(home) / "checkpoints"
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{int(last.get('seq') or 0):010d}-{statement['head'].split(':')[-1][:12]}.json"  # no ':' (Windows)
    path.write_text(json.dumps(doc, indent=2), "utf-8")
    doc["_path"] = str(path)
    return doc


def check(doc: dict, receipts: list[dict] | None = None, pinned: dict | None = None) -> dict:
    """What a checkpoint shows, checked with no hardware: ``ok`` only when the signature is good, the key is the one
    named (and the pinned one, when given), and (with ``receipts``) the head is a receipt of that ledger."""
    from .receipts import receipt_hash
    out: dict[str, Any] = {"ok": False, "signature": False, "key": False, "in_ledger": None, "problems": []}
    try:
        st, jwk, sig = doc["statement"], doc["jwk"], base64.b64decode(doc["signature"])
    except (KeyError, TypeError, ValueError):
        out["problems"].append("not a Verfy hardware checkpoint")
        return out
    out["statement"] = st
    if st.get("type") != STATEMENT:
        out["problems"].append(f"the statement type is {st.get('type')!r}, not {STATEMENT}")
    out["signature"] = verify(jwk, canonical(st), sig)
    if not out["signature"]:
        out["problems"].append("the signature does not check")
    out["key"] = thumbprint(jwk) == st.get("key") and (pinned is None or thumbprint(pinned) == st.get("key"))
    if not out["key"]:
        out["problems"].append("signed by a key other than the one pinned for this computer" if pinned else "the key does not match the statement")
    if receipts is not None:
        seq = st.get("seq")
        match = [r for r in receipts if r.get("seq") == seq]
        out["in_ledger"] = bool(match) and receipt_hash(match[0]) == st.get("head")
        if not out["in_ledger"]:
            out["problems"].append(f"receipt #{seq} of this ledger does not have that hash (the ledger was changed, or it is another one)")
    out["ok"] = not out["problems"]
    return out


def checkpoints(home: Path) -> list[Path]:
    d = _dir(home) / "checkpoints"
    return sorted(d.glob("*.json")) if d.is_dir() else []


# ---------------------------------------------------------------- 0.71.0: a self-test on real hardware

def _info(kind: str, module: str | None) -> str:
    try:
        if kind == "tpm":
            out = _run([_tool("tpm2_getcap"), "properties-fixed"], timeout=20).stdout.decode("utf-8", "replace")
            vals = {}
            for name, label in (("TPM2_PT_MANUFACTURER", "manufacturer"), ("TPM2_PT_FIRMWARE_VERSION_1", "firmware"), ("TPM2_PT_REVISION", "revision")):
                i = out.find(name)
                if i >= 0:
                    seg = out[i:i + 200]
                    m = __import__("re").search(r"(?:value|raw):\s*(\S+)", seg)
                    vals[label] = m.group(1).strip('"') if m else "?"
            return ", ".join(f"{k} {v}" for k, v in vals.items())
        out = _run([_tool("pkcs11-tool"), "--module", str(module), "-L"], timeout=20).stdout.decode("utf-8", "replace")
        keep = [ln.strip() for ln in out.splitlines() if ln.strip().startswith(("token label", "token manufacturer", "token model"))]
        return "; ".join(keep[:3])
    except HwKeyError as e:
        return f"unknown ({e})"


def selftest(kind: str, module: str | None = None, key_id: str | None = None, token: str | None = None, rounds: int = 3) -> dict:
    """Check that this hardware works with Verfy, without touching the key Verfy uses: on a TPM a new key is made in a
    temporary folder; on a PKCS #11 token an existing key (``key_id``) is only used, never made, so a YubiKey slot is
    not overwritten. A report (``verfy.hw-selftest/1``) to keep or share: what was found, each step, the time a
    signature takes."""
    import platform
    import sys
    from . import __version__
    report: dict[str, Any] = {"format": "verfy.hw-selftest/1", "verfy": __version__, "system": f"{sys.platform} {platform.machine()}",
                              "kind": kind, "device": "", "steps": [], "ok": False}

    def step(name: str, ok: bool, detail: str = "") -> bool:
        report["steps"].append({"step": name, "ok": bool(ok), "detail": detail})
        return ok
    with tempfile.TemporaryDirectory() as t:
        home = Path(t)
        try:
            report["device"] = _info(kind, module)
            if kind == "tpm":
                key = tpm_init(home)
                step("make a P-256 key inside the TPM (fixedtpm, fixedparent)", True, key["thumbprint"])
            else:
                if not key_id:
                    raise HwKeyError("give the id of a P-256 key already on the token (--id); the self-test never makes one")
                key = pkcs11_init(home, str(module), key_id, token=token, existing=True)
                step(f"read the public key of the token's key {key_id}", True, key["thumbprint"])
            receipts, prev = [], "sha256:" + "0" * 64
            for i in range(1, rounds + 1):
                r = {"seq": i, "tool": "selftest", "verdict": "allow", "issued_at": f"2000-01-01T00:00:0{i}Z", "prev": prev}
                receipts.append(r)
                from .receipts import receipt_hash
                prev = receipt_hash(r)
            times, docs = [], []
            for n in range(1, rounds + 1):
                started = time.perf_counter()
                doc = checkpoint(home, receipts[:n], key)
                times.append((time.perf_counter() - started) * 1000)
                doc.pop("_path", None)
                docs.append(doc)
            report["sign_ms"] = round(sorted(times)[len(times) // 2], 1)
            step(f"sign {rounds} checkpoints in the hardware", True, f"median {report['sign_ms']} ms")
            step("each signature checks with no hardware", all(check(d, receipts, key["jwk"])["ok"] for d in docs))
            changed = receipts[:-1] + [{**receipts[-1], "verdict": "deny"}]
            step("a changed ledger is caught", not check(docs[-1], changed, key["jwk"])["ok"])
            other = dict(key["jwk"], x=docs[0]["jwk"]["y"])
            step("another key is refused", not check(docs[-1], receipts, other)["ok"])
            sigs = {d["signature"] for d in docs}
            step("every signature is new (ECDSA with fresh randomness)", len(sigs) == len(docs))
        except HwKeyError as e:
            step("hardware", False, str(e))
    report["ok"] = bool(report["steps"]) and all(s["ok"] for s in report["steps"])
    return report
