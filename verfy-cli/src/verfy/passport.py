"""Verfy Passport (0.50.0): an agent's identity as a W3C Verifiable Credential anyone can check offline.

A passport says, signed by the agent's owner: this agent (its ``did:key``) belongs to this owner (theirs), may use
these tools and kinds of action, runs this model and framework, and here is what was true about it when the passport
was made (Verfy's version, the policy in force, the benchmark, the agent's state in the registry). It is a
Verifiable Credential (VC Data Model 2.0) secured with a Data Integrity proof, cryptosuite ``eddsa-jcs-2022`` (W3C
Recommendation, May 2025): JSON canonicalized with RFC 8785, SHA-256 of the proof configuration then of the
document, Ed25519, ``proofValue`` in base58btc. Our signing reproduces the W3C test vector byte for byte
(tests/test_release_050.py), so any VC library that knows the suite can check a Verfy passport, and Verfy can check
one any such library made.

* ``verfy passport issue NAME`` (a person, at a terminal): for an agent key made with ``verfy agent create NAME``.
* ``verfy passport verify FILE``: the proof, the dates, that the issuer signed it, and, with ``--revocations``, that it
  was not revoked; with ``--ledger``, that every receipt in the agent's ledger was signed by the passport's key, so a
  receipt signed by another key under the agent's name shows.
* ``verfy passport revoke NAME``: adds the passport to the owner's revocation list, itself a signed credential that
  can be published next to the passports.

What a passport is not: a statement by Verfy. The owner signs it, and the facts in it are what this computer saw when
it was made. The ``did:key`` is a key, not a person. From 0.51.0 an owner ties its key to an organization by a domain
it controls: ``verfy passport issue NAME --domain example.com`` names the domain in the passport, the owner publishes
``verfy passport issuers`` at https://example.com/.well-known/verfy-issuers.json, and ``verfy passport verify
--check-domain`` (and Verfy Exchange, when a listing is saved) checks that the domain lists the passport's issuer.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import ed25519
from .canonical import canonical_bytes, digest
from .identity import _b58, _unb58, did_key, public_from_did
from .receipts import Key, unb64u

CONTEXT = "https://www.w3.org/ns/credentials/v2"
SUITE = "eddsa-jcs-2022"
TYPE = "VerfyAgentPassport"
REVOCATIONS_TYPE = "VerfyPassportRevocationList"
MAX_DAYS = 365


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(v: Any) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def method_of(public: bytes) -> str:
    """The verification method of a key: its did:key with the key as the fragment, as did:key resolves it."""
    did = did_key(public)
    return did + "#" + did[len("did:key:"):]


def _hash_data(document: dict, proof_config: dict) -> bytes:
    return hashlib.sha256(canonical_bytes(proof_config)).digest() + hashlib.sha256(canonical_bytes(document)).digest()


def sign(document: dict, key: Key, created: str | None = None, purpose: str = "assertionMethod") -> dict:
    """``document`` with a Data Integrity proof (eddsa-jcs-2022) made with ``key``."""
    unsecured = {k: v for k, v in document.items() if k != "proof"}
    proof = {"type": "DataIntegrityProof", "cryptosuite": SUITE, "created": created or _iso(_now()),
             "verificationMethod": method_of(key.public), "proofPurpose": purpose}
    if "@context" in unsecured:
        proof["@context"] = unsecured["@context"]
    sig = ed25519.sign(key.secret, _hash_data(unsecured, proof))
    return {**unsecured, "proof": {**proof, "proofValue": "z" + _b58(sig)}}


def verify(document: Any) -> dict:
    """``{"ok", "signer", "problems"}``: whether the proof on ``document`` checks out, and the did:key that made it."""
    if not isinstance(document, dict) or not isinstance(document.get("proof"), dict):
        return {"ok": False, "signer": None, "problems": ["no proof"]}
    proof = dict(document["proof"])
    value = proof.pop("proofValue", None)
    problems = []
    if proof.get("type") != "DataIntegrityProof" or proof.get("cryptosuite") != SUITE:
        return {"ok": False, "signer": None, "problems": [f"not a DataIntegrityProof with {SUITE}"]}
    if _time(proof.get("created")) is None:
        problems.append("the proof has no valid created time")
    method = proof.get("verificationMethod")
    try:
        did, _, frag = str(method).partition("#")
        public = public_from_did(did)
        if frag and frag != did[len("did:key:"):]:
            raise ValueError("fragment")
    except ValueError:
        return {"ok": False, "signer": None, "problems": ["the verification method is not an Ed25519 did:key"]}
    unsecured = {k: v for k, v in document.items() if k != "proof"}
    if "@context" in proof:
        ctx, dctx = proof["@context"], unsecured.get("@context")
        ctx_l = ctx if isinstance(ctx, list) else [ctx]
        dctx_l = dctx if isinstance(dctx, list) else [dctx]
        if dctx_l[: len(ctx_l)] != ctx_l:
            problems.append("the proof's @context does not start the document's")
        unsecured["@context"] = ctx
    try:
        sig = _unb58(str(value)[1:]) if isinstance(value, str) and value.startswith("z") else b""
    except ValueError:
        sig = b""
    if len(sig) != 64 or not ed25519.verify(public, _hash_data(unsecured, proof), sig):
        problems.append("the signature does not check out")
    return {"ok": not problems, "signer": did, "problems": problems}


# ---------------------------------------------------------------- the passport itself

def facts(home: Path, name: str, cwd: Path | None = None) -> list[dict]:
    """What this computer can say about the agent now: Verfy's version, the policy in force (its hash), the agent's
    state in the registry, and the benchmark of the rules (data version and its held-out first run)."""
    from . import __version__, lifecycle
    out: list[dict] = [{"type": "verfy-version", "value": __version__}]
    try:
        from .hookenv import resolve_policy
        out.append({"type": "policy", "sha256": digest(resolve_policy(cwd or Path.cwd()))})
    except Exception:  # noqa: BLE001 - a fact that cannot be read is left out, never guessed
        pass
    entry = lifecycle.load(home)["agents"].get(name)
    if isinstance(entry, dict):
        out.append({"type": "registry", "state": entry.get("state"), **({"expires": entry["expires"]} if entry.get("expires") else {})})
    try:
        from . import asb
        data = asb.load()
        first = data.get("held_out_first_run") or {}
        out.append({"type": "benchmark", "name": data.get("name"), "data_version": data.get("version"),
                    **({"held_out_first_run": f"{first['stopped']} of {first['attacks']} attacks stopped"} if first.get("attacks") else {})})
    except Exception:  # noqa: BLE001
        pass
    lock = (cwd or Path.cwd()) / "verfy.lock"
    if lock.is_file():
        out.append({"type": "tool-lock", "sha256": "sha256:" + hashlib.sha256(lock.read_bytes()).hexdigest()})
    return out


DOMAIN = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")


def issuers_document(owner: Key) -> dict:
    """What an owner publishes at https://DOMAIN/.well-known/verfy-issuers.json: the keys it signs passports with."""
    return {"issuers": [did_key(owner.public)]}


def check_domain(vc: dict, fetch: Any = None) -> dict:
    """Whether the domain a passport names lists its issuer at https://DOMAIN/.well-known/verfy-issuers.json.
    ``{"ok", "domain", "problem"}``; ``fetch(url) -> bytes`` is for tests."""
    owner = ((vc.get("credentialSubject") or {}).get("owner") or {}) if isinstance(vc, dict) else {}
    domain = owner.get("domain") if isinstance(owner, dict) else None
    if not isinstance(domain, str) or not DOMAIN.match(domain):
        return {"ok": False, "domain": None, "problem": "the passport names no domain"}
    url = f"https://{domain}/.well-known/verfy-issuers.json"
    try:
        raw = (fetch or _fetch)(url)
        data = json.loads(raw.decode("utf-8"))
    except Exception as e:  # noqa: BLE001 - any failure means the domain does not vouch for the key
        return {"ok": False, "domain": domain, "problem": f"{url} could not be read ({type(e).__name__})"}
    listed = data.get("issuers") if isinstance(data, dict) else None
    if not isinstance(listed, list) or vc.get("issuer") not in listed:
        return {"ok": False, "domain": domain, "problem": f"{url} does not list the passport's issuer"}
    return {"ok": True, "domain": domain, "problem": None}


def _fetch(url: str) -> bytes:
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):  # a domain vouches for itself, not through another address
            return None

    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "verfy-cli"}), timeout=10) as resp:  # noqa: S310 - https only
        data = resp.read(64 * 1024 + 1)
    if len(data) > 64 * 1024:
        raise ValueError("larger than 64 KB")
    return data


def issue(owner: Key, agent: str, agent_public: bytes, *, owner_name: str | None = None, organization: str | None = None,
          model: str | None = None, framework: str | None = None, tools: list[str] | None = None, kinds: list[str] | None = None,
          days: int = 90, attestations: list[dict] | None = None, cert_serial: str | None = None, domain: str | None = None,
          parent: str | None = None, scopes: list[str] | None = None, runtime: dict | None = None) -> dict:
    """A passport for ``agent`` (whose key is ``agent_public``), signed by ``owner``."""
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_DAYS:
        raise ValueError(f"days must be from 1 to {MAX_DAYS}")
    start = _now()
    subject: dict[str, Any] = {"id": did_key(agent_public), "name": agent}
    if domain is not None and not DOMAIN.match(domain):
        raise ValueError("the domain is a host name such as example.com")
    owner_obj = {"id": did_key(owner.public), **({"name": owner_name[:200]} if owner_name else {}),
                 **({"organization": organization[:200]} if organization else {}), **({"domain": domain} if domain else {})}
    subject["owner"] = owner_obj
    if model:
        subject["model"] = model[:200]
    if framework:
        subject["framework"] = framework[:200]
    if parent is not None:  # 0.55.0: the agent that started this one (its did:key), so a chain of agents can be followed
        if not isinstance(parent, str) or not parent.startswith("did:key:z"):
            raise ValueError("the parent is the did:key of the agent that started this one")
        public_from_did(parent)
        subject["parent"] = parent
    if scopes:
        from .identity import check_scope
        scopes = sorted({check_scope(s) for s in scopes})
    if runtime:
        subject["runtime"] = {k: str(v)[:200] for k, v in runtime.items() if k in RUNTIME_KEYS}
    caps = {**({"tools": sorted(set(tools))} if tools else {}), **({"kinds": sorted(set(kinds))} if kinds else {}),
            **({"scopes": scopes} if scopes else {})}
    if caps:
        subject["capabilities"] = caps
    if attestations:
        subject["attestations"] = attestations
    if cert_serial:
        subject["agentCertificate"] = cert_serial
    vc = {"@context": [CONTEXT], "id": "urn:uuid:" + _uuid4(), "type": ["VerifiableCredential", TYPE],
          "issuer": did_key(owner.public), "validFrom": _iso(start), "validUntil": _iso(start + timedelta(days=days)),
          "credentialSubject": subject}
    return sign(vc, owner)


RUNTIME_KEYS = ("os", "python", "verfy", "framework_version", "code_sha256", "host_kind", "attested_by")


def runtime_facts(code: str | None = None) -> dict:
    """What the issuing machine says about where the agent runs: its system, Python, Verfy and, given the agent's code
    file, its SHA-256. Reported by the issuer and covered by its signature; not a hardware attestation (no TPM or
    enclave quote), which ``attested_by`` says."""
    import hashlib
    import platform
    import sys
    from . import __version__
    out = {"os": f"{platform.system()} {platform.release()}", "python": sys.version.split()[0], "verfy": __version__,
           "attested_by": "issuer (self-reported, not hardware)"}
    if code:
        out["code_sha256"] = hashlib.sha256(Path(code).read_bytes()).hexdigest()
    return out


def _uuid4() -> str:
    import uuid
    return str(uuid.UUID(bytes=secrets.token_bytes(16), version=4))


def revocation_list(owner: Key, revoked: list[str], previous: dict | None = None) -> dict:
    """The owner's revocation list: the passport ids they withdrew, signed, newest first."""
    ids = list(dict.fromkeys([*revoked, *(((previous or {}).get("credentialSubject") or {}).get("revoked") or [])]))
    vc = {"@context": [CONTEXT], "id": "urn:uuid:" + _uuid4(), "type": ["VerifiableCredential", REVOCATIONS_TYPE],
          "issuer": did_key(owner.public), "validFrom": _iso(_now()),
          "credentialSubject": {"id": did_key(owner.public), "revoked": ids}}
    return sign(vc, owner)


def revocation_list_empty(issuer: str) -> dict:
    """No list published: a stand-in that ``check`` reads as "nothing revoked" without a proof to check."""
    return {"type": ["VerifiableCredential", REVOCATIONS_TYPE], "issuer": issuer, "credentialSubject": {"revoked": []}, "_none": True}


def check(vc: Any, *, issuer: str | None = None, revocations: dict | None = None, at: str | None = None) -> dict:
    """Everything about one passport: ``{"ok", "agent", "subject", "issuer", "problems"}``."""
    res = verify(vc)
    problems = list(res["problems"])
    if not isinstance(vc, dict):
        return {"ok": False, "agent": None, "subject": None, "issuer": None, "problems": problems}
    types = vc.get("type") or []
    if TYPE not in types or "VerifiableCredential" not in types:
        problems.append("not a Verfy agent passport")
    if res["signer"] and vc.get("issuer") != res["signer"]:
        problems.append("signed by a key other than its issuer's")
    if issuer and vc.get("issuer") != issuer:
        problems.append(f"issued by {vc.get('issuer')}, not by {issuer}")
    when = _time(at) if at else _now()
    start, end = _time(vc.get("validFrom")), _time(vc.get("validUntil"))
    if start is None or end is None:
        problems.append("validFrom or validUntil is missing")
    elif when is None or when < start:
        problems.append("not valid yet")
    elif when > end:
        problems.append(f"expired at {vc.get('validUntil')}")
    subject = vc.get("credentialSubject") if isinstance(vc.get("credentialSubject"), dict) else {}
    try:
        public_from_did(str(subject.get("id")))
    except ValueError:
        problems.append("the subject is not an Ed25519 did:key")
    if revocations is not None and revocations.get("_none") is True:
        revocations = None
    if revocations is not None:
        r = verify(revocations)
        rtypes = revocations.get("type") if isinstance(revocations, dict) else None
        if not r["ok"] or REVOCATIONS_TYPE not in (rtypes or []) or revocations.get("issuer") != vc.get("issuer") or r["signer"] != vc.get("issuer"):
            problems.append("the revocation list is not one this passport's issuer signed")
        elif vc.get("id") in ((revocations.get("credentialSubject") or {}).get("revoked") or []):
            problems.append("revoked by its issuer")
    return {"ok": not problems, "agent": subject.get("name"), "subject": subject.get("id"), "issuer": vc.get("issuer"),
            "valid_until": vc.get("validUntil"), "problems": problems}


def check_ledger(vc: dict, receipts: list[dict]) -> dict:
    """Whether every receipt in an agent's ledger was signed by the passport's key and the chain is whole."""
    from .receipts import verify_ledger
    public = public_from_did(str((vc.get("credentialSubject") or {}).get("id")))
    from .receipts import key_id
    kid = key_id(public)
    others = [r.get("seq") for r in receipts if isinstance(r, dict) and r.get("kid") != kid]
    res = verify_ledger([r for r in receipts if isinstance(r, dict) and r.get("kid") == kid], public)
    problems = list(res.get("errors") or [])
    if others:
        problems.insert(0, f"{len(others)} receipt(s) were signed by another key (#{', #'.join(str(s) for s in others[:5])})")
    return {"ok": not problems, "count": len(receipts), "problems": problems}


def load_json(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def agent_public(home: Path, name: str) -> tuple[bytes, dict]:
    """The public key and certificate of an agent key made with ``verfy agent create NAME``."""
    folder = home / "agents" / name
    try:
        cert = json.loads((folder / "cert.json").read_text("utf-8"))
    except (OSError, ValueError) as e:
        raise ValueError(f"no agent key {name}; make it with `verfy agent create {name}`") from e
    if (folder / "revoked.json").exists():
        raise ValueError(f"the key of {name} was revoked")
    return unb64u(cert["agent_public"]), cert
