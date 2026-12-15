"""A ledger checkpoint written to Sigstore's public transparency log, Rekor (0.70.0): ``verfy hwkey sign --rekor``.

Verfy's own transparency log (tlog.py) and witnesses (witness.py) are run by whoever runs them; Rekor is run by the
Sigstore project (OpenSSF, the Linux Foundation) for everyone, is append-only, and is watched by monitors that are
not Verfy. Writing a hardware-signed checkpoint there (a ``hashedrekord`` entry: the SHA-256 of the checkpoint, its
signature and the public key; never a receipt or anything from the ledger but its head's hash) means the ledger's head
at that time is on record somewhere neither this computer nor Verfy can change.

What is checked, here and later, with no dependency:
- the entry is ours: its body names the checkpoint's hash, its signature and its key;
- the signed entry timestamp: Rekor's ECDSA signature over the entry, with Rekor's public key pinned below;
- the inclusion proof (RFC 6962) from the entry to the tree root, and that root in Rekor's signed checkpoint
  (a C2SP signed note), also checked with the pinned key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import urllib.request
from typing import Any

from . import hwkey, merkle

PUBLIC = "https://rekor.sigstore.dev"
STAGING = "https://rekor.sigstage.dev"
# the logs' public keys, pinned; a log's id is the SHA-256 of its key (DER)
KEYS = {
    PUBLIC: ("-----BEGIN PUBLIC KEY-----\n"
             "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
             "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
             "-----END PUBLIC KEY-----\n"),
    STAGING: ("-----BEGIN PUBLIC KEY-----\n"
              "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDODRU688UYGuy54mNUlaEBiQdTE9\n"
              "nYLr0lg6RXowI/QV/RE1azBn4Eg5/2uTOMbhB1/gfcHzijzFi9Tk+g1Prg==\n"
              "-----END PUBLIC KEY-----\n"),
}
LOG_IDS = {PUBLIC: "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d",
           STAGING: "d32f30a3c32d639c2b762205a21c7bb07788e68283a4ae6f42118723a1bea496"}


class RekorError(RuntimeError):
    pass


def log_key(url: str) -> dict:
    url = url.rstrip("/")
    if url not in KEYS:
        raise RekorError(f"{url} is not a Rekor log Verfy has the key of ({', '.join(KEYS)})")
    der = hwkey.pem_to_der(KEYS[url])
    if hashlib.sha256(der).hexdigest() != LOG_IDS[url]:
        raise RekorError("the pinned Rekor key does not match its log id")
    return hwkey.point_to_jwk(der)


def proposed(doc: dict) -> dict:
    """The hashedrekord entry for a hardware checkpoint."""
    return {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
        "data": {"hash": {"algorithm": "sha256", "value": hashlib.sha256(hwkey.canonical(doc["statement"])).hexdigest()}},
        "signature": {"content": doc["signature"],
                      "publicKey": {"content": base64.b64encode(hwkey.jwk_to_pem(doc["jwk"]).encode("ascii")).decode("ascii")}}}}


def _http(url: str, body: Any = None, timeout: float = 30, opener=None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "verfy"})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:  # noqa: S310 - https Rekor URL from KEYS
            return json.loads(r.read().decode("utf-8"))
    except OSError as e:
        raise RekorError(f"Rekor did not answer: {e}") from e
    except ValueError as e:
        raise RekorError("Rekor's answer is not JSON") from e


def upload(doc: dict, url: str = PUBLIC, opener=None) -> dict:
    """Write the checkpoint to Rekor and check what comes back; the entry, as Rekor gave it, with its uuid."""
    url = url.rstrip("/")
    log_key(url)
    res = _http(url + "/api/v1/log/entries", proposed(doc), opener=opener)
    if not isinstance(res, dict) or len(res) != 1:
        raise RekorError(f"unexpected answer from Rekor: {str(res)[:200]}")
    uuid, entry = next(iter(res.items()))
    entry = {"uuid": uuid, "log": url, **entry}
    out = verify_entry(entry, doc)
    if not out["ok"]:
        raise RekorError("Rekor's entry does not check: " + "; ".join(out["problems"]))
    return entry


def fetch(entry: dict, opener=None) -> dict:
    """The entry again, from the log, by its uuid: to check it is still there."""
    res = _http(entry["log"].rstrip("/") + "/api/v1/log/entries/" + entry["uuid"], opener=opener)
    if not isinstance(res, dict) or not res:
        raise RekorError("Rekor has no such entry")
    uuid, got = next(iter(res.items()))
    return {"uuid": uuid, "log": entry["log"], **got}


def _signed_note(note: str, key: dict, origin_prefix: str) -> tuple[int, bytes]:
    """A C2SP signed note (Rekor's checkpoint): its tree size and root, after checking the log's signature."""
    body, sep, sigs = note.partition("\n\n")
    if not sep:
        raise RekorError("the checkpoint is not a signed note")
    lines = body.split("\n")
    if len(lines) < 3 or not lines[0].startswith(origin_prefix):
        raise RekorError("the checkpoint names another log")
    for line in sigs.strip().split("\n"):
        parts = line.split(" ")
        if len(parts) == 3 and parts[0] == "—":
            raw = base64.b64decode(parts[2])
            if len(raw) > 4 and hwkey.verify(key, (body + "\n").encode("utf-8"), raw[4:]):
                return int(lines[1]), base64.b64decode(lines[2])
    raise RekorError("the checkpoint's signature does not check with the pinned Rekor key")


def verify_entry(entry: dict, doc: dict) -> dict:
    out: dict[str, Any] = {"ok": False, "problems": []}
    try:
        url = entry["log"].rstrip("/")
        key = log_key(url)
        body_b64 = entry["body"]
        body = json.loads(base64.b64decode(body_b64))
        ver = entry["verification"]
    except (KeyError, TypeError, ValueError, RekorError) as e:
        out["problems"].append(f"not a Rekor entry Verfy can check ({e})")
        return out
    want = proposed(doc)["spec"]
    spec = body.get("spec") or {}
    if body.get("kind") != "hashedrekord" or (spec.get("data") or {}).get("hash", {}).get("value") != want["data"]["hash"]["value"]:
        out["problems"].append("the entry is for another checkpoint")
    if (spec.get("signature") or {}).get("content") != want["signature"]["content"]:
        out["problems"].append("the entry holds another signature")
    try:
        if hwkey.point_to_jwk(hwkey.pem_to_der(base64.b64decode((spec.get("signature") or {}).get("publicKey", {}).get("content", "")).decode("ascii"))) != doc["jwk"]:
            out["problems"].append("the entry names another key")
    except (ValueError, hwkey.HwKeyError):
        out["problems"].append("the entry's key cannot be read")
    if entry.get("logID") != LOG_IDS[url]:
        out["problems"].append("the entry is from another log")
    set_msg = hwkey.canonical({"body": body_b64, "integratedTime": entry.get("integratedTime"), "logID": entry.get("logID"),
                               "logIndex": entry.get("logIndex")})
    try:
        set_ok = hwkey.verify(key, set_msg, base64.b64decode(ver.get("signedEntryTimestamp", "")))
    except ValueError:
        set_ok = False
    if not set_ok:
        out["problems"].append("Rekor's signed entry timestamp does not check")
    proof = ver.get("inclusionProof") or {}
    try:
        root = bytes.fromhex(proof["rootHash"])
        included = merkle.verify_inclusion(base64.b64decode(body_b64), int(proof["logIndex"]), int(proof["treeSize"]),
                                           [bytes.fromhex(h) for h in proof.get("hashes") or []], root)
        size, note_root = _signed_note(proof["checkpoint"], key, url.split("://", 1)[1] + " - ")
        if not included:
            out["problems"].append("the inclusion proof does not lead to the tree root")
        if size != int(proof["treeSize"]) or note_root != root:
            out["problems"].append("the tree root is not the one in Rekor's signed checkpoint")
    except (KeyError, TypeError, ValueError, RekorError) as e:
        out["problems"].append(f"the inclusion proof cannot be checked ({e})")
    out["ok"] = not out["problems"]
    out["integrated_time"] = entry.get("integratedTime")
    out["log_index"] = entry.get("logIndex")
    return out
