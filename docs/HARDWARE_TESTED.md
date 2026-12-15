# Hardware tested with `verfy hwkey`

`verfy hwkey` signs checkpoints of the receipt ledger with a key held in a TPM 2.0 or a PKCS #11 token
(see the 0.70.0 entry in [CHANGELOG.md](../CHANGELOG.md)). This page lists where that has been run, and nothing more.

## How to add a device

Run the self-test on your own hardware. It never touches the key Verfy uses: on a TPM it makes a new key in a
temporary folder; on a token it only uses a key that is already there (`--id`), so a YubiKey slot is not
overwritten.

```sh
verfy hwkey test --tpm --json                                    # Linux, with tpm2-tools
verfy hwkey test --pkcs11 /usr/lib/libykcs11.so --id 02 --json   # a YubiKey's PIV slot 9c, with OpenSC's pkcs11-tool
```

Open an issue with the JSON report. A device is listed here only from such a report.

## Tested

| Device | How | Where | Result |
|---|---|---|---|
| swtpm (the TCG reference TPM 2.0, run in software) | tpm2-tools | CI, every pull request (`hardware-keys` job) | works |
| SoftHSM2 (a PKCS #11 token in software) | OpenSC `pkcs11-tool` | CI, every pull request | works |

No physical TPM, YubiKey, smart card or HSM is listed yet.

## Rekor

Checkpoints written with `verfy hwkey sign --rekor` are checked against Sigstore's logs, with their keys pinned in
Verfy. A test checkpoint was written to the public log (rekor.sigstore.dev, entry 4415527687) and to the staging log
while this was built. Both are kept as test fixtures, and CI fetches the public entry again on every pull request.
