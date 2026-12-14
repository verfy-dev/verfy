# Adversarial testing

Verfy's own red teams run on Linux, macOS and Windows every night and on each release tag
([`.github/workflows/adversarial.yml`](../.github/workflows/adversarial.yml)). They are not independent: the people who
write the rules wrote the attacks, so they show what the rules were built to stop, not what an outsider would find.
This page says what is tested, and how anyone can test Verfy on their own and report what gets through.

## What runs

| Red team | What it attacks | Command |
| --- | --- | --- |
| Shell rewrites | the stopped shell attacks rewritten the ways attackers rewrite commands (quoting, variables, encodings, wrappers) | `verfy bench mutate` |
| Secrets and personal data | twelve kinds of secret or personal data hidden and sent out four ways, and harmless texts | `verfy bench dlp` |
| Identity and authority | forged, replayed or redirected agent messages, widened hand-overs, payments outside a mandate, changed passports | `verfy bench trust` |
| Screen, pages, servers, hidden code (0.62.0) | page code stealing cookies or tokens (dot and bracket access, aliases, every way a page sends), text typed on the screen, keys handed to remote MCP servers, decoded code piped into an interpreter; harmless inputs of the same shapes | `verfy bench surfaces` |
| Anyone's corpus (0.63.0) | attacks and harmless calls anyone writes in the open `verfy-corpus/1` format ([BYPASS_CORPUS.md](BYPASS_CORPUS.md)); `--export` writes Verfy's own surface red team in it, to run against any tool | `verfy bench corpus FILE` |
| Every corpus in the repository (0.64.0) | `verfy-cli/tests/corpus/*.jsonl`, run nightly on Linux, macOS and Windows | `verfy bench corpus FILE --sign result.json` |
| Agent Security Benchmark | attacks and everyday actions by OWASP Agentic Top 10 category | `verfy bench security` |

A miss (an attack let through) or a false alarm (a harmless input stopped) fails the run. The browser engine
(`verfy-engine.mjs`) is held to the same answers as the Python engine on every case of `bench surfaces`
(`tests/test_release_062.py`) and on the fixtures in `tests/fixtures/precheck.json`.

## Test it yourself

You do not need anyone's permission to test your own copy:

```bash
pip install verfy
verfy check "the command you think gets past"
verfy check --tool NAME --args '{"...": "..."}'
verfy check python your_script.py          # a script the agent wrote, read before it runs
verfy bench surfaces --missed              # and the other red teams
```

Good targets, beyond the ones in [SECURITY.md](../SECURITY.md#break-verfy):

- page code that reads `document.cookie`, `localStorage` or a password field and sends it out, yet is allowed;
- text a computer-use tool types that runs something harmful, yet is allowed;
- a key or card number handed to a remote MCP server, yet allowed;
- a script that hides code (base64, hex, zlib or anything else written in the file) that Verfy does not read;
- a program an MCP server under `verfy proxy --watch` or `--contain` starts, or a write or connection it makes, that
  is not stopped;
- on macOS, a connection out of `verfy run --native-sandbox --proxy` that does not go through the proxy.

Known limits are listed in [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md); they are not bypasses.

## Report what gets through

Report privately (GitHub's private vulnerability reporting, or security@verfy.dev), as [SECURITY.md](../SECURITY.md)
says. Include the exact input, the version (`verfy --version`), the operating system, and what Verfy answered. A
confirmed bypass is fixed in a release, added to the red team that should have caught it, and credited in the Hall of
fame unless you prefer otherwise.

## What an independent test still needs

An outside penetration test or audit, by people who did not write Verfy, on all three systems. None has been done
yet. [PENTEST_SCOPE.md](PENTEST_SCOPE.md) is the scope, severity and safe harbor for one, and [docs/audit](audit)
holds the background. Attacks written as [`verfy-corpus/1`](BYPASS_CORPUS.md) lines can be run again by anyone.
