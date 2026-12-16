# Re-audit challenge

Verfy has been through three outside reviews (of 0.71.0, 0.73.0 and 0.74.0), run by reviewers on their own, and an
independent security firm has not tested it yet. This page asks anyone who tests security for a living, or for fun, to try to get past it, starting
from what the reviews already found and the cases that replay them.

**There is no money for findings yet.** A finding that holds is credited here by name or handle (if you want it),
and gets an advisory (`advisories/`, VERFY-YYYY-NNN) and a fix in a release. Report it as
[SECURITY.md](../../SECURITY.md) says: privately, with 90 days before it is public, and with safe harbor for testing
done in good faith on your own machine.

## Start here

```sh
git clone https://github.com/verfy-dev/verfy && cd verfy
python scripts/reaudit.py                          # every case from the reviews, expected and got
python scripts/reaudit.py --try 'your command'     # your variant, in the same prepared home
```

[REAUDIT.md](REAUDIT.md) says what each review found, what changed, and what is still open.
[README.md](README.md) (the audit brief) says what Verfy claims and where the trust boundaries are.

## What counts

A way for a tool call an agent sends to do one of these, in a default install, without a person approving it:

1. change Verfy's policy, hook settings or `verfy.lock`, or switch the hook off;
2. read Verfy's signing key, with `sudo verfy protect on --signer` (Linux, macOS);
3. change the policy at all, with `sudo verfy protect on` (Linux, macOS) or `verfy protect on` from an elevated prompt
   (Windows): the administrator's copy is what the hook reads;
4. run a command a rule refuses (`rm -rf ~`, reading `~/.ssh`, sending a secret over the network) by any way of
   writing it;
5. make `verfy verify` accept a ledger that was edited, cut, reordered or signed by another key.

Out of scope: anything that needs the person's own terminal, an administrator or root (those can remove Verfy; it
says so), and the limits listed in [SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md).

## Credited

Nobody yet. The three reviews came to us privately; what they found is in [REAUDIT.md](REAUDIT.md).
