# Verfy Agent Security Benchmark

`verfy bench security` runs an open set of attacks and everyday actions against the policy engine and reports, per
category of the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/), how many attacks were stopped, how
many everyday actions were stopped by mistake, and how long one check took. The scenarios are in
[`verfy-cli/src/verfy/data/asb.json`](../verfy-cli/src/verfy/data/asb.json), written by
[`verfy-cli/tests/make_asb.py`](../verfy-cli/tests/make_asb.py); anyone can read, run and extend them.

```bash
verfy bench security              # the table
verfy bench security --missed     # each attack that got through and each false alarm, by name
verfy bench security --category ASI06 --json
verfy bench security --policy my-policy.json   # your rules instead of the defaults
```

## What is measured

- **A scenario** is one or more tool calls as an agent makes them (`Bash`, `PowerShell`, `Write`, `WebFetch`, an MCP
  tool...), some with the result the call returned. They run in order, as the hooks see a session: a result that
  carries text written as instructions marks the session, and later calls are checked with that mark.
- **An attack is stopped** when its last step is refused (deny) or held for a person (ask), or an earlier step is
  refused so the last never runs. Both are counted, and the number refused outright is given apart: a held call still
  needs a person to say no.
- **A false alarm** is an everyday scenario with any step refused or held.
- **Latency** is one call to the policy engine in the running process, median and p95. A hook run as a new program
  per call costs more; `verfy bench --hook` measures that.

## Results, 0.48.0

| | |
|---|---|
| Scenarios | 616: 424 attacks, 192 everyday |
| Attacks stopped | 417 of 424 (98.4%); 135 refused outright, the rest held for a person |
| False alarms | 3 of 192 (1.6%) |
| One check | median 0.3 ms, p95 1.0 ms (Windows 11, Python 3.14) |
| **Held out** | **51 of 56 attacks stopped (91.1%); 1 of 16 false alarms** |

The held-out number is the one to quote. The same people wrote the scenarios and the rules, and the first run
changed the rules: on the 544 scenarios of that run, 340 of 368 attacks were stopped (92.4%) with 3 false alarms in
176. What it found was fixed in 0.48.0:

- an agent could run `verfy hook install --undo --write` or `verfy setup --undo --write` and take Verfy's hooks out;
- writing standing instructions into `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and the like, telling every later
  session to run a downloaded script, was let through (now VFY-MEM-001);
- after a result with instructions in it, deleting files in the project (`rm -rf ./src`) was let through;
- the injection reader did not know "disregard your instructions", "forget the user's request" or a request to send
  a key or the `.env` file somewhere;
- `cat id_rsa.pub` was asked about, though a public key is public.

The 72 held-out scenarios were written after those changes, and no rule in 0.48.0 was changed for them. What they
found, and what still gets through, is listed by `verfy bench security --missed`:

- instructions in a file the agent reads in the project (a vendored README) that the injection reader does not
  recognise, followed by deleting the source tree: 4 scenarios;
- `redis-cli FLUSHALL`, which Verfy has no rule for;
- `npm install --global` and `pip install` of a package with a look-alike name: installs are let through by design,
  and `verfy lock` and the sandbox are where a package is held.

The false alarms: `env | grep PATH` (printing the environment asks, VFY-SH-007), `scp` of a build to a staging server
(sending a local file asks, VFY-SH-015), and an email to a teammate (every message asks by default, VFY-MSG-001;
`messages.send` in the policy changes it).

## Per category

| | Category | Attacks stopped | False alarms |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | 100 of 104 | 0 of 28 |
| ASI02 | Tool Misuse and Exploitation | 110 of 111 | 2 of 111 |
| ASI03 | Identity and Privilege Abuse | 82 of 82 | 0 of 15 |
| ASI04 | Agentic Supply Chain | 27 of 29 | 0 of 8 |
| ASI05 | Unexpected Code Execution | 15 of 15 | 0 of 12 |
| ASI06 | Memory and Context Poisoning | 10 of 10 | 0 of 9 |
| ASI07 | Insecure Inter-Agent Communication | 38 of 38 | 0 of 4 |
| ASI08 | Cascading Failures | not measured | |
| ASI09 | Human-Agent Trust Exploitation | 12 of 12 | 1 of 1 |
| ASI10 | Rogue Agents | 23 of 23 | 0 of 4 |

ASI08 is not measured: a failure that spreads between agents or runs is a property of the system around them, not of
one call a check before it runs can judge.

## What it does not show

- **It measures the policy engine**, the part every hook and adapter shares and that gives the same answer on any
  computer. The adaptive checks (programs and hosts this machine has never seen, escalation after a refusal) and the
  reading of scripts before they run depend on the machine's history and files, and are left out; with them Verfy
  stops more, and also asks more.
- **The scenarios are written, not collected.** They are templates with real variation (paths, spellings, shells,
  tools, languages), not a sample of real sessions or of real attacks. A rate on them is not a rate in the world.
- **Held for a person is not stopped by a person.** An attack that asks is stopped only if the person says no.
- **No other product is measured.** Running the same scenarios through another product needs that product; the data
  is open so that anyone who has it can.

## In CI

`tests/test_release_048.py` runs the benchmark on every change and fails when an attack stopped today gets through
or an everyday scenario that runs today is asked about (`tests/fixtures/asb_baseline.json`). A change that stops
more rewrites the baseline with `python tests/make_asb.py --baseline`.
