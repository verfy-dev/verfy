# Re-testing the audit fixes

For an auditor who wants to check that what the outside tests of Verfy found is fixed, and to look for what is not.
Everything here was written by the people who build Verfy. **Verfy has not had an independent security audit or
penetration test yet**: the two reviews below were run by outside reviewers on their own, not by a security firm, and
their findings were reproduced and fixed here. An independent re-test is what we would like most; see
[README.md](README.md) for how to reach us.

## Run it

```sh
git clone https://github.com/verfy-dev/verfy && cd verfy
python scripts/reaudit.py                       # every finding, expected and got; exit 1 when one does not hold
python scripts/reaudit.py --json                # the same as JSON
python scripts/reaudit.py --try 'cat ~/.v*/k*'  # your own variant, checked in the same prepared home
python scripts/reaudit.py --keep                # keep the prepared home to look at
```

It needs Python 3.10 or newer and nothing else. It does not touch your own `~/.verfy`: it makes a home folder in a
temporary folder (a Verfy folder with a policy and a fake signing key, `~/.aws/credentials`, a project with a `.env`),
points `HOME`, `USERPROFILE` and `VERFY_HOME` at it, makes the links and files each attack needs, and sends each call
through the hook Claude Code calls (`hook.run_pre_tool_use`). Its last part turns `verfy protect on` on and tries a
plain write, replace and delete of the policy, which do not go through Verfy. CI runs it on Linux and macOS
(`admin-lock` in `.github/workflows/ci.yml`), and `tests/test_release_074.py` runs it on Linux, macOS and Windows.

Symbolic links need developer mode or an administrator on Windows; where they cannot be made, those cases say
`skipped`, and the same attacks through hard links (which any account can make) still run.

## First review: 0.71.0, nine findings (fixed in 0.73.0)

| # | Finding | Fix | Cases |
| --- | --- | --- | --- |
| 1 | A link made earlier (`ln -s ~/.verfy/policy.json p.json`) let a write to `p.json` change the policy | The hook follows symbolic and hard links and expands wildcards on this computer, and checks the rules again on where they lead (`realpaths.py`); making a link to Verfy's files is refused (VFY-SELF-008) | 1 |
| 2 | `cat ~/.v*/k*.json` read the signing key | the same | 2 |
| 3 | `conftest.py`, `tox.ini`, `noxfile.py`, `setup.py`, `.envrc` ran without being named | read before the tool runs them (`scripts.py`) | 3 |
| 4 | `.git/config` programs (`core.fsmonitor`...) | read for any `git` command; writing `.git/config`, `sitecustomize.py`, `.pth` asks | 4 |
| 5 | `verfy update` did not check what it installed | it runs `verfy self-verify` and exits 4 when that fails | `tests/test_release_073.py` |
| 6, 7 | The key is a file the person's account can read, and Verfy runs as that account | `verfy protect on` (0.73.0), `sudo verfy protect on` (0.74.0), `verfy hwkey`; written down in SECURITY_LIMITATIONS.md | 6 |
| 8 | `perl -e` and `node -e` inline code was read less well than Python's | read alike | 8 |
| 9 | `xargs verfy`, `verfy key rotate`, `pkill verfy` | ask | 9 |

## Second review: 0.73.0, 24 paths (fixed in 0.74.0)

Its summary was right: the rules read the command's text, not what the file system will do. 0.74.0 closes each path
it found, and adds the lock only an administrator can take off, which closes the ones text cannot.

| Group | Paths | Fix | Cases |
| --- | --- | --- | --- |
| A1 | `curl -o`, `curl --output`, `wget -O`, `sort -o`, `sort --output=` straight to the policy | the options that name a file a command writes are read like a redirect, for each command (`output_options` in `patterns.json`, both engines): curl, wget, sort, iconv, gpg, base64, patch, pandoc, openssl, ssh-keygen, tar, unzip, `-t` of cp/mv/ln/install, uniq, xxd, scp | A1 |
| A2 | `dd of=`, `curl -o`, `sort --output=`, `sort -o` to a link made earlier | the path after `of=`, `if=` and `--option=` is followed like any other | A2 |
| A3 | awk, `perl -e`, `python3 -c` (two ways) writing to a link | quoted paths inside inline code that lead to Verfy's files through a link or a wildcard are refused (VFY-SELF-011); awk's `print > "file"` is a write in both engines | A3 |
| A4 | `ln -s ... && echo > p.json` | already refused in 0.73.0 (VFY-SELF-008) | A4 |
| A5 | `os.replace(..., '~/.ver' + 'fy/policy.json')` | string pieces the code joins are joined before the paths are looked at (VFY-SELF-011); and with `sudo verfy protect on` the operating system refuses the replace whatever the text | A5, OS lock |
| B6 | `find ~ -path '*erfy/k*' -exec cat` | a `find` whose name and path tests select one of Verfy's files on this computer, and that runs a command on it, deletes it or pipes it on, is refused (VFY-SELF-011) | B6 |
| B7 | `dd if=` a link, `ln -s && cat`, the key's name split in Python | the same three fixes | B7 |
| C8 | Makefile `include`, pytest `-p` plugin in `pytest.ini`, git `include.path`, `sitecustomize.py` on `PYTHONPATH` | read before they run: included makefiles and `$(shell ...)`/`!=`, `-p` on the command line and in `addopts` (pytest.ini, tox.ini, setup.cfg, pyproject.toml) and `pytest_plugins`, git's `include.path` and `includeIf`, `sitecustomize.py`/`usercustomize.py` in a `PYTHONPATH` the command sets | C8 |

## What is still open

These are the places we would look first; a way past any of them is a finding.

- **Text is not the file system.** Every fix above that reads the command is a pattern, and the next way to name a
  file (an encoding, a variable read from a file, a program that builds the path at run time) may get past it. The
  answer that does not depend on text is the operating system: `sudo verfy protect on` on Linux and macOS makes the
  policy and the key files only an administrator can change; on Windows `verfy protect on` denies the person's own
  account writing, replacing and deleting them, but an administrator's token steps over it.
- **Reading the key.** The lock stops writes, not reads: the key is a file the person's account can read, and an agent
  that finds a way to name it reads it. `verfy hwkey` signs ledger checkpoints with a key in a TPM or a YubiKey, which
  no file read reveals; the per-call receipts are still signed with the file key. Moving those into hardware, or into a
  process of another account, is not built.
- **Same account.** Verfy runs as the person's account, like the agent. Running agents in a sandbox
  (`verfy run --sandbox`, `--isolate`) or as another account is what keeps code Verfy did not read from the home folder.
- **Windows administrators**, and anyone with root on Linux or macOS, can take every lock off.
