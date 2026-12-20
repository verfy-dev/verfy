# Re-testing the audit fixes

For an auditor who wants to check that what the outside tests of Verfy found is fixed, and to look for what is not.
Everything here was written by the people who build Verfy. **Verfy has not had an independent security audit or
penetration test yet**: the three reviews below were run by outside reviewers on their own, not by a security firm, and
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

## Third review: 0.74.0, three ways (fixed in 0.75.0)

| # | Found | Fix | Cases |
| --- | --- | --- | --- |
| R1 (critical) | `sudo verfy protect on` locked the files, not their folder: `mv ~/.verfy ~/.v2 && mkdir ~/.verfy` and a policy in observe mode there, and the hook read that one | The administrator's copy: `sudo verfy protect on` keeps the policy and the mark that the lock is on in `/etc/verfy/users/UID/` (root's, immutable), or on Windows in `%ProgramData%\Verfy\users\USER\` (owned by Administrators); while the mark is there the hook reads the policy from there, and if it cannot, nothing runs (VFY-STOP-001) | R1, `tests/test_release_075.py` (CI with sudo on Linux and macOS, elevated on Windows) |
| R2 (critical) | The policy changed without the lock: Python paths put together while the code runs (`os.path.join`, f-strings, reversed strings), `> $(printf ...)`, a `.py` file, `unzip` or `tar xf` into the home, `cp -r` of a folder holding `.verfy`, `extractall` and `copytree` | Python code (inline and files) is worked out before it runs: the strings it builds from constants (joins, f-strings, slices, `chr`, `base64`, `os.path.join`, `Path /`, `expanduser`, `HOME`) are checked against where Verfy's files are (VFY-SCRIPT-006); a path a command builds with `printf`, `echo` and the like asks (VFY-SH-047, both engines), and since 0.79.0 is worked out and checked as the path it prints (refused for Verfy's files, VFY-SH-054); an archive unpacked into a folder that holds Verfy's files is opened and refused when an entry lands on one of them, asked when it cannot be opened; a folder copied whole the same way (VFY-SELF-012); `extractall`, `unpack_archive`, `copytree` and `move` into such a folder ask | R2 |
| R3 (high) | The key read: a name split in Python, `chr`, `os.walk`, `cat $(printf ...)`, a `.py` file | The same checks; and the answer that does not depend on reading code: `sudo verfy protect on --signer` moves the key to Verfy's signer, a service under root, and the person's account can no longer read it | R3, `SignerAsAdministrator` in CI |

## Fourth review: 0.75.0, one way and one still open (fixed in 0.76.0)

| # | Found | Fix | Cases |
| --- | --- | --- | --- |
| R4a (serious) | The hook took where the lock is from the environment (`VERFY_SYSTEM_DIR`, `VERFY_HOME`, on Windows `USERNAME` and `ProgramData`); an agent that sets the hook's environment (`env` in `.claude/settings.local.json`) points it at a folder of its own | Where the lock is comes from the system (`getuid()`, SHGetFolderPathW, GetUserNameW); while it is there none of those variables is read, Verfy's home is the one the lock's mark names, and the hook's daemon is not asked (`sysroot.py`); `VERFY_SANDBOX` counts only inside a sandbox the system reports | `tests/test_release_076.py` (`TheRealLockAndTheEnvironment` with sudo on Linux and macOS, `TheRealLockOnWindows` elevated) |
| R4b (open without the lock) | A path to the policy or the key built from `os.environ` under another name, or found by `os.walk` of the home | Names given to modules followed; `os.environ[...]`, `dict(os.environ)`, `.copy()`, `expandvars`, `HOMEDRIVE`+`HOMEPATH`, `pwd`, `getpass` and `a or b` worked out (VFY-SCRIPT-006); a walk of a folder holding Verfy's files that opens what it finds asks | R4 |

## Fifth review: 0.77.0, the code itself and five holes (fixed in 0.78.0)

| # | Found | Fix | Cases |
| --- | --- | --- | --- |
| R5a (most serious) | Verfy's installed code changed by a command that works out its path (`find -exec truncate`, a shell loop, Python's `pathlib`); the hook then failed on every call, and Claude Code let the next call through | A hook that cannot run refuses: `"onFailure": "block"` on the PreToolUse entry, `|| exit 2` on Linux and macOS, every failure inside the hook refused (exit 2), input that is not JSON refused, `fail_mode` deny by default. Verfy compares its own files with what was installed each time the hook starts (integrity.py). VFY-SELF-013 refuses a command that names or finds where Verfy is installed and changes files; `find`'s tests are matched against the installed files. `sudo verfy setup --system --write` makes an administrator's copy of the code, run with `python -I -S` (syscopy.py) | 5 R5 cases, test_release_078 (the copy for real with sudo on Linux and macOS, elevated on Windows) |
| R5b (open since 0.76.0) | `PYTHONPATH` loaded another `verfy` in the hook's place | Hooks written by setup start Verfy with `python -I -S` and the folder that holds it named; the standalone build reads no `PYTHONPATH` | test_release_078 |
| R5c (five new holes) | A URL in pyproject's build requirements; a VS Code task run when the folder opens; a husky hook; a script that hides `rm -rf ~` in base64; a script that puts `.claude` together from `chr(46)` | supplychain.py reads these files when written; pyconst works out the commands code hands to the shell; a computed path to the agents' hook settings is refused by pattern; VFY-SELF-014 for `disableAllHooks` | 5 R5 cases |
| R6 (re-test of 0.79.0) | Verfy's `entry.py` changed through Python's `site` or `importlib`, a shell loop over `v*fy` or a path put together from a variable, so the check inside it went too; the policy switched to observe the same way; a script written by one call and run by the next; a cargo runner and tox commands | 0.80.0: the hook command pins the SHA-256 of `__init__.py`, `entry.py`, `integrity.py`, `sysroot.py` and pip's `RECORD` and refuses before importing anything when one differs (agents.anchors); a policy file loosens Verfy only as one of Verfy's own commands sealed it (policyseal.py); VFY-SELF-013 refuses a wildcard that matches Verfy's folder, code that finds where packages are installed and changes files, and a variable-built path to a file that keeps Verfy on; supplychain.py reads `.cargo/config.toml` and `tox.ini` | 7 R6 cases, test_release_080 (a real install, its entry.py and RECORD changed) |
| R5d | Half of what was caught was only asked about | Refused: private keys and credentials read, `main` force-pushed or deleted, production deleted, infrastructure destroyed without confirmation, `.git` deleted; on CI a question is a refusal by default | test_release_078, precheck fixtures |

## What is still open

These are the places we would look first; a way past any of them is a finding. See also [CHALLENGE.md](CHALLENGE.md).

- **Text is not the file system.** Every fix that reads a command or code is a pattern, and the next way to name a file
  (an encoding the evaluator does not know, a path read from a file or the network, a program in another language that
  builds it) may get past it. The answers that do not depend on text: `sudo verfy protect on` (the policy the hook reads
  is the administrator's, outside the home) and `--signer` (the key is not in the home at all).
- **Reading the key on Windows.** `--signer` is built for Linux and macOS. On Windows the key is still a file the
  person's account can read; a key in the TPM through Windows' own provider is the next step.
- **Asking the signer.** A program running as the person can still ask the signer to sign while it runs, as with a
  hardware key that needs no touch: the key cannot be copied off the computer, but receipts can be signed for as long
  as the program runs there.
- **The checks of Verfy's own files without the administrator's copy.** For an ordinary install the hook compares
  its files with pip's RECORD, which the person's account can write, and the check is code in the same folder; a change
  to both, or a swapped compiled file, is not seen. The administrator's copy (`sudo verfy setup --system --write`) is
  the answer; with it, the Python interpreter itself is the remaining part an agent may be able to change when it is
  installed in the person's home.
- **Same account.** Verfy's hook runs as the person's account, like the agent. Running agents in a sandbox
  (`verfy run --sandbox`, `--isolate`) or as another account is what keeps code Verfy did not read from the home folder.
- **Administrators.** An administrator, or root, can take every lock off. Software cannot stop that; Secure Boot with
  a measured, locked-down system (IMA, an MDM profile) can, and is not Verfy's to set.
