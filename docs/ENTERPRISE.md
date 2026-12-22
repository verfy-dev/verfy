# Verfy for a company

What a security team needs to roll Verfy out to many developers, and where each part is. The CLI is free and open
source (MIT); the team parts are in Verfy Cloud.

## Put it on every computer

| What | How |
| --- | --- |
| Jamf Pro, Kandji (macOS, Linux) | `verfy mdm jamf` or `verfy mdm kandji` writes a script for a policy that runs as root |
| Microsoft Intune (Windows) | `verfy mdm intune` writes an install script (Win32 app or platform script, run as SYSTEM) and a detection script |
| By hand | `sudo verfy setup --system --write` (Windows: an administrator terminal) |

Each script downloads the standalone build of one pinned version from
[verfy-dev/verfy-releases](https://github.com/verfy-dev/verfy-releases), checks its SHA-256 against the release's
`SHA256SUMS`, installs it in a folder only an administrator can write, and runs `verfy setup --system --write`. That
command:

- copies Verfy's code to `/usr/local/lib/verfy/<version>` (Windows: `Program Files\Verfy\<version>`), owned by the
  administrator, with a manifest of every file's SHA-256 that the hook checks each time it starts;
- writes the machine-wide hooks for Claude Code (`managed-settings.d/50-verfy.json`, which user and project settings
  cannot override) and Cursor, running that copy with `python -I -S` (or the standalone program), and failing closed
  (`"onFailure": "block"`);
- takes Verfy's user-level hooks out of the developer's own settings, so each call is checked once.

A developer, or an agent running as one, can change neither the copy, nor its manifest, nor the hook settings. An
administrator still can. Agents Verfy hooks into: Claude Code, Cursor, Codex CLI, Gemini CLI, GitHub Copilot, Windsurf,
Devin, Qwen Code, Factory Droid, Augment, Kiro (also Amazon Q Developer CLI), opencode (a plugin, also loaded by Kilo)
and Cline (a plugin), all under the same policy and the same rules, each failing closed; MCP servers of any agent through the gateway (`verfy setup --write`).

## One policy for the team

`verfy team enroll` connects a computer's account to an organisation in Verfy Cloud; `verfy team pull` fetches the
team's policy and approved MCP locks, which a project's own policy file can only make stricter. Policies are versioned
in Cloud, and `/api/v1/policies/simulate` shows what a new one would have done to past calls before it is turned on.
`verfy policy rollout` tries a policy in the shadow on one computer first.

## Identity and roles (Verfy Cloud)

These are in Verfy Cloud today, at https://verfy.dev/dashboard (the admin panel: devices, team, policies, approvals, audit log):


- Single sign-on with SAML 2.0 (Okta, Microsoft Entra ID, Google Workspace and other identity providers).
- SCIM 2.0 (`/api/scim/v2/Users`) for adding and removing people from the identity provider.
- Roles: owner, admin, member, auditor; passkeys for people who approve.

## See what happened

- Dashboard: devices, receipts, the audit log, approvals, locks, policies, reports, exports and usage across every
  enrolled computer.
- Every decision is a signed receipt in a hash chain (`verfy verify` checks signatures and links offline); a checkpoint
  can be witnessed in a transparency log.
- SIEM: `verfy export --format splunk | datadog | elastic | sentinel | webhook | otel | ocsf`. Splunk's HTTP Event
  Collector, Datadog's Logs API, an Elasticsearch or OpenSearch index, Microsoft Sentinel through Azure Monitor's Logs
  Ingestion API, a signed webhook (HMAC-SHA256) or OpenTelemetry logs. Receipts carry tool names, verdicts, rule ids and
  hashes, never the arguments.

## Compliance

Verfy has **not** been audited for SOC 2 or ISO 27001, and has had no independent security audit yet. What it gives
a customer's own audit:

- a tamper-evident record of what each agent did and what was refused (signed, hash-chained receipts);
- change control over the policy (versions, simulation, a shadow rollout, a project file that can only tighten);
- access control in Cloud (SSO, SCIM, roles) and an audit log of who changed what;
- evidence exports (`verfy evidence`, `verfy export`).

Security reports: [SECURITY.md](../SECURITY.md). How the hook can be got past, and what holds against it:
[SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md). The open benchmark anyone can run on any guard:
[BENCHMARK.md](BENCHMARK.md).
