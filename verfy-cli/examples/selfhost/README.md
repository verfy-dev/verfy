# Verfy without Verfy Cloud

Everything in the Verfy CLI runs on your own machines. Nothing here talks to verfy.dev.

| Part | Where it runs |
|---|---|
| The guard (hook or MCP gateway) and its signed ledger | each developer machine or CI runner (`pip install verfy`, `verfy init`) |
| One policy for everyone | a repository: `verfy.policy.json`, checked in CI with `verfy policy test` and `verfy redteam` |
| Decisions for agent frameworks (OWASP ACS) | the Guardian container in this folder |
| Receipts in your SIEM | `verfy export --format otel`, `--format splunk` or `--format webhook` (signed) from each machine |
| Checking a ledger later | `verfy verify`, offline, with the public key |

Verfy Cloud adds what needs a server shared by people: approvals from a phone, team policy pushed to devices,
the dashboard, SCIM and notifications.

## The Guardian

```bash
docker compose up -d --build --wait
docker compose exec guardian verfy acs try "rm -rf ~"    # DENY
docker compose exec guardian verfy acs try "ls"          # ALLOW
```

The first start makes a signing key for receipts and the HMAC key ACS clients sign requests with, in the
`verfy-home` volume. Give the key to your ACS client from inside the container (`/data/acs.json`); it is never
printed. `policy/policy.json` is the Guardian's policy (copied in at each start). The port is bound to this machine
only: the Guardian speaks plain HTTP, so put TLS in front of it before anyone else reaches it.

## Receipts to a collector

The collector in `docker-compose.yml` takes OTLP/HTTP logs on port 4318 inside the compose network and prints them.
From the Guardian:

```bash
docker compose exec guardian verfy export --format otel --to http://collector:4318/v1/logs
```

Swap its `debug` exporter for your backend. Splunk's HTTP Event Collector and any HTTPS receiver can also take
receipts straight from a machine: `VERFY_SPLUNK_TOKEN=... verfy export --format splunk --to https://splunk:8088`, or
`VERFY_WEBHOOK_SECRET=... verfy export --format webhook --to https://soar.example/hook` (HMAC-SHA256 signed; each run
sends only receipts after the last one sent).
