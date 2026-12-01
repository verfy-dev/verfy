#!/bin/sh
# First start: a signing key for the receipts and the HMAC key ACS clients sign their requests with, both kept in
# the volume. Neither is printed. Then the Guardian.
set -eu
[ -f "$VERFY_HOME/key.json" ] || verfy init --no-hook --updates manual >/dev/null
if [ -f /policy/policy.json ]; then cp /policy/policy.json "$VERFY_HOME/policy.json"; fi
[ -f "$VERFY_HOME/acs.json" ] || verfy acs init >/dev/null
exec verfy acs serve --host 0.0.0.0 --port "${PORT:-8787}" "$@"
