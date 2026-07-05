#!/usr/bin/env bash
# Fixture — a realistic *clean* shell script: no seeded violation of any of
# the three universal (shell-applicable) T0.6 patterns should be found here.

set +e

status=$(curl -s -o /dev/null -w '%{http_code}' -m 1 "http://localhost:8080/health" || echo 000)
echo "health status: ${status}"

fabric run summarize-notes --input notes.txt --hash abc123def456

zellij action move-focus right
