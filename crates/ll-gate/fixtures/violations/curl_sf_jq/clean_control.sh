#!/usr/bin/env bash
# Negative control (T0.6, pattern 5) — `curl -s` (no `-f`) with an explicit
# status check must NOT be flagged.

code=$(curl -s -o /dev/null -w '%{http_code}' -m 1 "http://localhost:8140/health" || echo 000)
echo "status=${code}"
