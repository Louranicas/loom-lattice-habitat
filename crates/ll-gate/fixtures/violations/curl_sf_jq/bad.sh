#!/usr/bin/env bash
# Seeded violation fixture (T0.6, pattern 5) — must be flagged as
# `curl-sf-pipe-jq`: `-sf` swallows the HTTP status entirely.

curl -sf http://localhost:8140/health | jq .
