#!/usr/bin/env bash
# Negative control (T0.6, pattern 4) — a properly pinned/hashed invocation
# and a version marker that matches the G8 pin must NOT be flagged.

fabric run summarize-notes --input notes.txt --hash abc123def456
echo "built against fabric@1.4.454"
