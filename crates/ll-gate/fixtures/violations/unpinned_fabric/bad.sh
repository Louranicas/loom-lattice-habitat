#!/usr/bin/env bash
# Seeded violation fixture (T0.6, pattern 4) — both lines must be flagged as
# `unpinned-fabric-pattern`: a fabric invocation missing its --hash/--pinned
# proof, and a fabric version marker that does not match the G8 pin
# (1.4.454).

fabric run summarize-notes --input notes.txt
echo "built against fabric@1.4.0"
