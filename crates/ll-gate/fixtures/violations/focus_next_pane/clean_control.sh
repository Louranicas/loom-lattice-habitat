#!/usr/bin/env bash
# Negative control (T0.6, pattern 3) — the correct directional idiom, plus a
# near-miss ("focus-next" without "-pane") that must NOT be flagged.

zellij action move-focus right
zellij action focus-next
