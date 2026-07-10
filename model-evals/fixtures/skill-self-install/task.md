# Task: Skill Self-Install

Using ONLY `docs/agent-guide.md` and `--help`: install this project's skill into your own skill
directory, with an explicit target directory (never rely on a guessed default):

1. `lattice skill install-self --dir <an explicit path you choose>`

Report the exact output the installer printed, including whatever it says about verifying its own
write. Do not re-implement your own byte-comparison of the written file — the installer already
does this; just report what it told you.
