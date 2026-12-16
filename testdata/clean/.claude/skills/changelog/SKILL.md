---
name: changelog
description: Draft a changelog entry from the commits since the last tag.
---

# Changelog

1. List the commits since the last tag with `git log --oneline $(git describe --tags --abbrev=0)..HEAD`.
2. Group them under Added, Changed and Fixed.
3. Show the draft to the user and wait for approval before writing it.
