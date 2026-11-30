# Developing

This guide is for people who change llm-bench itself, not for people who only run it. The rules for agents and humans alike are in `CLAUDE.md`.

The build process is in `CLAUDE.md` and `.claude/skills/lean-build/SKILL.md`. `devtools/select_tests.py <changed files>` picks the self-tests, `devtools/ledger.py` records build cost, and `devtools/uitest/` holds headless-Edge page tests.

Branches: `main` is released, `develop` is integration, `unit/<name>` holds one unit. Changes are listed in `CHANGELOG.md` and the version is in `VERSION`.
