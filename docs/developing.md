# Developing

This guide is for people who change llm-bench itself, not for people who only run it. The rules for agents and humans alike are in `AGENTS.md` (the primary rulebase; `CLAUDE.md` only imports it for Claude Code).

The build process is in `AGENTS.md` (lean-build settings in section 10) and `.claude/skills/lean-build/SKILL.md`. `devtools/select_tests.py <changed files>` picks the self-tests, `devtools/ledger.py` records build cost, and `devtools/uitest/` holds headless-Edge page tests.

Branches: `main` is released, `develop` is integration, `unit/<name>` (or `cursor/<name>` for Cursor cloud units) holds one unit. Changes are listed in `CHANGELOG.md` and the version is in `VERSION`.

## CI on pull requests

Every PR into `develop` runs `.github/workflows/pr-checks.yml` on GitHub runners. Three jobs in parallel:

| Job | Runner | Runs |
|---|---|---|
| `windows-baselines` | Windows | `devtools/fpdump.py --check`, `devtools/checkdump.py --check` |
| `windows-extras` | Windows | `scores.py`, `recorder.py`, `tests/engine_tune.py`, `bench_fit.py --selftest-reasonloop`, `prompts_store` / `modules_store` `--selftest`, `devtools/qctl.py --selftest`, `runqueue.py`, dashboard JS/CSS/HTML syntax via `select_tests.py --check-syntax`, `dashboard.py --selftest` (one retry for the known WinError 10053 flake) |
| `ubuntu` | Ubuntu | `fpdump --check` plus the portable extras (scores, recorder, reasonloop, prompts/modules stores, qctl, dashboard syntax). No `checkdump`, dashboard self-test, engine_tune, or runqueue yet |

Left out on purpose (still local / once-per-build): `bench_fit.py --selftest-scan` (binds port 18080), `--selftest-scanplus` (needs nmap/nuclei), anything that starts llama-server, headless Edge uitests, and Linux `checkdump` (Windows-shaped self-tests; issue #53).

Green CI is not the once-per-build suite and not a unit's selector run. Units still use `select_tests.py --run` locally; the integrator still runs the full once-per-build list in `AGENTS.md` section 10.7 after the units merge.
