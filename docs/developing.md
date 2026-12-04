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

Left out on purpose (still local): `bench_fit.py --selftest` (full engine suite), `--selftest-scan` (binds port 18080), `--selftest-scanplus` (needs nmap/nuclei), anything that starts llama-server, headless Edge uitests, and Linux `checkdump` (Windows-shaped self-tests; issue #53).

**Offload to agents** (see `AGENTS.md` section 6 and 10.7): hybrid — the selector is the local inner loop so a builder can self-fix in context; CI is the gate for extras the unit did not touch. A unit runs only `select_tests.py --run` for its changed files (no pile-on of CI-covered suites). Before merge, wait for this PR's CI green instead of re-running those suites locally to confirm. If CI is red, open a thin fix unit with the failing job log pasted (do not resume the finished builder just to replay its context); if the miss belongs in the selector, add a `devtools/test_map.json` rule in that fix. Once per build, the integrator skips CI-covered extras when every merged unit PR was green for them, and still runs locally what CI does not cover (full engine self-test, browser check, README wrap-up, scan/scanplus when needed).
