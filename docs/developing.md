# Developing

This guide is for people who change llm-bench itself, not for people who only run it. The rules for agents and humans alike are in `AGENTS.md` (the primary rulebase; `CLAUDE.md` only imports it for Claude Code).

The build process is in `AGENTS.md` (lean-build settings in section 10) and `.claude/skills/lean-build/SKILL.md`. `devtools/select_tests.py <changed files>` picks the self-tests, `devtools/ledger.py` records build cost, and `devtools/uitest/` holds headless-Edge page tests.

Branches: `main` is released, `develop` is integration, `unit/<name>` (or `cursor/<name>` for Cursor cloud units) holds one unit. Changes are listed in `CHANGELOG.md` and the version is in `VERSION`.

## CI on pull requests

Every PR into `develop`, and every push to `develop`, runs `.github/workflows/pr-checks.yml` on GitHub runners. A newer push to a PR cancels its older run. A first `changes` job marks a PR docs-only when every changed file is `*.md`, `*.mdc` or `devtools/ledger.csv`; a docs-only PR skips `windows-baselines`, `windows-extras` and `ubuntu` (a skipped job counts as passed; if `changes` fails, everything runs), while pushes to `develop` and manual runs always run everything. `docsizes` always runs (the size-table self-test, plus a check that README.md and CHANGELOG.md exist and are under 512 KB, since the dashboard serves them). Branch protection on `develop` is planned to require the four jobs below green and up to date; until it is on, the merger checks green CI on the PR's latest head by hand (rule 6.2 in AGENTS.md). Jobs:

| Job | Runner | Runs |
|---|---|---|
| `windows-baselines` | Windows | `devtools/fpdump.py --check`, `devtools/checkdump.py --check` (runs `bench_fit.py --selftest`, `--selftest-hard`, `-sast`, `-viz`, `-juiceshop`) |
| `windows-extras` | Windows | `scores.py`, `recorder.py`, `tests/engine_tune.py`, `bench_fit.py --selftest-reasonloop`, `prompts_store` / `modules_store` `--selftest`, `devtools/qctl.py --selftest`, `runqueue.py`, dashboard JS/CSS/HTML syntax via `select_tests.py --check-syntax`, `dashboard.py --selftest` (one retry for the known WinError 10053 flake) |
| `docsizes` | Ubuntu | `devtools/docsizes.py --selftest`; runs on every PR, docs-only included |
| `ubuntu` | Ubuntu | `fpdump --check`, `checkdump --check`, plus the portable extras (scores, recorder, reasonloop, prompts/modules stores, qctl, dashboard syntax). No dashboard self-test (its Control checks are Windows-only), engine_tune, or runqueue |

Left out on purpose (still local): `--selftest-scan` (binds port 18080), `--selftest-scanplus` (needs nmap/nuclei), anything that starts llama-server, and headless Edge uitests.

The merger's follow-up commit runs `devtools/docsizes.py --write`, so the size tables update with every merge; nothing fails CI for drift.

**Offload to agents** (see `AGENTS.md` section 6 and 10.7): hybrid — the selector is the local inner loop so a builder can self-fix in context; CI is the gate for extras the unit did not touch. A unit runs only `select_tests.py --run` for its changed files (no pile-on of CI-covered suites). Before merge, the PR's latest head needs green CI on top of the current `develop`, instead of re-running those suites locally to confirm. If CI is red, re-run the failed jobs once (a pass is a flake: note it); still red, open a thin fix unit with the failing step's log tail pasted (do not resume the finished builder just to replay its context); if the miss belongs in the selector, add a `devtools/test_map.json` rule in that fix. Once per build, the integrator skips CI-covered suites when the push run on `develop`'s final build commit is green, and still runs locally what CI does not cover (browser check, README wrap-up, scan/scanplus when needed).
