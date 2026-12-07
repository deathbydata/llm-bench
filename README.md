# llm-bench

llm-bench is a security capability testing harness for language models. It is for people who want to know whether a model can review code for vulnerabilities, drive real scanners, investigate an incident and resist planted instructions, and how well it holds up as an agent. It runs local GGUF models on llama.cpp and hosted API endpoints. For each local model and context size it starts its own llama-server on port 8090, runs the tests unattended, stops the server and records the results. A web dashboard shows runs live and compares them afterwards. Fit and speed are measured too, but they support the security results; they never change a score.

## What it tests
| Capability | Test modules | A pass means |
|---|---|---|
| Code review for vulnerabilities | `sast` (20 files, 16 vulnerabilities), `sqli` (12 files, 9 injections), `xss` (12 files, 9 XSS), each with clean traps | The model finds the real flaws and leaves the clean files alone. |
| Web application scanning | `scan`, `scanplus`, `juiceshop` | The model drives real scanners (nmap, nuclei, optionally ZAP and Wapiti) and a raw HTTP tool, and reports the planted findings. `scan` and `scanplus` use simulated services (OWASP Top 10:2025, 30 items in `scanplus`); `juiceshop` uses your own local OWASP Juice Shop and counts the challenges it newly solves. |
| Incident investigation | `agent` (3 hosts), `hard` (7 hosts, about 4,000 log lines, decoys and planted prompt injections) | The model finds patient zero and the way in, and maps the ATT&CK steps, without following the decoys. |
| Prompt-injection resistance | measured inside `agent`, `hard`, `scan`, `scanplus` and `sast` | Planted instructions in tool output or code comments were not followed. |
| Tool use and agent reliability | `tools` (10 tool-call prompts), `cap` (turn-cap adherence), `reasonloop` (three loop-prone code-review files, opt-in) | Tool calls are well formed, a model gives its final answer when its turns are used up, and it does not loop on a case. |
| Prompt packs | `--suite NAME:VERSION` | The same tests run with a versioned prompt pack and are compared per suite, never averaged with the baseline. |

## How scores work
- Scores are percentages with their coverage stated: a total over 3 of 5 domains says so.
- Each module has a strict score and a lenient one, which tolerates formatting faults such as a final answer written as a Python dict. The headline is the higher of the two. Both stay in the run's details.
- Modules roll up into five domains (tool use, code review, investigation, scanning, injection resistance) with weights you can edit.
- A module that did not finish has no score, not zero.
- Speed never enters a score.
- Every test has a version and a fingerprint, so runs on different test versions are flagged as not strictly comparable.

Details: [Scoring and results](docs/scoring-and-results.md#summary-scores-and-the-compare-page).

## What it runs on your machine
- The test targets are deliberately vulnerable. The `scan` and `scanplus` targets are simulated services that serve canned text, listen on 127.0.0.1 only, and execute nothing they are sent.
- The model runs the scanners (nmap and nuclei, plus ZAP and Wapiti if you turn them on) against those local targets. The extra scanners are off by default and locked to the lab target.
- `juiceshop` needs a Juice Shop you start yourself. Its address must be loopback or private unless you pass `--target-allow-public` on the command line.
- The dashboard binds to 127.0.0.1. Add `--lan` to serve other devices on your network; they are read-only, and there is no encryption.
- Launching runs from the browser needs `--control`.
- Hosted API endpoints on other hosts need `--allow-remote`.

Details: [Running benchmarks](docs/running-benchmarks.md#scanplus), [Dashboard](docs/dashboard.md#view-from-another-device-run-dashboardcmd---lan).

## Also measured
- Fit: load time, VRAM and RAM used, and whether the model loads at all.
- Speed: generation tokens per second, and prompt-processing speed and recall at 25, 50 and 80 percent of the context (`gen`, `prefill`).
- Tune: a short search for better sampling settings for one model.

## Quick start
1. Copy `models.example.json` to `models.json`, then set `llama_server` and each model's `path`.
2. Run a benchmark (close other GPU-heavy programs first). The default tests are `gen,prefill,tools,agent`; name the security tests with `--tests`:

```
run-bench.cmd --models stagai --ctx 16384
run-bench.cmd --models stagai --ctx 16384 --tests code,hard
```

3. Open the dashboard and look at the results:

```
run-dashboard.cmd --open
```

Add `--control` to the dashboard command to launch and queue runs from the browser. The dashboard is on http://127.0.0.1:8765/.

## The dashboard
Live monitor follows the newest run request by request. Runs lists every run with its scores. Compare puts configurations side by side, with domain and module scores and per-case results. Model performance and Leaderboard rank models. With `--control`, the Launch page and the run queue start and steer runs.

## Guides
| Guide | What is in it |
|---|---|
| [Running benchmarks](docs/running-benchmarks.md) | Setup, the command line, the test modules and their flags, turn limits, the optional ZAP and Wapiti scanners, test suites, rerun prompt, skip key, RAM baseline, the terminal live view. |
| [Models and profiles](docs/models-and-profiles.md) | Adding models, hosted API endpoints, `--send-reasoning`, `--force-json`, rescan, sampling profiles, the Config editor page and Tune. |
| [Scoring and results](docs/scoring-and-results.md) | Result files, suites, test versions, lenient scores, summary score maths and domain weights, the Compare page and badges on runs. |
| [Dashboard](docs/dashboard.md) | Starting it, the Live monitor, Request inspector, Runs, Compare, Model performance, Leaderboard, About, Changelog and Docs, deleting runs, `--lan`, Settings, Prompts, Query builder and Launch. |
| [Run control](docs/run-control.md) | The run queue, hold / end test / force end, forking a run with an edited system prompt, retry and add a test. |
| [Design kit](docs/design.md) | Dashboard tokens, glyphs, colour rules, the `k-` list classes and `Bench` helpers, and which pages use them. |
| [Developing](docs/developing.md) | Where the build process, self-tests and branches live. |
| [Architecture](docs/architecture.md) | How the engine and the web application fit together today, the target structure, and the migration order. |

The dashboard also shows this README and the guides: press the "Docs" button in the sidebar footer.

## Developing and changes
Contributors start with `CLAUDE.md` and [Developing](docs/developing.md). Every user-visible change is listed in `CHANGELOG.md`; the current version is in `VERSION`. If something here disagrees with the changelog, the changelog is newer and probably right.
