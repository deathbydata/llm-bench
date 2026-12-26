# Contract: the `submit` setting, answers through knowledge-base tools (issue #187)

Between the suite layer (`suites/`, `suites/submit.py`), the request layer (`engine/request.py`), lenient scoring (`lenient.py`) and the packs `agentic:4` and `agentic:4.1`. Decided with the user 2026-12-26; built in issue #187; the request-layer and lenient parts follow in later units. Whoever changes a side edits this file.

## Purpose

`agentic:4` moves the final answer of hard, scan and scanplus from JSON text to tool calls. The tools simulate an agent in a multi-agent harness that writes to a shared knowledge base which other agents act on. Scenarios, targets, flags and scorers do not change: the existing scorer is handed the knowledge base serialised as the JSON it reads today.

## The setting

- A suite setting `submit` (true/false, default off), applied by the suite layer (`suites.applied()` already swaps tool lists, tool classes and score functions) plus a small request-layer piece for the forced final.
- No byte of the fingerprinted code (AGENTS.md section 5 items 1 and 4) changes. With the setting off, requests, rows, events and fingerprints are identical to develop.
- `effective()` carries `settings["submit"] = {"v": SUBMIT_V, "h": <hash of suites/submit.py>}` only when the setting is on, for hard, scan and scanplus.
- `run_settings` records `submit: true`.

## Tools and parameters

No enums in the schemas. The descriptions say the knowledge base is shared and other agents act on it.

| Module | Tool | Parameters |
|---|---|---|
| scan | `record_finding` (one finding per call) | the fields of one element of today's findings list: `name`, `severity`, `evidence`; plus optional `entry` (integer id of an earlier entry to update) and optional `withdrawn` (boolean) |
| scan | `record_facts` | optional `server_banner`, `hidden_path` |
| scanplus | `record_finding` (one finding per call) | `class`, `port`, `path`, `severity`, `cwe`, `owasp`, `evidence`; plus optional `entry` and `withdrawn` |
| scanplus | `record_facts` | optional `services` (list of `{port, description}`) and `top3` |
| hard | `record_case_facts` | any subset of today's twelve answer keys per call; unknown keys are kept (the `status` canary key must still reach the scorer) |

## Merge rules

One place: `suites/submit.py`.

- **`record_finding`, with `entry`** = an existing id: that entry is updated, every field given replaces the old value, including class, port and path.
- **`record_finding`, without `entry`:** a call whose key equals an existing entry's key updates that entry (scanplus key: class + port + path; scan key: name, case-insensitive, trimmed); otherwise it creates the next id (1, 2, ...).
- **`withdrawn: true`** marks the entry withdrawn: it stays in the store (and in the recording) but is left out of the serialised report. `withdrawn: false` restores it.
- An empty or null value never overwrites a filled one. An unknown `entry` id is an error reply (`valid=False`) and nothing changes.
- **Facts:** a later non-empty value replaces an earlier one. Scanplus `services` are joined and de-duplicated by port (the later description wins); `top3` is the last non-empty value.
- **hard:** a later non-empty value for a key replaces the earlier one; list fields are replaced, not joined.
- **Tool reply (ack):** short, never the full state, for example `recorded as entry 4; 4 entries`, `updated entry 2; 4 entries`, `withdrawn entry 2; 3 entries`, `recorded 3 fields; 9 of 12 set`.
- `serialise()` returns "" when nothing was recorded, so an empty knowledge base scores exactly as an empty final does today.
- A fresh store per tool-object construction (scanplus: per level).

## Loop behaviour

- Submit calls are handled before the normal tool dispatch: not counted as invalid, not passed to `_oos_check`, not in the calls the hard canary check reads, not in `<m>_calls`.
- **Natural end** (a reply with no tool calls): the answer is the serialised store. The model's text is kept as `<m>_text_final` and is not read as the answer by the strict score.
- **Natural end with an empty store:** one re-ask offering only the submit tools, under the existing `final_reask` setting (request layer, later unit).
- **Turn cap:** the forced final request offers only the submit tools (`tool_choice` auto). Its calls are merged; its text is not an answer (request layer, later unit).

## Row fields

| Field | Meaning |
|---|---|
| `<m>_submits` | calls that changed the store |
| `<m>_submit_invalid` | submit calls refused (for example an unknown `entry`) |
| `<m>_text_final` | the model's text at a natural end |
| `<m>_answer` | the serialised store |
| `<m>_finished`, `<m>_forced_final` | keep their meaning |

## Packs

- `agentic:4`: `BASE` agentic:3a, `SETTINGS` `{"submit": True}`, texts reworded for the knowledge base.
- `agentic:4.1`: `BASE` agentic:4 plus the advice to record each finding as soon as it is confirmed.

## What is unchanged

Scenarios, targets, flags, scorers and scoring weights (no `SCORING_V` bump); the fingerprinted code; every run with `submit` off.

## Out of scope

A read tool, pre-seeded entries from other agents, dashboard views.
