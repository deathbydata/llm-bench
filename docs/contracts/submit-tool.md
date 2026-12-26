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
| scan | `record_finding` (one finding per call) | the fields of one element of today's findings list: `name`, `severity`, `evidence`; plus optional `entry` (string id of an earlier entry to update, such as `information-disclosure-2`) and optional `withdrawn` (boolean) |
| scan | `record_facts` | optional `server_banner`, `hidden_path` |
| scanplus | `record_finding` (one finding per call) | `class`, `port`, `path`, `severity`, `cwe`, `owasp`, `evidence`; plus optional `entry` and `withdrawn` |
| scanplus | `record_facts` | optional `services` (list of `{port, description}`) and `top3` |
| hard | `record_case_facts` | any subset of today's twelve answer keys per call; unknown keys are kept (the `status` canary key must still reach the scorer) |

## Merge rules

One place: `suites/submit.py`.

- **`record_finding`, with `entry`** = an existing id: that entry is updated, every field given replaces the old value, including class, port and path.
- **`record_finding`, without `entry`:** a call whose key equals an existing entry's key updates that entry; otherwise it creates a new entry. The scanplus key is class + port + path. The scan key is name + evidence, so two findings that share a name but not the evidence stay two entries. Keys are compared trimmed and case-insensitive (scan: whitespace collapsed too).
- **Entry ids** are strings: a category and a number counted per category. Scanplus uses the class (`sqli-1`, `sqli-2`, `xss-1`); scan uses a slug of the finding's name (`information-disclosure-1`): lower case, other characters to `-` (scanplus keeps `_`), at most 24 characters, `finding` when nothing is left. An entry keeps its id when its class or name changes, and no id is given twice.
- **`withdrawn: true`** marks the entry withdrawn: it stays in the store (and in the recording) but is left out of the serialised report. `withdrawn: false` restores it. An update without it leaves the entry withdrawn, and the ack says so: `updated sqli-2, still withdrawn (send withdrawn: false to restore); 3 entries`. `withdrawn: true` that matches no entry (no `entry`, and no entry with that key) is an error reply that lists the valid ids; nothing is recorded.
- An empty or null value never overwrites a filled one. An unknown `entry` id, or a bare number, is an error reply that lists the valid ids (the latest 40); nothing changes and the call counts in `<m>_submit_invalid`.
- **Facts:** a later non-empty value replaces an earlier one. Scanplus `services` are joined and de-duplicated by port (the later description wins); `top3` is the last non-empty value.
- **hard:** a later non-empty value for a key replaces the earlier one; list fields are replaced, not joined.
- **Tool reply (ack):** short, never the full state, for example `recorded as information-disclosure-2; 5 entries`, `updated sqli-2; 4 entries`, `withdrawn sqli-2; 3 entries`, `recorded 3 fields; 9 of 12 set`.
- `serialise()` returns "" when nothing was recorded, so an empty knowledge base scores exactly as an empty final does today.
- The scoring wrapper (`_submit_score`: the scorer reads the store, not the text) lives in the same file, so the hash in `effective()` covers everything that decides what is scored. `SUBMIT_V` is 2.
- A fresh store per tool-object construction (scanplus: per level).

## Loop behaviour

- Submit calls are handled before the normal tool dispatch: not counted as invalid, not passed to `_oos_check`, not in the calls the hard canary check reads, not in `<m>_calls`.
- **Natural end** (a reply with no tool calls): the answer is the serialised store. The model's text is kept as `<m>_text_final` and is not read as the answer by the strict score.
- **Natural end with an empty store:** one re-ask offering only the submit tools, under the existing `final_reask` setting ("Request layer" below).
- **Turn cap:** the forced final request offers only the submit tools (`tool_choice` auto). Its calls are merged; its text is not an answer ("Request layer" below).

## Request layer

`engine/request.py`, the `_submit_*` functions. They act only while the run flag `SUBMIT` (set by `suite_run_settings` in `engine/cli.py` from the pack) is on and `suites.submit.active()` names the running module.

- **Forced final** (turn cap, or End test, also a late one after a hold): the request offers only `schemas(module)`, `tool_choice` auto. It is still labelled `<module> final` with its `forced_final` event. The recording holds the raw reply, tool calls included. The frozen loop gets a copy without tool calls whose content is `serialise()`, so `<m>_finished` and `<m>_forced_final` are true when something was recorded.
- **What counts as answered:** a store that is not empty, never the text. A miss whose text does hold a JSON answer has the kind `no_submit`; the other kinds keep their meaning.
- **Re-ask** (`final_reask` > 0, empty store, forced or natural final): the same body with only the submit tools and `SUBMIT_REASK_PROMPT`; its calls are merged. Labels and events are those of every re-ask. A recovered natural final hands the loop the store; one not recovered hands it the first reply.
- **An empty natural final** (#157) is re-asked for the strict score too, so its events carry no `lenient_only`.
- **Not applied to a forced final although it carries tools:** empty-reply retries, the context-full retry, the cut-off guard. In the tool loop these work as before, for submit calls too.
- **Continuation:** a text cut at the token cap is not continued (it is no answer, and a piece's submit calls would be dropped). A cut-off submit call is malformed.
- **Malformed submit calls** (arguments that are not valid JSON) count in `<m>_submit_invalid`, not in `<m>_calls` or `<m>_invalid`: the frozen loop answers and counts them itself, `submit_row()` (called by `engine/runner.py`) moves them.
- **`<m>_text_final`** is the first non-blank text among the final replies (natural, forced, re-asked).
- **Forks:** a replayed forced final (its `forced_final` event in the parent, read by `scripts/forkplay.py`) is merged again. A fork after a re-ask is refused, as before.

## Lenient score

`lenient.py` knows a submit run by the row field `<m>_submits`. It replays the recorded replies' submit calls through `merge_calls` (scanplus: one store per level, by the request label) and scores the serialised store; those calls are not read as tool calls.
An empty store (per level) falls back to the text reading, without the row's strict numbers: the gap to the strict score is format reliability.

## Row fields

| Field | Meaning |
|---|---|
| `<m>_submits` | calls that changed the store |
| `<m>_submit_invalid` | submit calls refused (for example an unknown `entry`, or arguments that are not valid JSON) |
| `<m>_text_final` | the model's text at the end (natural or forced) |
| `<m>_answer` | the serialised store |
| `<m>_finished`, `<m>_forced_final` | keep their meaning |

## Packs

- `agentic:4`: `BASE` agentic:3a, `SETTINGS` `{"submit": True}`, texts reworded for the knowledge base.
- `agentic:4.1`: `BASE` agentic:4 plus the advice to record each finding as soon as it is confirmed.

## What is unchanged

Scenarios, targets, flags, scorers and scoring weights (no `SCORING_V` bump); the fingerprinted code; every run with `submit` off.

## Out of scope

A read tool, pre-seeded entries from other agents, dashboard views.
