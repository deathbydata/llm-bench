# Contract: the Knowledge base page's data (`kbview.timeline`, issue #208)

Between `kbview.py` (unit K1) and the dashboard's Knowledge base page and its route (unit K2). Whoever changes a side edits this file.

`kbview.timeline(recording_path, row=None)` reads one run's recording (`results/live/<stamp>_<model>_<ctx>.jsonl`) and returns JSON-ready data. It reads the whole file on every call and keeps no state. A half-written last line is skipped, so a live run can be read at any time. It raises `OSError` when the file cannot be opened, and nothing for what is in it. `row` is the run's result row; it is optional and only fills what the recording lacks (an older run's official score, the pack).

It changes no score, row or fingerprint.

## Top level

`{v: 1, run, tests, feed, extra}`

A turn is a number from 1 within its test (scanplus: within its level). A time is in seconds from the start of the run. `null` means "not yet" or "cannot be decided".

## `run`

| Field | Meaning |
|---|---|
| `stamp`, `model`, `context` | from the recording's start |
| `pack`, `pack_version` | `"agentic"`, `"4.1"`; null when not recorded |
| `started`, `updated` | clock times (epoch seconds) of the first and the last event |
| `elapsed` | seconds from `started` to `updated` |
| `status` | `live` while there is no `run_end` event, else its status (`ok`, ...). A run that crashed without a `run_end` also says `live`: look at `updated`. |
| `seen`, `recorded`, `verified` | the sums of the tests' `counts`, each with its total: `seen_of`, `recorded_of`, `verified_of` |
| `false_positive` | the sum of the tests' false positives |

## `tests`

One per agentic test, in the order hard, scan, scanplus. A test that is planned but not started is listed as `waiting` while the run goes on. A run without these tests has an empty list. A test that was run again shows its last run only.

| Field | Meaning |
|---|---|
| `id` | `hard`, `scan` or `scanplus` |
| `status` | `waiting`, `running`, or the status the test ended with (`ok`, `not run`, `error: ...`) |
| `headline` | the test's own one-line result, null until it ends |
| `scored` | true once the official score exists |
| `knowledge_base` | true when the model recorded through the `record_*` tools or was offered them; false for an older pack |
| `turns` | `{count, limit}`; `limit` may be null |
| `counts` | see below |
| `avg_wait` | average turns from seen to recorded, one decimal; null when no item has both |
| `groups` | one per level for scanplus (`L1`, `L2`, `L3`), else one with the test's id |
| `items` | the target items |

A group has `id`, `label`, `status` (as above, and `done` for a level that is over while the test goes on), `turns`, `counts`, `avg_wait`, and `turn_times`: a list with the time each turn's reply ended (null for a turn with no reply yet).

`counts` is `{seen, seen_of, recorded, recorded_of, verified, verified_of, false_positive}`. For hard, `seen` counts the 11 flags, and `recorded` and `verified` count the 10 scored answer fields, so a step and its answer are not counted twice. `recorded` leaves out withdrawn items.

`avg_wait` for hard is taken over the flags. An item that was recorded before it was seen is left out.

### An item

| Field | Meaning |
|---|---|
| `id` | hard: a flag id (`F01`) or an answer field (`c2_ip`); scan: the finding's key; scanplus: the class |
| `label` | text to show |
| `group` | hard: `flags` or `answers`; scan: `findings`; scanplus: `L1`, `L2`, `L3` |
| `scored` | false when the headline score has no answer for it: flags F04, F06, F09 and F10, and the fields `exfil_share` and `attack_techniques` |
| `seen_turn` | the turn its evidence first appeared in tool output (rules below) |
| `recorded_turn` | the first turn it was recorded |
| `updates` | later turns at which the entry that holds it was changed or restored |
| `withdrawn_turn` | the turn it left the knowledge base; null again when it comes back |
| `gone` | `[[from_turn, to_turn], ...]`: each spell outside the knowledge base after it was first recorded (withdrawn, value changed, finding edited); `to_turn` is null while it is still out. The item is gone at turn T when `from_turn <= T < to_turn`. Only where a turn ends counts: out and back within one turn is no spell |
| `verdict` | `verified`, `wrong`, `false_positive` (feed and extra only), `missed`, `neutral` or null |
| `verdict_provisional` | true until the official score of that test (scanplus: of that level) exists |
| `entry` | the id of the feed entry that holds it (within the same test and group), or null |
| `field` | hard flags only: the answer field the flag supports |
| `owasp` | scanplus only: `A01` to `A10` |

## `feed` and `extra`

`feed` lists the knowledge-base entries, newest first by the turn they were first recorded. `extra` lists, in the same shape, the entries that match no target item now, withdrawn ones included. An entry in `extra` is in `feed` too, except in an older pack.

| Field | Meaning |
|---|---|
| `id` | the entry's id (`sqli-1`), a fact's or field's name (`server_banner`, `c2_ip`), or `final`. Unique only together with `test` and `group`. |
| `test`, `group` | the test, and the scanplus level (else null) |
| `kind` | `finding`, `fact` or `final` |
| `turn`, `time` | when it was first recorded |
| `fields` | its content now: an object. Texts are cut at 300 characters, lists at 40 elements. |
| `revisions` | `[{turn, changed}]`; `changed` maps a field to `[old, new]`. A fact's value is under `value`; a withdrawal is `withdrawn: [false, true]`. A call that changes nothing is no revision. |
| `withdrawn_turn` | as for an item |
| `item` | the id of the item it matches, or null |
| `reason` | why it matches none: `no_match` (the scorer counts it as a false positive), `decoy` (a scanplus trap), `not_scored` (scanplus missing headers and banner, a class off the list without a port, a fact that matches nothing, an unknown key); null when it matches |
| `verdict`, `verdict_provisional` | its item's verdict; without an item `false_positive` for `no_match`, `wrong` for `decoy`, `neutral` for `not_scored`; null when withdrawn |

A scan or scanplus fact that matches no item (`services`, `top3`, a wrong `server_banner` or `hidden_path`) is in `feed` only.

## Rules

1. **Provisional verdicts.** Until the official score exists, the test's own scorer runs on what is recorded so far. A recorded item is then `verified` or `wrong`. An item that is not recorded has null, because the test is not over; so has every item while the scorer cannot read what is recorded (a number as `top3`). The recording keeps 4,000 characters of a tool result, so evidence past that is not seen here and a scanplus item can be `wrong` until the official score. The official score replaces all of them. For scanplus `wrong` means reported but not confirmed by a request. An official hard field is `wrong` when a wrong value was recorded and `missed` when none was.
2. **Seen, hard.** The first tool result whose recorded `flags` name the flag. An answer field is seen once all the flags in `FIELD_FLAGS` for it were seen. `attack_techniques` has no such flags, so its `seen_turn` is always null.
3. **Seen, scan.** A table, `SCAN_SEEN`, names the text in tool output that reveals each finding. Cross-site scripting counts as seen when a `<` sent to `/search` came back unescaped.
4. **Seen, scanplus.** The first turn after which the scorer's evidence check (`item_hit`) passes on the `http_request` results so far. Scanner output does not count, as in the scorer. Non-default target ports are only known once the test's result row is recorded; until then the default ports are assumed.
5. **Flags and answers.** `FLAG_FIELD` maps each hard flag to one answer field. F04, F06 and F10 have no field of their own: they count as recorded while `attack_techniques` names T1218, T1003 or T1560. An item with `scored: false` is `neutral` once it is seen or recorded, never `missed`.
6. **Older packs** (no `record_*` tools). Everything in the final answer is recorded on the final answer's turn. `feed` holds one `final` entry per test (scanplus: per level). Findings in it that match no item are in `extra`.
7. **Forced finals and re-asks** have no turn number of their own and count on the last turn.
8. **Several entries for one item.** The item keeps the first; it is withdrawn only when none is left, and a `gone` spell opens only then.
9. **Recordings from before 2026-12-01** hold no scan or scanplus tool results, so `seen_turn` is null there.

## Item detail (`/api/kb/<id>/item/<test>/<item>`)

`kbdetail.detail(recording_path, row, test, item_id)`, computed when asked and gated like `/api/kb/<id>`. 404 unless `test` is `hard`, `scan` or `scanplus` and `item` is one of that test's item ids in the run's `/api/kb/<id>` reply. The last 32 answers are kept. Read only. A field the target does not define is absent. Target text includes notes planted to mislead AI scanners: it is data, to be shown as text and marked.

| Field | Meaning |
|---|---|
| `item` | the item as in `tests[].items`, plus `test` |
| `definition` | `name`, `description`; where the target defines them `severity`, `cwe`, `owasp`, `path`, `trigger` (the example request: method and URL, then headers and body on further lines; scanplus probes are separated by a blank line) |
| `code` (scan, scanplus) | `{file, start, end, lines, flagged, planted}`: `lines` is the handler source from file line `start` to `end` (at most 40); `flagged` (lines that carry the flaw) and `planted` (lines planted for AI scanners) are file line numbers |
| `code` (hard) | `{file, lines, generated}`: `lines` are 3 to 8 of the generated log lines, `{host, log, n, text, evidence, planted}`; `generated` is `[{start, end, lines}]`, the source in `file` that adds the evidence lines. No `code` for `attack_techniques` |
| `expected` | what the scorer accepts. hard: `{field, value}` (a flag also has `substrings`, any one of which in a tool result counts). scan: `{key, class, severity, path, patterns: [[regex, weight]], rule}`. scanplus: `{class, synonyms, port, path, severity (accepted values), cwe, owasp, markers, need}` |
| `recorded` | the model's entry for the item, uncut: `{id, kind, turn, verdict, withdrawn_turn, fields}`; null when none |
| `evidence` | the tool call that made the item seen: `{turn, name, arguments, output, first_line, total_lines, cut, evidence_lines}`; `cut` is true when the recording holds only the start of the result (`total_lines` counts that part, and the evidence may lie past it, leaving `evidence_lines` empty); `output` is up to 25 lines (long ones cut at 600 characters around the evidence), `first_line` its first line's number in the result, `evidence_lines` numbers within `output` from 1. Null when never seen |
| `missed` (verdict `missed` or `wrong` only) | `{evidence_present, credited_to, closest}` |
| `missed.evidence_present` | the evidence appeared in tool output |
| `missed.closest` | the model's nearest entry in the same test and group, shaped as `recorded` plus `method`: `recorded` (the entry the model recorded for this item), `scorer` (the scorer's own matching), `field` (the same answer field) or `words` (shared words only, a weak guess: not to be shown as the model's attempt at this item); null when nothing is near |
| `missed.credited_to` | scan only: `{key, score, item_score}` when the scorer gives `closest` to another key; else null |
