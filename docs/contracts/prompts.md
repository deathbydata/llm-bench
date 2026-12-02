# Contract: saved system prompts (store and routes)

Between the dashboard server (`prompts_store.py`, routes in `dashboard.py`) and the pages that use it (the Prompts page; the fork editor's "Save as" and "Load saved" in the Live monitor). Built 2026-12-02 (plan `plans/saved-prompts.md`, step 1). Pages are not built yet. Whoever changes a side edits this file.

## What is stored

A saved prompt is a **name** plus numbered **versions** 1, 2, 3 ... Saving under an existing name adds the next version; nothing is overwritten. A version number is never reused, even after that version is deleted (`next_version` only grows).

A version:

| Field | Type | Notes |
|---|---|---|
| `n` | int | version number, from 1 |
| `text` | string | 1 to 20,000 characters (`limits.text_max`; the fork editor's limit, `FORK_MAX_SYSTEM`), no NUL |
| `note` | string | one line, 0 to 200 characters; `""` when none was given |
| `t` | string | saved time, UTC ISO, e.g. `2026-12-02T10:15:00Z` |
| `saved_by` | string | `"user"` or `"agent"`, as the run queue's `added_by` (sent by the caller, default `"user"`) |
| `source` | object | present only when given: where the text came from (all keys optional, see below) |

`source` keys: `recording` (a recording id, the same rule as `/api/live/<id>`), `rid` (request id, int 0 to 10^9), `module` (test name, 1-40 of `a-z 0-9 _`, starting with a letter), `attempt` (int 1 to 10^6), `model` (1-120 of letters, digits, `. _ + : @ / -`, starting with a letter or digit). Numbers must be real JSON integers (not `"3"`, `3.0` or `true`). Any other key is refused. `{}` is stored as no source.

### Names

1 to 60 characters of letters, digits, space, `.`, `-`, `_`; not starting or ending with a space or a dot; not a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, with or without an extension, e.g. `nul.txt`). Names are **case-insensitive unique**: with `Alpha` saved, a save of `alpha` is refused (409, the message names `Alpha`). Every other operation needs the exact name; a different-case name is 404 ("did you mean 'Alpha'?").

### Limits

`GET /api/prompts` returns them as `limits`: `name_max` 60, `text_max` 20000, `note_max` 200, `prompts_max` 200, `versions_max` 200 (per prompt), `total_bytes_max` 20 MB (all prompt files together). A write that would pass one is refused with 409 and a message saying which. The trash does not count.

## Routes

### `GET /api/prompts`

```json
{"prompts": [{"name": "Strict analyst", "versions": 3, "latest": 4, "latest_t": "2026-12-02T10:15:00Z", "latest_note": "tighter",
              "latest_chars": 812, "first_t": "2026-12-01T18:02:11Z", "bytes": 4120}],
 "count": 1, "total_bytes": 4120, "skipped": [], "limits": {"name_max": 60, "text_max": 20000, "note_max": 200,
 "prompts_max": 200, "versions_max": 200, "total_bytes_max": 20971520}}
```

Sorted by name, case-insensitive. `versions` is how many versions exist, `latest` the highest number (they differ after a delete). `bytes` is the prompt's file size; `total_bytes` the sum over the folder. `skipped` lists file names in the folder that look like prompt files but cannot be read (corrupt or edited by hand); they are left alone and their names cannot be saved to until moved away by hand. No folder yet = an empty list.

### `GET /api/prompts/<name>[?version=N]`

`<name>` is URL-encoded (`encodeURIComponent`). Without `version`:

```json
{"name": "Strict analyst", "next_version": 5, "bytes": 4120,
 "versions": [{"n": 1, "text": "...", "note": "", "t": "...", "saved_by": "user",
               "source": {"recording": "20261201-150237_qwen3_32768", "rid": 12, "module": "hard", "attempt": 1, "model": "qwen3"}}, ...]}
```

Versions are oldest first. With `?version=N`: `{"name": "...", "version": {one version}}`.

Errors: 400 bad name or `version` not a whole number of at least 1; 404 no such prompt or version; 409 the file for that name cannot be read.

### `POST /api/control/prompts/<op>`

| op | Body | 200 response |
|---|---|---|
| `save` | `{name, text, note?, source?, saved_by?}` | `{name, version, created, versions}`: `version` is the new number, `created` true when the name is new, `versions` the count now |
| `rename` | `{name, new_name}` | `{name: new_name, from: name}`; refused (409) if `new_name` exists in any case; a change of case only is allowed |
| `duplicate` | `{name, new_name, version?}` | `{name: new_name, from: name, versions}`; without `version` an exact copy (same numbers, times, notes); with it, that version becomes version 1 of the new prompt (text, note, time, saved_by and source kept) |
| `delete` | `{name, version?}` | `{name, version, trash, versions_left}`; without `version` the whole prompt; deleting the only version deletes the prompt (`versions_left` 0) |

A field not in the table is refused (400 `unknown field (only ... are accepted)`). Types are strict: `version` a JSON integer, strings strings, `source` an object. Body limit: 256 KB for `save` (a 20,000-character prompt can pass 64 KB as JSON), 64 KB for the others.

Delete never erases: the prompt's file (or, for one version, a one-version copy) is moved to `prompts/.trash/<yyyymmdd-hhmmss>-<4 hex>-[v<N>-]p-<hex>.json`; `trash` in the response is that file name. There is no restore route; recover by copying the file back into `prompts/` (dropping the prefix) by hand. Nothing purges the trash.

### Errors (every route)

Always `{"error": "<plain sentence>"}`.

| Code | When |
|---|---|
| 400 | bad name, text, note, source, version or saved_by; unknown field; body not a JSON object or too large |
| 403 | gating refused (below) |
| 404 | no such prompt or version (or a different-case name) |
| 409 | name taken (case-insensitive); an unreadable file holds that name; a limit reached (prompts, versions, total size) |
| 500 | disk error |
| 503 | another dashboard holds the folder lock for more than 10 s; try again |

## Gating

- **Reads** (`GET /api/prompts`, `GET /api/prompts/<name>`) are gated like `GET /api/live/<id>`, the route that serves recordings and so the prompts inside them: the general Host check and, with `--lan`, private-network client addresses only. No token, no `--control` and no login needed: a locked remote device reads saved prompts as it reads recordings.
- **Writes** (`POST /api/control/prompts/*`) are gated exactly like `POST /api/control/fork`: private-network client (with `--lan`); a remote device needs a login session (else 403 `login required: ...`, or the remote-control notice when no login is available); loopback or allowed Host; `Content-Type: application/json`; `X-Bench-Token` (from `GET /api/control/info`); a matching `Origin` if one is sent; the dashboard started with `--control` (else 403 `read-only: ...`). This PC and logged-in devices may save, rename, duplicate and delete.

## Storage (for the record; pages never touch it)

`prompts/` in the repo root (git-ignored), one file per name: `p-<hex of the lower-cased name>.json` = `{"format": "llm-bench-prompt", "name", "next_version", "versions": [...]}`. No name is used to build a path unchecked: the name passes the rule above, the file name is its hex, and the path must sit directly inside the folder. Every write is a temp file plus `os.replace`, under a thread lock and an exclusive OS lock on `prompts/.lock`, so two dashboards sharing the folder cannot interleave. Other files in the folder are ignored.

## For the pages

- Fork editor "Save as": `save` with the editor text, the user's name and note, and `source` from the fork point (`recording`, `rid`, `module`, `attempt`, `model`). It needs control (token and, remotely, a login), not Fork being available.
- "Load saved": `GET /api/prompts`, then `GET /api/prompts/<name>?version=N`; put `version.text` in the editor.
- Prompts page: list from `GET /api/prompts`; view and compare from `GET /api/prompts/<name>`; "edit" = `save` under the same name; rename, duplicate, delete as above. Show `skipped` files as a warning.
