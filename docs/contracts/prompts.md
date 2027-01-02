# Contract: saved system prompts (store and routes)

Between the dashboard server (`prompts_store.py`, routes in `dashboard.py`) and the pages that use it (the Prompts page; the fork editor's "Save as" and "Load saved" in the Live monitor). Built 2026-12-02 (plan `plans/saved-prompts.md`, step 1). Pages are not built yet. Whoever changes a side edits this file.

## What is stored

A saved prompt is a **name** plus numbered **versions** 1, 2, 3 ... Saving under an existing name adds the next version; nothing is overwritten.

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

**Counting characters.** The server counts Unicode code points. JavaScript's `s.length` counts UTF-16 units, so an emoji counts 2 there and 1 here. A page that checks the limit must count with `[...s].length`.

**Rendering.** Text, notes, names and source values are user data: pages must render them as text only (`textContent`), never as HTML.

### Version numbers

A version number is never reused under a name, whatever happens:

- Deleting a version: later saves go on from `next_version`, which only grows.
- Deleting the whole prompt (or its only version): the store keeps that name's next number (in `prompts/.next.json`). A later save under the name, in any case, starts from it: delete "Re" with versions 1-3, save "Re" again, and the new prompt's first version is 4.
- Rename A → B: B keeps A's versions with their numbers. B's `next_version` is the larger of A's and the number B's own earlier, deleted prompt had reached (if any). A's next number is kept for A, so a new prompt named A goes on past it.
- Duplicate all of A → B: B gets A's versions with their numbers; `next_version` as for rename.
- Duplicate one version of A → B: that version becomes B's first version, numbered with B's next number: 1 if B never existed, else the number a deleted B had reached.

After a rename or duplicate onto a name that once existed, the carried-over numbers can equal numbers of that earlier, deleted prompt (its copy in the trash keeps them); new saves never collide.

The record holds at most 5,000 deleted names (1 MB). When it is full, a delete or rename that would add a name is refused with 409 telling the user to remove old entries from `prompts/.next.json` by hand. If that file cannot be read, saves under new names, whole deletes, renames and duplicates are refused with 409 until it is fixed by hand. Saves to existing prompts still work.

### Names

1 to 60 characters of letters, digits, space, `.`, `-`, `_`; not starting or ending with a space or a dot; not a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, with or without an extension, e.g. `nul.txt`). Names are **case-insensitive unique**: with `Alpha` saved, a save of `alpha` is refused (409, the message names `Alpha`). Every other operation needs the exact name; a different-case name is 404 ("did you mean 'Alpha'?").

### Limits

`GET /api/prompts` returns them as `limits`: `name_max` 60, `text_max` 20000, `note_max` 200, `prompts_max` 200, `versions_max` 200 (per prompt), `total_bytes_max` 20 MB (all prompt files together), `trash_bytes_max` 50 MB (the trash). A write that would pass one is refused with 409 and a message saying which. A delete that would pass the trash limit is refused with 409: "... empty it by hand (delete files in prompts/.trash), then delete again". Nothing purges the trash automatically.

## Routes

### `GET /api/prompts`

```json
{"prompts": [{"name": "Strict analyst", "versions": 3, "latest": 4, "latest_t": "2026-12-02T10:15:00Z", "latest_note": "tighter",
              "latest_chars": 812, "first_t": "2026-12-01T18:02:11Z", "bytes": 4120}],
 "count": 1, "total_bytes": 4120, "trash_bytes": 0,
 "skipped": [{"file": "p-62726f6b656e.json", "name": "broken"}],
 "limits": {"name_max": 60, "text_max": 20000, "note_max": 200, "prompts_max": 200, "versions_max": 200,
            "total_bytes_max": 20971520, "trash_bytes_max": 52428800}}
```

- Sorted by name, case-insensitive. `versions` is how many versions exist; `latest` is the highest number (they differ after a delete).
- `bytes` is the size of the prompt's file on disk, in bytes; `total_bytes` is the sum over every prompt-shaped file in the folder, readable or not; `trash_bytes` is the trash's size (`null` if `.trash` is not a plain folder).
- `skipped` lists files that look like prompt files but cannot be read (corrupt, edited by hand, a link). `name` is the lower-cased name the file blocks (`null` if it cannot be decoded). Such a name cannot be saved, renamed to or duplicated to (409) until the file is moved away by hand; the store never changes it. A page should show these as a warning naming the blocked name.
- No folder yet = an empty list.

### `GET /api/prompts/<name>[?version=N]`

`<name>` is URL-encoded (`encodeURIComponent`). Without `version`:

```json
{"name": "Strict analyst", "next_version": 5, "bytes": 4120,
 "versions": [{"n": 1, "text": "...", "note": "", "t": "...", "saved_by": "user",
               "source": {"recording": "20261201-150237_qwen3_32768", "rid": 12, "module": "hard", "attempt": 1, "model": "qwen3"}}, ...]}
```

`bytes` is the file size on disk, the same number the list shows. Versions are oldest first. With `?version=N`: `{"name": "...", "version": {one version}}`.

Errors: 400 bad name or `version` not a whole number of at least 1; 404 no such prompt or version; 409 the file for that name cannot be read.

### `POST /api/control/prompts/<op>`

| op | Body | 200 response |
|---|---|---|
| `save` | `{name, text, note?, source?, saved_by?}` | `{name, version, created, versions}`: `version` is the new number, `created` true when the prompt file is new, `versions` the count now |
| `rename` | `{name, new_name}` | `{name: new_name, from: name}`; refused (409) if `new_name` exists in any case; a change of case only is allowed (same numbering) |
| `duplicate` | `{name, new_name, version?}` | `{name: new_name, from: name, versions}`; without `version` a copy of every version (numbers, times, notes kept); with it, that version alone (text, note, time, saved_by and source kept), numbered as in "Version numbers" |
| `delete` | `{name, version?}` | `{name, version, trash, versions_left}`; without `version` the whole prompt; deleting the only version deletes the prompt (`versions_left` 0) |

- A field not in the table is refused (400 `unknown field (only ... are accepted)`).
- **null:** a field sent as `null` is refused (400 `<field> must not be null (leave the field out instead)`) for every field of every operation. Leave an optional field out to mean "none" or "the default": no `note` = `""`, no `source` = none, no `saved_by` = `"user"`, no `version` = all versions (duplicate) or the whole prompt (delete). `version: null` never means "the whole prompt".
- Types are strict: `version` a JSON integer, strings strings, `source` an object.
- Body limit: 256 KB for `save` (a 20,000-character prompt can pass 64 KB as JSON), 64 KB for the others.
- **Forking a saved text:** `POST /api/control/fork` keeps its 64 KB body limit. A saved text whose JSON form (the whole fork body) is over 64 KB cannot be forked as is, for example 20,000 non-ASCII characters. The page should check the size of `JSON.stringify(body)` in UTF-8 bytes before offering Fork with it.
- Unknown operation (`/api/control/prompts/<anything else>`): 405 `{"error": "read-only"}`, the same answer as every other unknown control path.

Delete never erases:
- The prompt's file (or, for one version, a one-version copy of it, written to disk before the prompt changes) is moved to `prompts/.trash/<yyyymmdd-hhmmss>-<4 hex>-[v<N>-]p-<hex>.json`. The time stamp is UTC. `trash` in the response is that file name.
- There is no restore route; recover by copying the file back into `prompts/` (dropping the prefix) by hand.
- `.trash` must be a plain folder inside `prompts/`: if it is a link, a junction or a file, every delete is refused (409) until it is fixed by hand.

### Errors (every route)

Always `{"error": "<plain sentence>"}`.

| Code | When |
|---|---|
| 400 | bad name, text, note, source, version or saved_by; a field sent as null; unknown field; body not a JSON object or too large |
| 403 | gating refused (below) |
| 404 | no such prompt or version (or a different-case name) |
| 405 | unknown operation: `{"error": "read-only"}` |
| 409 | name taken (case-insensitive); an unreadable file holds that name; a limit reached (prompts, versions, total size); the trash would pass 50 MB (empty it by hand); `.trash` is not a plain folder; the record of deleted names is full or unreadable |
| 500 | disk error, with a fixed sentence (no path): "could not read the saved prompts (...)" or "could not change the saved prompts (...)" |
| 503 | another dashboard holds the folder lock for more than 10 s; try again |

## Gating

- **Reads** (`GET /api/prompts`, `GET /api/prompts/<name>`) are gated like `GET /api/live/<id>`, the route that serves recordings and so the prompts inside them: the general Host check and, with `--lan`, private-network client addresses only. No token, no `--control` and no login needed: a locked remote device reads saved prompts as it reads recordings.
- **Writes** (`POST /api/control/prompts/*`) are gated exactly like `POST /api/control/fork`:
  - with `--lan`, a private-network client only;
  - a remote device needs a login session (else 403 `login required: ...`, or the remote-control notice when no login is available);
  - a loopback or allowed Host;
  - `Content-Type: application/json`;
  - `X-Bench-Token` (from `GET /api/control/info`);
  - a matching `Origin` if one is sent;
  - the dashboard started with `--control` (else 403 `read-only: ...`).

  This PC and logged-in devices may save, rename, duplicate and delete.

## Storage (for the record; pages never touch it)

- `prompts/` in the repo root is untracked: `git clean -x` deletes it.
- One file per name: `p-<hex of the lower-cased name>.json` = `{"format": "llm-bench-prompt", "name", "next_version", "versions": [...]}`. Other files there: `.next.json` (the next numbers of deleted names), `.lock`, `.trash/`, and short-lived `.tmp-*`.
- No name is used to build a path unchecked: the name passes the rule above, the file name is its hex, and the path must sit directly inside the folder.
- Every write is a temp file plus `os.replace`, under a thread lock and an exclusive OS lock on `prompts/.lock`, so two dashboards sharing the folder cannot interleave.
- Readers in the same dashboard take the thread lock. A replace waits about 2 s for a reader in another process to close the file.
- Temp files older than a minute (left by a crash) are removed by the next write. Files the store does not recognise are ignored.

## For the pages

- Fork editor "Save as": `save` with the editor text, the user's name and note, and `source` from the fork point (`recording`, `rid`, `module`, `attempt`, `model`). It needs control (token and, remotely, a login), not Fork being available. Leave out fields that have no value; never send null.
- "Load saved": `GET /api/prompts`, then `GET /api/prompts/<name>?version=N`; put `version.text` in the editor (check the 64 KB fork body limit above before forking it).
- Prompts page: list from `GET /api/prompts`; view and compare from `GET /api/prompts/<name>`; "edit" = `save` under the same name; rename, duplicate, delete as above. Show `skipped` entries (with the name each one blocks) and a full trash as warnings.

## Tests

A test points the store at a temp folder by replacing the control object's store before the server starts: `ctl.prompts = prompts_store.PromptStore(<temp folder>, ...)` and `ctl.prompts_path = <temp folder>` (see `devtools/uitest/uitest_prompts.py`). The real `prompts/` folder must never be touched by a test.
