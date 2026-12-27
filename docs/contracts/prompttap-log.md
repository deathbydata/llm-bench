# Contract: the prompttap log and its routes (issue #212)

Between `prompttap.py` (writes the log), the dashboard's routes in `dashboard.py` and the Prompt stream page (`dashboard/pages/tap.js`). Whoever changes a side edits this file.

## File

One file per tap session: `taps/<YYYYmmdd-HHMMSS>_<label>.jsonl` (`-2` is added when the name is taken). One JSON object per line, appended whole, so a reader only has to wait for the end of the last line. `ev` is always the first key; `t` is clock time in epoch seconds.

Requests can overlap: match a `response` or an `error` to its `request` by `id`, never by position. A request that is still running has neither yet.

## Events

| `ev` | Fields |
|---|---|
| `tap_start` | `upstream` (host, port and path; no scheme, query or credentials), `bind`, `port`, `name`, `version` (`"1"`) |
| `blob` | `hash`, `kind` (`system` or `tools`), `text`: the full system prompt, or the tool definitions as JSON text. Once per hash, always before the first `request` that names it. |
| `request` | `id` (from 1), `method`, `path` (no query), `bytes` (body length). With a JSON body also `model`, `messages`, `params` and `session`, and `system` and `tools` when present. A body that is not JSON has its length only. |
| `response` | `id`, `status`, `bytes`, `content`, `reasoning`, `tool_calls` (`[{id, name, arguments}]`, `arguments` is text), `finish_reason` (or null), `usage` (the server's object, or null), `timings` when the server sent them, `error` (the endpoint's own error text) when it sent one, `ttfb_ms`, `ms`, and `partial: true` when the reply was cut off |
| `error` | `id`, `kind`, `message` |

- `request.messages`: the whole history the harness sent, every time. Each has `role` and `content` (text, null, or a list of parts as sent), plus `name`, `tool_call_id`, `tool_calls` (as sent: `[{id, type, function: {name, arguments}}]`), `reasoning_content` or `reasoning` when present. A system prompt in first place has `hash` and `chars` instead of `content`.
- `request.system`: `{hash, chars}`. `request.tools`: `{hash, names}`.
- `request.params`: the sampling and limit fields that were sent (`temperature`, `max_tokens`, `stream`, ...), under their own names.
- `request.session`: 8 hex digits from the system prompt and the first user message, the same for every turn of one agent; null without messages.
- `response`: a streamed reply is put together from its chunks. Only the first choice is logged. `ttfb_ms` is null when no byte arrived.
- `error.kind`: `upstream` (it did not answer, or its reply broke off), `client_gone` (the harness hung up), `parse` (something could not be read for the log; the traffic itself was forwarded). A cut-off reply has both a `response` with `partial` and an `error`.
- `truncated: true` on any event: a string longer than 2 MB was cut and ends in ` [truncated]`.

Never logged: the `Authorization`, `Proxy-Authorization`, `api-key`, `x-api-key`, `Cookie` and `Set-Cookie` headers, or a query string. A key or cookie value, a query value, or a body field such as `api_key`, of 8 characters or more, is also replaced by `[redacted]` wherever it appears in that request's logged text.

## Routes

Read-only, refused exactly where `/api/kb/<id>` is.

- `GET /api/tap` -> `{files: [{id, name, start, requests, live}], now}`, newest first, at most 100. `start` is epoch seconds. `requests` is null until the log has been opened. `live`: written to in the last 10 seconds, so it is false while a long request is the only one running.
- `GET /api/tap/<id>?after=<n>` -> `{events, next, more}`: the events after line `n` (0 for the start), at most 500 and about 8 MB; ask again with `after=next`, at once when `more` is true. A line that is not a JSON object comes as `{"ev": "bad_line", "t": 0}`. Unknown ids are 404.
- `GET /api/tap/<id>?tail=<k>` (k from 1 to 500; less counts as 1, more as 500; `after` is ignored) -> `{events, next, more, skipped}`: like `after=`, but starting at the k-th last `request` line, with only the `tap_start` line put first (no `blob` lines; ask for a missing one by its hash). `skipped` is the number of requests before the start. Go on with `after=next`.
- `GET /api/tap/<id>/blob/<hash>` -> the `blob` event with that hash (`{ev: "blob", hash, kind, text, ...}`), or 404. `<hash>` is 16 lowercase hex digits; anything else is 404.

Everything in a log is written by a model or a harness: show it as text, never as HTML.
