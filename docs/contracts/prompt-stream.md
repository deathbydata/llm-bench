# Prompt stream: record contract (v1)

One JSON line for every chat call, in one shape, from two writers. This page is for whoever
builds a writer or a reader. Field names follow the OpenTelemetry GenAI semantic conventions
(development status, read 2026-12-28); lab-only fields start with `lab.`. It replaces the event
format of `prompttap-log.md`, whose Routes section still describes the dashboard's routes.

## Writers
| Writer | `lab.source` | Files | Sees |
|---|---|---|---|
| The lab gateway's callback (outside this repo) | `gateway` | `~/lab/gateway/stream/YYYY-MM-DD.jsonl` | Every call through the gateway, with route, lane and caller |
| `prompttap.py` (a proxy in front of one endpoint) | `prompttap` | `taps/<YYYYmmdd-HHMMSS>_<label>.jsonl`, one per tap session | The wire: the real response model, cut-off replies, time to first byte |

A reader lists both folders (the gateway folder is a path in `settings.json`; absent = not
shown) and treats each file as one log. Everything below holds for both writers unless a row
says otherwise.

## Files
- `~/lab/gateway/stream/YYYY-MM-DD.jsonl`, UTF-8. The date is the UTC day the line was
  written, so a call that ends near midnight can be in the next day's file.
- Append-only. Files older than 14 days are deleted on the first write of a new day.
- One call is one line, written when the call ends. A writer may also write a start line when
  the call begins: the same `v`, `trace_id`, `span_id`, `start_time` and attributes known so far
  (request fields and input messages), `status` `started`, no `end_time`. The end line repeats
  everything and replaces it: a reader keeps the last line per `span_id`. The gateway can write two end lines for one call: a failed attempt, then the retry that worked. A call still `started`
  when its writer stopped never gets an end line: show it as unfinished once a later call of the same conversation has ended and 5 minutes have passed since
  (not for calls without a conversation id), or once its log has had no new line for more than 30 minutes. A late end line still replaces the mark. Both writers
  write one line at the start and one at the end (the gateway since 2026-12-28). A start line may
  be bare: the gateway's holds no input messages, system instructions or tool definitions, which
  arrive only on its end line. A reader must take a call's whole content from its last line.
- `prompttap` files are per session and never deleted by the writer; the 14-day rule below is
  the gateway's.
- Split on `\n` only (text may hold U+2028). The last line may be half-written: wait for its
  `\n`. Skip any other line that is not valid JSON (a killed gateway can leave one).
- Ignore fields you do not know. `v` changes only if an existing field changes meaning.

## Top level
| Field | Type | Meaning |
|---|---|---|
| `v` | int | 1 |
| `trace_id`, `span_id` | hex string, 32 / 16 | Random per call. Group by conversation id instead |
| `start_time`, `end_time` | string | UTC, ISO 8601, milliseconds, `Z` |
| `status` | string | `ok`, `error`, or `started` on a start line |
| `error_message` | string | Errors only: first line, at most 300 characters, addresses and keys masked. `gateway`: on calls that are not chats only the HTTP status or the error class, never the text |
| `attributes` | object | Everything below. A field without a value is left out |

## Attributes
| Field | Type | Meaning |
|---|---|---|
| `gen_ai.operation.name` | string | `chat` for a chat call, also `POST /v1/messages` and `POST /v1/responses` (see Other API styles). Both writers also record other calls with another name, sizes, status and times, and no messages: list them plainly. `prompttap`: any other request it forwards (other paths, `count_tokens`, `/v1/responses/{id}`, bodies that are not JSON chat), named after the path. `gateway`: every other call LiteLLM logs, named after its call type (`embeddings`, `text_completion`, `rerank`, ...); `count_tokens` is not logged |
| `gen_ai.provider.name` | string | API style of the upstream: `openai` for any OpenAI-compatible server; `prompttap` writes it for the other styles too (`lab.api.style` tells them apart) |
| `lab.api.style` | string | `messages` or `responses`; absent on chat completions |
| `lab.previous_response_id` | string | Responses only, when the client sent one |
| `gen_ai.request.model` | string | Model name sent upstream |
| `gen_ai.response.model` | string | `gateway`: usually the route name, because the gateway overwrites it. `prompttap`: what the server returned |
| `gen_ai.response.id`, `gen_ai.response.finish_reasons` | string, string[] | As returned, e.g. `["tool_calls"]` |
| `gen_ai.request.temperature`, `.top_p`, `.max_tokens` | number | Only if the client sent them |
| `gen_ai.request.stream`, `lab.stream` | bool | Same value |
| `gen_ai.usage.input_tokens`, `.output_tokens` | int | Whole prompt (not only the new messages), reply |
| `gen_ai.usage.cache_read.input_tokens` | int | Part of the input served from the lane's cache |
| `gen_ai.usage.reasoning.output_tokens` | int | Optional: reasoning part of the reply's tokens, when the server reports it |
| `gen_ai.conversation.id` | string | One per agent: a hash of its first system and first user message. Each writer hashes its own way (`gateway`: 64 hex digits, `prompttap`: 8), so ids match only within one writer's logs |
| `gen_ai.input.messages` | message[] | Messages from index `lab.messages.base` on; may be empty |
| `gen_ai.output.messages` | message[] | The full reply, also when streamed. Has `finish_reason`. Absent on errors, except with `lab.partial`: then it holds what arrived, `finish_reason` null |
| `gen_ai.system_instructions` | part[] | Copy of the system messages. First call, then only when changed |
| `gen_ai.tool.definitions` | object[] | `type`, `name`, `description`, `parameters`. First call, then only when changed |
| `lab.system.hash`, `lab.tools.hash` | string | 16 lowercase hex digits. On every call that has them. Absent = this call had none |
| `lab.route`, `lab.lane` | string | Route the client asked for; deployment that served it (absent if none was reached) |
| `lab.caller`, `client.address` | string | Name of the client's key (absent if it has none); address the gateway saw |
| `lab.call_index` | int | 1 for the agent's first recorded call |
| `lab.messages.total`, `.base` | int | Messages in the request; index of the first one in this record |
| `lab.messages.rewritten` | bool | Earlier messages changed or were removed; the full list is here |
| `lab.duration_ms`, `lab.ttft_ms` | int | Whole call; first stream event of any kind (streams only) |
| `error.type` | string | Errors only: an exception class, an HTTP status code as text (`"429"`), `client_gone`, or `_OTHER`. `gateway`: on chat and Messages calls, a client that leaves before the first piece of a stream gives LiteLLM's own error, `HTTPException` with a message that starts with `499` |
| `lab.source` | string | `gateway` or `prompttap` |
| `lab.tap.name`, `server.address`, `server.port` | string, string, int | `prompttap` only: the session label and the upstream it forwards to (no scheme, path, query or credentials) |
| `lab.partial` | bool | The reply broke off; what arrived is in the output. `gateway`: only when the client left mid-stream (`error.type` `client_gone`) or a Responses reply failed; when the upstream broke off, its error record has no output. A client that leaves a call that is not streamed is not noticed: `ok`. So is a chat whose finish reason had already arrived; on the other styles a client that leaves at the very last event can still read `client_gone` |
| `lab.timings` | object | `prompttap` only: the server's own timings object when it sent one |
| `lab.params` | object | `prompttap` only: the other sampling and limit fields the client sent, under their own names |
| `lab.request.bytes`, `lab.response.bytes` | int | `prompttap`: the wire. `gateway`: only on calls that are not chats, on the end line: the size of the request and reply as JSON, close to the wire but not equal |
| `http.request.method`, `http.response.status_code`, `url.path` | string, int, string | `prompttap` only: the wire. `url.path` has no query |
| `lab.truncated` | bool | `prompttap` only: a string over 2 MB was cut and ends in ` [truncated]` |
| `lab.record_error` | string | `prompttap` only: part of this record could not be built; the traffic was forwarded unchanged |

A message is `{"role", "parts": [...]}`, role `system`, `developer`, `user`, `assistant` or `tool`. Parts:
`text` and `reasoning` (`content`), `tool_call` (`id`, `name`, `arguments`: object, or string if
it was not valid JSON), `tool_call_response` (`id`, `response`), `uri` (`uri`), `blob` (inline
media: `mime_type` and `lab.omitted_chars`, no data), `_OTHER` (`type_original`, not copied).

## Rebuilding a conversation
Per `gen_ai.conversation.id`, in the order of each call's first line in the file (its start line when the writer wrote one, else its only line), using the last line of each call for its content:

    messages = messages[:base] + record["gen_ai.input.messages"]

This one rule covers every case, because `base` is 0 whenever the full list is present: the
first call, `rewritten`, after a gateway restart, after 2 idle hours, and when more than 500
agents were active. In the last three `lab.call_index` starts at 1 again. If you have fewer than
`base` messages, an earlier line is missing (deleted file): wait for the next `base` of 0.
- The reply is not part of `messages`. The client normally sends it back as the first new
  message of its next call, so show one of the two.
- Keep the last system instructions and tool definitions seen; check them with the hashes.
- Two agents with the same first system and user message share one id, also across routes and
  repeated runs. Their calls interleave and show as `rewritten`.

## Other API styles
Both writers record `POST /v1/messages` (Anthropic Messages) and `POST /v1/responses` (OpenAI Responses), in the same
format; `prompttap` exactly these paths, with or without a query. The mapping is made before hashing and counting.
- Messages: `system` is the system text; one request message is one record message. `text` -> `text`, `thinking` ->
  `reasoning` (`redacted_thinking` and signatures dropped), `tool_use` -> `tool_call`, `tool_result` ->
  `tool_call_response` (its text, or parts when it holds more), `image` and `document` -> `blob` without data, or `uri`.
  `tools[].input_schema` -> `parameters`. `cache_control` is left out.
- Responses: `instructions` is the system text (with `system` and `developer` items); a string `input` is one user
  message, a list gives one record message per item: `message` by role, `function_call` -> assistant `tool_call`
  (its `call_id`), `function_call_output` -> `tool` `tool_call_response`, `reasoning` -> assistant `reasoning`
  (summary text; `encrypted_content` dropped), anything else `_OTHER`.
- With `previous_response_id` only what was sent is recorded: `lab.messages.base` 0 and `lab.previous_response_id`.
  No history is rebuilt, so the rebuild rule below gives only that call's messages.
- Limits: `max_output_tokens` -> `gen_ai.request.max_tokens`, `stop_sequences` -> `lab.params.stop` (`prompttap` only).
- Finish reason: Messages gives its `stop_reason` (`tool_use` reads `tool_call` in the output message). Responses has
  none: `tool_calls` or `stop` when completed, else the `incomplete_details.reason`. The gateway sees a Messages reply after
  LiteLLM translated it, so it writes the chat names there (`tool_calls`, `stop`, `length`).
- Conversation id in the gateway: the session id the caller chose (an `x-litellm-session-id` or `x-litellm-trace-id` header,
  or `metadata.session_id`), else the hash. The id of a whole coding session (Claude Code, Codex) is not used: its agents share it.
- A stream that ends without its last event (`message_stop`, `response.completed`, `.incomplete`, `.failed`, or an error)
  broke off: `status` `error`, `error.type` `IncompleteRead`, `lab.partial` (`prompttap`; the gateway writes LiteLLM's error class, without output).
- Usage: Messages `input_tokens` leaves out cache reads and writes, so the record's input is `input_tokens +
  cache_read_input_tokens + cache_creation_input_tokens`, and the cache read is `cache_read`. Responses
  `input_tokens` already includes `input_tokens_details.cached_tokens`.

## Not recorded
There is no session line: a `prompttap` log with no calls yet is an empty file, and the tap's bind address and upstream path are not in the log. 
Headers, API keys, upstream addresses and inline media data, by either writer. Embeddings, text
completions and other calls that are not chats: a record without their text (see `gen_ai.operation.name`). Calls are dropped if the disk fails. Text that looks like an `sk-` key is masked, but prompts and
replies are otherwise complete: treat the files as sensitive.

## Samples (invented)
First call, follow-up with a tool result, error:
```json
{"v":1,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_time":"2026-01-02T03:04:05.678Z","end_time":"2026-01-02T03:04:07.178Z","status":"ok","attributes":{"gen_ai.operation.name":"chat","gen_ai.provider.name":"openai","gen_ai.request.model":"demo-model","gen_ai.request.temperature":0.2,"lab.route":"demo","lab.lane":"demo-lane-a","lab.caller":"tool-x","client.address":"192.0.2.7","gen_ai.conversation.id":"5d41c0de","gen_ai.request.stream":true,"lab.stream":true,"lab.call_index":1,"lab.duration_ms":1500,"lab.messages.total":2,"lab.messages.base":0,"lab.messages.rewritten":false,"lab.ttft_ms":420,"lab.system.hash":"a1b2c3d4e5f60718","gen_ai.system_instructions":[{"type":"text","content":"You are a file helper."}],"lab.tools.hash":"0f1e2d3c4b5a6978","gen_ai.tool.definitions":[{"type":"function","name":"ls","description":"List a folder","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}],"gen_ai.input.messages":[{"role":"system","parts":[{"type":"text","content":"You are a file helper."}]},{"role":"user","parts":[{"type":"text","content":"What is in /demo?"}]}],"gen_ai.response.id":"chatcmpl-1","gen_ai.response.model":"demo","gen_ai.response.finish_reasons":["tool_calls"],"gen_ai.usage.input_tokens":120,"gen_ai.usage.output_tokens":25,"gen_ai.usage.cache_read.input_tokens":0,"gen_ai.output.messages":[{"role":"assistant","parts":[{"type":"reasoning","content":"I should list it."},{"type":"tool_call","id":"c1","name":"ls","arguments":{"path":"/demo"}}],"finish_reason":"tool_call"}]}}
{"v":1,"trace_id":"7c1d5a90e2b84f6fa0c3d2e1f4b59687","span_id":"1a2b3c4d5e6f7081","start_time":"2026-01-02T03:04:08.000Z","end_time":"2026-01-02T03:04:08.900Z","status":"ok","attributes":{"gen_ai.operation.name":"chat","gen_ai.provider.name":"openai","gen_ai.request.model":"demo-model","gen_ai.request.temperature":0.2,"lab.route":"demo","lab.lane":"demo-lane-a","lab.caller":"tool-x","client.address":"192.0.2.7","gen_ai.conversation.id":"5d41c0de","gen_ai.request.stream":false,"lab.stream":false,"lab.call_index":2,"lab.duration_ms":900,"lab.messages.total":4,"lab.messages.base":2,"lab.messages.rewritten":false,"lab.system.hash":"a1b2c3d4e5f60718","lab.tools.hash":"0f1e2d3c4b5a6978","gen_ai.input.messages":[{"role":"assistant","parts":[{"type":"tool_call","id":"c1","name":"ls","arguments":{"path":"/demo"}}]},{"role":"tool","parts":[{"type":"tool_call_response","id":"c1","response":"a.txt"}]}],"gen_ai.response.id":"chatcmpl-2","gen_ai.response.model":"demo","gen_ai.response.finish_reasons":["stop"],"gen_ai.usage.input_tokens":160,"gen_ai.usage.output_tokens":9,"gen_ai.usage.cache_read.input_tokens":144,"gen_ai.output.messages":[{"role":"assistant","parts":[{"type":"text","content":"One file: a.txt."}],"finish_reason":"stop"}]}}
{"v":1,"trace_id":"c0ffee00c0ffee00c0ffee00c0ffee00","span_id":"2b3c4d5e6f708192","start_time":"2026-01-02T03:05:00.000Z","end_time":"2026-01-02T03:05:00.040Z","status":"error","error_message":"InternalServerError: cannot reach <redacted>","attributes":{"gen_ai.operation.name":"chat","gen_ai.provider.name":"openai","gen_ai.request.model":"demo-model","lab.route":"demo","lab.lane":"demo-lane-b","lab.caller":"tool-x","client.address":"192.0.2.7","gen_ai.conversation.id":"9e107d9d","gen_ai.request.stream":false,"lab.stream":false,"lab.call_index":1,"lab.duration_ms":40,"lab.messages.total":1,"lab.messages.base":0,"lab.messages.rewritten":false,"gen_ai.input.messages":[{"role":"user","parts":[{"type":"text","content":"Hello"}]}],"error.type":"InternalServerError"}}
```
