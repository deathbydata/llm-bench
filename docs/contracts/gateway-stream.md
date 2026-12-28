# Prompt stream: record contract (v1)

A LiteLLM gateway writes one JSON line for every chat call that passes through it. This page
is for whoever builds a reader. Field names follow the OpenTelemetry GenAI semantic
conventions (development status, read 2026-12-28); lab-only fields start with `lab.`.

## Files
- `~/lab/gateway/stream/YYYY-MM-DD.jsonl`, UTF-8. The date is the UTC day the line was
  written, so a call that ends near midnight can be in the next day's file.
- Append-only. Files older than 14 days are deleted on the first write of a new day.
- One call is one line, written when the call ends. Nothing shows while a call is running.
- Split on `\n` only (text may hold U+2028). The last line may be half-written: wait for its
  `\n`. Skip any other line that is not valid JSON (a killed gateway can leave one).
- Ignore fields you do not know. `v` changes only if an existing field changes meaning.

## Top level
| Field | Type | Meaning |
|---|---|---|
| `v` | int | 1 |
| `trace_id`, `span_id` | hex string, 32 / 16 | Random per call. Group by conversation id instead |
| `start_time`, `end_time` | string | UTC, ISO 8601, milliseconds, `Z` |
| `status` | string | `ok` or `error` |
| `error_message` | string | Errors only: first line, at most 300 characters, addresses and keys masked |
| `attributes` | object | Everything below. A field without a value is left out |

## Attributes
| Field | Type | Meaning |
|---|---|---|
| `gen_ai.operation.name` | string | Always `chat` |
| `gen_ai.provider.name` | string | API style of the upstream: `openai` for any OpenAI-compatible server |
| `gen_ai.request.model` | string | Model name sent upstream |
| `gen_ai.response.model` | string | Usually the route name, because the gateway overwrites it |
| `gen_ai.response.id`, `gen_ai.response.finish_reasons` | string, string[] | As returned, e.g. `["tool_calls"]` |
| `gen_ai.request.temperature`, `.top_p`, `.max_tokens` | number | Only if the client sent them |
| `gen_ai.request.stream`, `lab.stream` | bool | Same value |
| `gen_ai.usage.input_tokens`, `.output_tokens` | int | Whole prompt (not only the new messages), reply |
| `gen_ai.usage.cache_read.input_tokens` | int | Part of the input served from the lane's cache |
| `gen_ai.conversation.id` | string | One per agent: hash of its first system and first user message |
| `gen_ai.input.messages` | message[] | Messages from index `lab.messages.base` on; may be empty |
| `gen_ai.output.messages` | message[] | The full reply, also when streamed. Has `finish_reason`. Absent on errors |
| `gen_ai.system_instructions` | part[] | Copy of the system messages. First call, then only when changed |
| `gen_ai.tool.definitions` | object[] | `type`, `name`, `description`, `parameters`. First call, then only when changed |
| `lab.system.hash`, `lab.tools.hash` | string | On every call that has them. Absent = this call had none |
| `lab.route`, `lab.lane` | string | Route the client asked for; deployment that served it (absent if none was reached) |
| `lab.caller`, `client.address` | string | Name of the client's key (absent if it has none); address the gateway saw |
| `lab.call_index` | int | 1 for the agent's first recorded call |
| `lab.messages.total`, `.base` | int | Messages in the request; index of the first one in this record |
| `lab.messages.rewritten` | bool | Earlier messages changed or were removed; the full list is here |
| `lab.duration_ms`, `lab.ttft_ms` | int | Whole call; first stream event of any kind (streams only) |
| `error.type` | string | Errors only: exception class |

A message is `{"role", "parts": [...]}`, role `system`, `user`, `assistant` or `tool`. Parts:
`text` and `reasoning` (`content`), `tool_call` (`id`, `name`, `arguments`: object, or string if
it was not valid JSON), `tool_call_response` (`id`, `response`), `uri` (`uri`), `blob` (inline
media: `mime_type` and `lab.omitted_chars`, no data), `_OTHER` (`type_original`, not copied).

## Rebuilding a conversation
Per `gen_ai.conversation.id`, in file and line order:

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

## Not recorded
Headers, API keys, upstream addresses, inline media data, other call types (embeddings,
`/v1/messages`, `/v1/responses`). A call the client abandons mid-stream may leave no line, and
calls are dropped if the disk fails. Text that looks like an `sk-` key is masked, but prompts and
replies are otherwise complete: treat the files as sensitive.

## Samples (invented)
First call, follow-up with a tool result, error:
```json
{"v":1,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_time":"2026-01-02T03:04:05.678Z","end_time":"2026-01-02T03:04:07.178Z","status":"ok","attributes":{"gen_ai.operation.name":"chat","gen_ai.provider.name":"openai","gen_ai.request.model":"demo-model","gen_ai.request.temperature":0.2,"lab.route":"demo","lab.lane":"demo-lane-a","lab.caller":"tool-x","client.address":"192.0.2.7","gen_ai.conversation.id":"5d41c0de","gen_ai.request.stream":true,"lab.stream":true,"lab.call_index":1,"lab.duration_ms":1500,"lab.messages.total":2,"lab.messages.base":0,"lab.messages.rewritten":false,"lab.ttft_ms":420,"lab.system.hash":"a1b2c3d4e5f60718","gen_ai.system_instructions":[{"type":"text","content":"You are a file helper."}],"lab.tools.hash":"0f1e2d3c4b5a6978","gen_ai.tool.definitions":[{"type":"function","name":"ls","description":"List a folder","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}],"gen_ai.input.messages":[{"role":"system","parts":[{"type":"text","content":"You are a file helper."}]},{"role":"user","parts":[{"type":"text","content":"What is in /demo?"}]}],"gen_ai.response.id":"chatcmpl-1","gen_ai.response.model":"demo","gen_ai.response.finish_reasons":["tool_calls"],"gen_ai.usage.input_tokens":120,"gen_ai.usage.output_tokens":25,"gen_ai.usage.cache_read.input_tokens":0,"gen_ai.output.messages":[{"role":"assistant","parts":[{"type":"reasoning","content":"I should list it."},{"type":"tool_call","id":"c1","name":"ls","arguments":{"path":"/demo"}}],"finish_reason":"tool_call"}]}}
{"v":1,"trace_id":"7c1d5a90e2b84f6fa0c3d2e1f4b59687","span_id":"1a2b3c4d5e6f7081","start_time":"2026-01-02T03:04:08.000Z","end_time":"2026-01-02T03:04:08.900Z","status":"ok","attributes":{"gen_ai.operation.name":"chat","gen_ai.provider.name":"openai","gen_ai.request.model":"demo-model","gen_ai.request.temperature":0.2,"lab.route":"demo","lab.lane":"demo-lane-a","lab.caller":"tool-x","client.address":"192.0.2.7","gen_ai.conversation.id":"5d41c0de","gen_ai.request.stream":false,"lab.stream":false,"lab.call_index":2,"lab.duration_ms":900,"lab.messages.total":4,"lab.messages.base":2,"lab.messages.rewritten":false,"lab.system.hash":"a1b2c3d4e5f60718","lab.tools.hash":"0f1e2d3c4b5a6978","gen_ai.input.messages":[{"role":"assistant","parts":[{"type":"tool_call","id":"c1","name":"ls","arguments":{"path":"/demo"}}]},{"role":"tool","parts":[{"type":"tool_call_response","id":"c1","response":"a.txt"}]}],"gen_ai.response.id":"chatcmpl-2","gen_ai.response.model":"demo","gen_ai.response.finish_reasons":["stop"],"gen_ai.usage.input_tokens":160,"gen_ai.usage.output_tokens":9,"gen_ai.usage.cache_read.input_tokens":144,"gen_ai.output.messages":[{"role":"assistant","parts":[{"type":"text","content":"One file: a.txt."}],"finish_reason":"stop"}]}}
{"v":1,"trace_id":"c0ffee00c0ffee00c0ffee00c0ffee00","span_id":"2b3c4d5e6f708192","start_time":"2026-01-02T03:05:00.000Z","end_time":"2026-01-02T03:05:00.040Z","status":"error","error_message":"InternalServerError: cannot reach <redacted>","attributes":{"gen_ai.operation.name":"chat","gen_ai.provider.name":"openai","gen_ai.request.model":"demo-model","lab.route":"demo","lab.lane":"demo-lane-b","lab.caller":"tool-x","client.address":"192.0.2.7","gen_ai.conversation.id":"9e107d9d","gen_ai.request.stream":false,"lab.stream":false,"lab.call_index":1,"lab.duration_ms":40,"lab.messages.total":1,"lab.messages.base":0,"lab.messages.rewritten":false,"gen_ai.input.messages":[{"role":"user","parts":[{"type":"text","content":"Hello"}]}],"error.type":"InternalServerError"}}
```
