# prompttap: see what a harness and a model say to each other

A logging proxy between a harness (Strix, any OpenAI-style client) and a model endpoint. Every request goes to the upstream and every reply comes back as it arrives; both are written to a log.

## Start it

```
uv run --no-project python prompttap.py --upstream http://127.0.0.1:8080/v1 --name strix
```

`--upstream` is the endpoint's base URL, as the harness would use it. It listens on `127.0.0.1` port 18200 (`--port`), prints where it forwards and which file it writes, and stops on Ctrl+C. `--name` is the label in the log's file name.

Point the harness at the tap: base URL `http://127.0.0.1:18200/v1`. The harness keeps its own API key, which is forwarded to the upstream.

## Bind rules

- The default is this machine only.
- `--bind <IP>` takes an address of this machine. A private-network address is accepted; other machines on that network can then reach the tap, and through it the upstream.
- `0.0.0.0`, `::` and public addresses are refused unless `--allow-public-bind` is given.
- Ports the bench uses (8080, 8090, 8765, 18080, 18181 to 18183) are refused for the tap itself.

## A harness in WSL, a tap on Windows

WSL cannot normally reach `127.0.0.1` on Windows. Run `ip route show default` inside WSL: the address after `via` is how WSL sees Windows. Start the tap on Windows with `--bind <that address>` and give the harness `http://<that address>:18200/v1`. Windows Firewall may ask whether to allow it.

## Read a log

- Dashboard: OBSERVE > Prompt stream, live and afterwards.
- Terminal: `uv run --no-project python prompttap.py --render taps/<log>.jsonl [--follow] [--color]`

## What is logged

One `taps/<date-time>_<name>.jsonl` per tap session (`--dir` changes the folder), in the record format of [contracts/prompt-stream.md](contracts/prompt-stream.md): one line when a call starts and one that replaces it when the call ends. Per chat call: the messages, sampling settings, reply, reasoning, tool calls, token counts and times. A record has only the messages that are new since the conversation's previous call, and the system prompt and tool definitions only when they are new or changed; the contract says how to put a conversation together again.

Fields only this tap writes (all are in the contract):

| Field | Meaning |
|---|---|
| `http.request.method`, `url.path`, `http.response.status_code` | The request line without its query, and the endpoint's answer |
| `lab.request.bytes`, `lab.response.bytes` | Body sizes |
| `lab.params` | Settings that were sent and have no field of their own (`top_k`, `seed`, `chat_template_kwargs`, ...) |
| `lab.truncated` | A string longer than 2 MB was cut and ends in ` [truncated]` |
| `lab.record_error` | Something could not be read for the log; the traffic itself was forwarded |

- `POST /v1/messages` and `POST /v1/responses` are recorded like chat completions (the contract's "Other API styles").
- Any other request that is not a chat completion (another path, a body that is not JSON) has a short record: its operation name is taken from the path, with sizes, status, model and times, but no text.
- `error.type` is the exception's class, `client_gone` when the harness hung up, or the HTTP status code when the endpoint refused the call. A reply that broke off has `status` `error`, `lab.partial` and what had arrived.

The logs hold prompts and replies in clear text. `taps/` is git-ignored, and nothing deletes it. Not logged: the `Authorization`, `Proxy-Authorization`, `api-key`, `x-api-key` and cookie headers, query strings, and inline images and audio; a key, cookie or query value, or a body field such as `api_key`, of 8 characters or more is also redacted where it appears in that request's logged text, and so is text that looks like an `sk-` key. Other secrets inside a prompt, a reply or the URL's path are logged as they are.

## Logs from before version 2

Older logs have another format (`tap_start`, `blob`, `request`, `response` and `error` events), which `--render` refuses. Convert one with:

```
uv run --no-project python devtools/tapconvert.py taps/<log>.jsonl [-o <new>.jsonl]
```

It writes `taps/<log>.v1.jsonl` next to the old log, which stays as it is. It overwrites nothing and refuses a log that is already in the new format. A call that was still running when the old log ended has a start line only.

## What it does not do

It only observes: it never changes a request, except that it asks the upstream for an uncompressed reply. The dashboard never starts or stops a tap, and reads only the default folder.
