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

One `taps/<date-time>_<name>.jsonl` per tap session (`--dir` changes the folder): system prompts, tool definitions, messages, sampling settings, replies, reasoning, tool calls, token counts and times. The format is `docs/contracts/prompttap-log.md`.

The logs hold full prompts and replies in clear text. `taps/` is git-ignored, and nothing deletes it. Not logged: the `Authorization`, `Proxy-Authorization`, `api-key`, `x-api-key` and cookie headers, and query strings; a key, cookie or query value, or a body field such as `api_key`, of 8 characters or more is also redacted where it appears in that request's logged text. Other secrets inside a prompt, a reply or the URL's path are logged as they are.

## What it does not do

It only observes: it never changes a request, except that it asks the upstream for an uncompressed reply. The dashboard never starts or stops a tap, and reads only the default folder.
