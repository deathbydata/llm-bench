"""prompttap: a logging proxy between a harness and a model endpoint, observe only (docs/prompttap.md, docs/contracts/prompt-stream.md).

  uv run --no-project python prompttap.py --upstream http://127.0.0.1:8080/v1 [--port 18200] [--bind ADDR] [--name LABEL] [--dir FOLDER]
  uv run --no-project python prompttap.py --render taps/<log>.jsonl [--follow] [--color]

Every request goes to the upstream and every reply comes back unchanged, piece by piece as it arrives.  Prompts and replies are
written to one .jsonl file per session; keys, cookies and query strings never are.  Standard library only."""
import argparse, collections, datetime, hashlib, http.client, http.server, ipaddress, json, math, os, re, select, socket, socketserver, sys, threading, time
import urllib.parse
from secrets import token_hex

VERSION = "2"
HERE = os.path.dirname(os.path.abspath(__file__))
TAPS_DIR = os.path.join(HERE, "taps")
DEFAULT_PORT = 18200
RESERVED_PORTS = {8080, 8090, 8765, 18080, 18181, 18182, 18183}
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
LABEL_RE = re.compile(r"[A-Za-z0-9._-]{1,60}")
HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"}
SECRET_HEADERS = ("authorization", "proxy-authorization", "api-key", "x-api-key", "cookie")
SECRET_FIELD_RE = re.compile(rb'"(?:api[_-]?key|access_token|auth_token|password|client_secret)"\s*:\s*"([^"\\]{8,})"', re.I)      # in a JSON body
FIELDS = ("temperature", "top_p", "top_k", "min_p", "max_tokens", "max_completion_tokens", "stream", "seed", "stop", "tool_choice",
          "presence_penalty", "frequency_penalty", "repeat_penalty", "reasoning", "reasoning_effort", "reasoning_format",
          "reasoning_budget_tokens", "thinking", "thinking_budget_tokens", "chat_template_kwargs")
ROLES, SYSTEM_ROLES = ("system", "developer", "user", "assistant", "tool"), ("system", "developer")
OTHER_API_RE = re.compile(r"/(?:messages|responses)(?:/|$)")        # not chat completions, though the body can look like one
STYLES = {"/v1/messages": "messages", "/v1/responses": "responses"}       # recorded like chats, after _mapped()
KEY_LIKE = re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}")
ERROR_PRIVATE_RE = re.compile(r"https?://\S+|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|(?<![A-Za-z0-9])sk-\S+|(?i:bearer)\s+\S+|\b[0-9a-fA-F]{32,}\b")
MAX_CONVERSATIONS, IDLE_S = 500, 2 * 3600       # remembered for the message delta; a forgotten one is recorded in full again
MAX_STR = 2_000_000             # bytes of UTF-8 kept of one logged string
CUT = " [truncated]"
MAX_REPLY = 32_000_000          # bytes of one reply held for the log; the reply itself is always forwarded whole
CONNECT_S, READ_S = 15, 3600    # a long prompt can take many minutes before the first byte
WATCH_S = 0.25                  # how often a waiting request looks whether its client is still there


class Refused(ValueError):
    """A setting the tap does not start with; the text is for the user."""


# ---- the log: one record per call (docs/contracts/prompt-stream.md)

def _hash(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _text(v):
    return v if isinstance(v, str) else "" if v is None else json.dumps(v, ensure_ascii=False, sort_keys=True)


def _loads(raw, **kw):
    """The JSON value of `raw`, or None when it is not JSON."""
    try:
        return json.loads(raw, **kw)
    except (ValueError, RecursionError, MemoryError):
        return None


def _not_json(name):
    raise ValueError(name)      # NaN and Infinity: Python reads them, JSON does not have them


def _list(v):
    return v if isinstance(v, list) else []


def _dict(v):
    return v if isinstance(v, dict) else {}


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Scrub:
    """What every logged string goes through: the request's secrets and key-like text out, at most MAX_STR bytes."""

    def __init__(self, secrets=()):
        self.secrets, self.cut = secrets, False

    def text(self, v):
        v = _text(v)
        for s in self.secrets:
            v = v.replace(s, "[redacted]")
        v = KEY_LIKE.sub("sk-[redacted]", v)
        if len(v) * 4 > MAX_STR:
            b, marked = v.encode("utf-8", "replace"), v.endswith(CUT)       # marked: cut before, in a log that is being converted
            if len(b) > MAX_STR + (len(CUT) if marked else 0):
                v, marked = b[:MAX_STR].decode("utf-8", "ignore") + CUT, True
            self.cut = self.cut or marked
        return v

    def value(self, v):
        """Any JSON value; also its keys and numbers can repeat a secret."""
        if isinstance(v, dict):
            return {self.text(str(k)): self.value(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [self.value(x) for x in v]
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and (not math.isfinite(v) or any(s in str(v) for s in self.secrets)):
            return self.text(str(v))
        return v


def _parts(content, s):
    """A message's content as parts; inline media is noted, not kept."""
    if isinstance(content, dict) and (content.get("type") or not MEDIA_KEYS.isdisjoint(content)):       # one part without its list
        content = [content]
    if not isinstance(content, list):
        return [{"type": "text", "content": s.text(content)}] if _text(content) else []
    out = []
    for p in content:
        kind = p.get("type") if isinstance(p, dict) else "text"
        if not isinstance(p, dict) or kind == "text":
            text = p.get("text") if isinstance(p, dict) else p
            if isinstance(text, (list, dict)):       # parts where a text is expected: never written out as text
                out += _parts(text, s)
            else:
                out.append({"type": "text", "content": s.text(text)})
        elif kind == "thinking":
            out.append({"type": "reasoning", "content": s.text(p.get("thinking"))})
        elif kind == "image_url":
            part = _media("image", "", "", p.get("image_url"))
            out.append({k: s.text(v) if k in ("mime_type", "uri") else v for k, v in part.items()})
        elif kind == "input_audio":
            audio = _dict(p.get("input_audio"))
            out.append({"type": "blob", "modality": "audio", "mime_type": "audio/" + s.text(audio.get("format")), "lab.omitted_chars": len(_text(audio.get("data")))})
        else:
            out.append({"type": "_OTHER", "type_original": s.text(kind)})
    return out


def _call_part(call_id, name, arguments, s):
    raw = _text(arguments)
    parsed = _loads(raw, parse_constant=_not_json) if len(raw) <= MAX_STR else None
    try:
        arguments = s.value(parsed) if isinstance(parsed, dict) else s.text(raw)
    except RecursionError:
        arguments = s.text(raw)
    return {"type": "tool_call", "id": call_id if call_id is None else s.text(call_id), "name": s.text(name), "arguments": arguments}


def _message(m, s):
    """One chat message as the harness sent it -> {role, parts}."""
    role, content = m.get("role"), m.get("content")
    out = {"role": role if role in ROLES else s.text(role)}
    if m.get("name"):
        out["name"] = s.text(m["name"])
    if role == "tool":
        call_id = m.get("tool_call_id")
        out["parts"] = [{"type": "tool_call_response", "id": call_id if call_id is None else s.text(call_id),
                         "response": _parts(content, s) if isinstance(content, (list, dict)) else s.text(content)}]
        return out
    reasoning = m.get("reasoning_content") or m.get("reasoning")
    out["parts"] = ([{"type": "reasoning", "content": s.text(reasoning)}] if reasoning else []) + _parts(content, s)
    for c in _list(m.get("tool_calls")):
        f = _dict(_dict(c).get("function"))
        out["parts"].append(_call_part(_dict(c).get("id"), f.get("name"), f.get("arguments"), s))
    return out


def _tool(t, s):
    f = _dict(t.get("function")) or t
    out = {"type": s.text(t.get("type") or "function"), "name": s.text(f.get("name"))}
    if f.get("description") is not None:
        out["description"] = s.text(f["description"])
    if f.get("parameters") is not None:
        out["parameters"] = s.value(f["parameters"])
    return out


def _session(body, msgs):
    """8 hex digits from the system prompt and the first user message: the same for every turn of one agent."""
    system = msgs[0].get("content") if msgs[0].get("role") in SYSTEM_ROLES else body.get("system") or body.get("instructions")
    return _hash(_text(system) + "\0" + _text(next((m.get("content") for m in msgs if m.get("role") == "user"), None)))[:8]


MEDIA_KEYS = {"data", "image_url", "file_data", "source"}       # a dict holding one is never written out as text


def _media(kind, mime, data, url):
    """An image or document: its address, or a note of the inline data."""
    url = _text(_dict(url).get("url") if isinstance(url, dict) else url).strip()
    if url[:5].lower() == "data:":
        head = re.match("[^;,]{0,100}(?=[;,])", url[5:])       # without a `;` or `,` all of it can be the data
        mime, data = head[0] if head else "", url
    elif re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", url[:40]):
        return {"type": "uri", "modality": kind, "uri": url}
    elif url:       # base64 without its data: prefix
        data = url
    return {"type": "blob", "modality": kind, "mime_type": mime, "lab.omitted_chars": len(data)}


def _block(b):
    """One content block of /v1/messages or /v1/responses as a part, not yet scrubbed; None: nothing to record."""
    if not isinstance(b, dict):
        return {"type": "text", "content": _text(b)}
    kind, src = b.get("type"), _dict(b.get("source"))
    if kind in ("text", "input_text", "output_text"):
        return {"type": "text", "content": _text(b.get("text"))}
    if kind == "thinking":
        return {"type": "reasoning", "content": _text(b.get("thinking"))}
    if kind == "redacted_thinking":
        return None
    if kind == "tool_use":
        return {"type": "tool_call", "id": b.get("id"), "name": _text(b.get("name")), "arguments": b.get("input")}
    if kind == "tool_result":
        return {"type": "tool_call_response", "id": b.get("tool_use_id"), "response": _response(b.get("content"))}
    if kind in ("image", "document"):
        return _media(kind, _text(src.get("media_type")), _text(src.get("data")), src.get("url"))
    if kind == "input_image":
        return _media("image", "", "", b.get("image_url"))
    if kind == "input_file":
        data = _text(b.get("file_data"))
        return _media("document", "", data, _text(b.get("file_url")) or (data if data.startswith("data:") else ""))
    return {"type": "_OTHER", "type_original": _text(kind)}


def _blocks(content):
    if isinstance(content, dict) and (content.get("type") or not MEDIA_KEYS.isdisjoint(content)):       # one block without its list
        content = [content]
    if not isinstance(content, list):
        return [{"type": "text", "content": _text(content)}] if _text(content) else []
    return [p for b in content for p in (_blocks(b) if isinstance(b, list) else [_block(b)]) if p]


def _response(content):
    """A tool's result: its text, or parts when it holds more than text."""
    parts = _blocks(content)
    return "".join(p["content"] for p in parts) if all(p["type"] == "text" for p in parts) else parts


def _item(x):
    """One item of a /v1/responses `input` list as one message."""
    kind = x.get("type") or ("message" if x.get("role") else None)
    if kind == "message":
        return {"role": _text(x.get("role")), "parts": _blocks(x.get("content"))}
    if kind == "function_call":
        raw = _text(x.get("arguments"))
        parsed = _loads(raw, parse_constant=_not_json) if len(raw) <= MAX_STR else None
        return {"role": "assistant", "parts": [{"type": "tool_call", "id": x.get("call_id"), "name": _text(x.get("name")), "arguments": parsed if isinstance(parsed, dict) else raw}]}
    if kind == "function_call_output":
        return {"role": "tool", "parts": [{"type": "tool_call_response", "id": x.get("call_id"), "response": _response(x.get("output"))}]}
    if kind == "reasoning":
        return {"role": "assistant", "parts": [{"type": "reasoning", "content": _text(p.get("text"))} for p in _list(x.get("summary")) if isinstance(p, dict)]}
    return {"role": x.get("role") or "assistant", "parts": [{"type": "_OTHER", "type_original": _text(kind)}]}


def _mapped(style, body):
    """A /v1/messages or /v1/responses request as (system texts, messages, tools, the first system texts), before hashing and counting.  `cache_control` is left out."""
    if style == "messages":
        top, schema = body.get("system"), "input_schema"
        msgs = [{"role": _text(m.get("role")), "parts": _blocks(m.get("content"))} for m in body["messages"] if isinstance(m, dict)]
    else:
        top, schema, given = body.get("instructions"), "parameters", body.get("input")
        msgs = [{"role": "user", "parts": _blocks(given)}] if isinstance(given, str) else [_item(x) for x in _list(given) if isinstance(x, dict)]
    texts = lambda parts: [p["content"] for p in parts if p["type"] == "text"]
    first = system = texts(_blocks(top))
    if not first and msgs and msgs[0]["role"] in SYSTEM_ROLES:
        first = texts(msgs[0]["parts"])
    system = system + [p["content"] for m in msgs if m["role"] in SYSTEM_ROLES for p in m["parts"] if p["type"] == "text"]
    tools = []
    for t in _list(body.get("tools")):
        if isinstance(t, dict):
            f = _dict(t.get("function")) or t       # a converted old log names its tools the chat way
            tools.append({"type": t.get("type") or "function", "name": f.get("name"), "description": f.get("description"), "parameters": f.get(schema)})
    return system, msgs, tools, first


def _operation(path):
    """The name of a call that is not recorded as a chat; `chat` itself promises messages, so _chat() sets it."""
    last = path.rstrip("/").rpartition("/")[2][:60]
    return "chat_completions" if path.rstrip("/").endswith("/chat/completions") else "text_completion" if last == "completions" else "other" if last in ("", "chat") else last


def _error_type(kind, message):
    """The exception's class name when the message starts or ends with one, else `client_gone`, or what http.client calls a reply that ends too soon."""
    m = re.fullmatch(r"(?:the reply broke off: )?(\w+)(?:: .*)?", message, re.S)
    return m[1] if m else "IncompleteRead" if kind == "upstream" else kind


class Calls:
    """Builds the records and remembers per conversation what is already in the file.  It writes nothing; callers hold a lock."""

    def __init__(self, name, address, port):
        self.source = {"lab.source": "prompttap", "lab.tap.name": name, "server.address": address, "server.port": port}
        self.known = collections.OrderedDict()      # conversation id -> (last seen, calls, message hashes, system hash, tools hash)

    def bare(self, t, method, path, size, s):
        """The start record of a call without what its body says."""
        wire = {"http.request.method": s.text(method), "url.path": s.text(path), "lab.request.bytes": size}       # a converted log may lack them
        return {"v": 1, "trace_id": token_hex(16), "span_id": token_hex(8), "start_time": _iso(t), "status": "started",
                "attributes": {"gen_ai.operation.name": s.text(_operation(path)), "gen_ai.provider.name": "openai", **self.source,
                               **{k: v for k, v in wire.items() if v not in (None, "")}}}

    def begin(self, t, method, path, size, body, s, session=None):
        """-> (start record, function to call once it is in the file)"""
        rec, commit = self.bare(t, method, path, size, s), lambda: None
        a = rec["attributes"]
        if isinstance(body, dict):
            if isinstance(body.get("model"), str):
                a["gen_ai.request.model"] = s.text(body["model"])
            style = STYLES.get(_text(path).split("?")[0]) if method == "POST" else None
            if style == "messages" and isinstance(body.get("messages"), list) or style == "responses" and isinstance(body.get("input"), (str, list)):
                a["lab.api.style"] = style
                commit = self._chat(a, t, body, s, session, style)
            elif isinstance(body.get("messages"), list) and not OTHER_API_RE.search(path):
                commit = self._chat(a, t, body, s, session)
        if s.cut:
            a["lab.truncated"] = True
        return rec, commit

    def _chat(self, a, t, body, s, session, style=None):
        if style:
            system, msgs, tools, lead = _mapped(style, body)
        else:
            msgs = [m for m in body["messages"] if isinstance(m, dict)]
            tools = [x for x in _list(body.get("tools")) or _list(body.get("functions")) if isinstance(x, dict)]
            system = [m.get("content") for m in msgs if m.get("role") in SYSTEM_ROLES] or [x for x in (body.get("system") or body.get("instructions"),) if x]
        hashes = [_hash(_text(m)) for m in msgs]
        system_hash, tools_hash = _hash(_text(system)) if system else None, _hash(_text(tools)) if tools else None
        if style and msgs:          # only the first system text: one added later is the same agent
            conv = session or _hash(_text(lead) + "\0" + _text(next((m["parts"] for m in msgs if m["role"] == "user"), None)))[:8]
        else:
            conv = session or (_session(body, msgs) if msgs else None)
        while self.known and t - next(iter(self.known.values()))[0] > IDLE_S:
            self.known.popitem(last=False)
        _, calls, known, old_system, old_tools = self.known.get(conv) or (0, 0, [], None, None)
        rewritten = hashes[:len(known)] != known
        base = 0 if rewritten else len(known)
        previous = body.get("previous_response_id") if style == "responses" else None
        if previous:        # the history is at the server: only what was sent is recorded
            base, rewritten = 0, False
            a["lab.previous_response_id"] = s.text(previous)

        stream = body.get("stream") is True
        a.update({"gen_ai.operation.name": "chat", "gen_ai.request.stream": stream, "lab.stream": stream})
        used = {"stream"} if isinstance(body.get("stream"), bool) else set()
        for field, keys in (("temperature", ("temperature",)), ("top_p", ("top_p",)), ("max_tokens", ("max_output_tokens",) if style == "responses" else ("max_tokens", "max_completion_tokens"))):
            key = next((k for k in keys if _number(body.get(k))), None)
            if key:
                a["gen_ai.request." + field] = body[key]
                used.add(key)
        params = {k: s.value(body[k]) for k in FIELDS if k in body and k not in used}
        if style == "messages" and "stop_sequences" in body:
            params["stop"] = s.value(body["stop_sequences"])
        if params:
            a["lab.params"] = params
        if conv:
            a["gen_ai.conversation.id"] = conv
        a.update({"lab.call_index": calls + 1, "lab.messages.total": len(msgs), "lab.messages.base": base, "lab.messages.rewritten": rewritten})
        if system:
            a["lab.system.hash"] = system_hash
            if system_hash != old_system:
                a["gen_ai.system_instructions"] = [p for c in system for p in _parts(c, s)]
        if tools:
            a["lab.tools.hash"] = tools_hash
            if tools_hash != old_tools:
                a["gen_ai.tool.definitions"] = [_tool(x, s) for x in tools]
        a["gen_ai.input.messages"] = [s.value(m) if style else _message(m, s) for m in msgs[base:]]

        def commit():
            if conv:
                self.known[conv] = (t, calls + 1, hashes, system_hash, tools_hash)
                self.known.move_to_end(conv)
                while len(self.known) > MAX_CONVERSATIONS:
                    self.known.popitem(last=False)
        return commit

    @staticmethod
    def end(rec, t, ms, s, status=None, out=None, first=None, problem=None, bad=False):
        """The end record: everything in the start record, and the reply.  `out` is Reply.result(), `problem` the (kind, message) that broke the call off."""
        a = dict(rec["attributes"])
        if not problem and (out or {}).get("cut") and (status or 0) < 400:
            problem = "upstream", "the reply broke off before its last event"
        a["lab.duration_ms"] = ms
        if status is not None:
            a["http.response.status_code"] = status
        if out is not None:
            a["lab.response.bytes"] = out["bytes"]
            if first is not None:
                a["lab.ttft_ms"] = first
            for k in ("id", "model"):
                if out.get(k):
                    a["gen_ai.response." + k] = s.text(out[k])
            if out["finish_reason"]:
                a["gen_ai.response.finish_reasons"] = [s.text(out["finish_reason"])]
            u = _dict(out["usage"])
            for k, v in (("input_tokens", u.get("prompt_tokens")), ("output_tokens", u.get("completion_tokens")),
                         ("cache_read.input_tokens", _dict(u.get("prompt_tokens_details")).get("cached_tokens")),
                         ("reasoning.output_tokens", _dict(u.get("completion_tokens_details")).get("reasoning_tokens"))):
                if _number(v):
                    a["gen_ai.usage." + k] = v
            if out.get("timings"):
                a["lab.timings"] = s.value(out["timings"])
            if problem:
                a["lab.partial"] = True
        failed = None
        if problem:
            failed = _error_type(*problem), problem[1]
        elif (out or {}).get("error") or (status or 0) >= 400:
            failed = str(status) if (status or 0) >= 400 else "_OTHER", out.get("error") or f"HTTP {status}"
        if out is not None and "lab.messages.total" in a:
            parts = [{"type": k, "content": s.text(v)} for k, v in (("reasoning", out["reasoning"]), ("text", out["content"])) if v]
            parts += [_call_part(c["id"], c["name"], c["arguments"], s) for c in out["tool_calls"]]
            if parts or not failed:
                reason = None if failed else out["finish_reason"]
                if failed:              # also an error event in the middle of a stream
                    a["lab.partial"] = True
                a["gen_ai.output.messages"] = [{"role": "assistant", "parts": parts,
                                                "finish_reason": "tool_call" if reason in ("tool_calls", "function_call", "tool_use") else reason and s.text(reason)}]
        if failed:
            a["error.type"] = s.text(failed[0])
        if s.cut:
            a["lab.truncated"] = True
        if bad:
            a["lab.record_error"] = "; ".join(x for x in (a.get("lab.record_error"), "part of the reply could not be read") if x)
        lines = s.text(failed[1]).strip().splitlines() if failed else []
        return {**{k: rec[k] for k in ("v", "trace_id", "span_id", "start_time")}, "end_time": _iso(t), "status": "error" if failed else "ok",
                **({"error_message": ERROR_PRIVATE_RE.sub("[redacted]", (lines or [""])[0])[:300]} if failed else {}), "attributes": a}


def dump(rec):
    return json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace") + b"\n"


class Log:
    """One .jsonl file; a record is written whole under a lock.  Neither a failing disk nor a strange body stops the forwarding."""

    def __init__(self, folder, label, address="", port=0):
        os.makedirs(folder, exist_ok=True)
        stamp, n = time.strftime("%Y%m%d-%H%M%S"), 1
        while True:             # two taps started in one second get two files
            self.path = os.path.join(folder, f"{stamp}_{label}{'' if n == 1 else f'-{n}'}.jsonl")
            try:
                open(self.path, "x").close()
                break
            except FileExistsError:
                n += 1
        self.calls, self._lock, self._warned = Calls(label, address, port), threading.Lock(), False

    def _write(self, line):
        try:
            with open(self.path, "ab") as f:        # opened per line: readers see the size and time at once
                f.write(line)
            return True
        except OSError as e:
            if not self._warned:
                self._warned = True
                print(f"prompttap: could not write the log ({type(e).__name__}); requests are still forwarded", file=sys.stderr, flush=True)
            return False

    def begin(self, method, path, raw, s, write=True):
        """The start line of a call.  -> its record, for end()"""
        t, body = time.time(), _loads(raw) if raw else None       # a big body is parsed before the lock: other calls do not wait for it
        with self._lock:        # what is new in this call depends on the lines before it, so the order of both is one
            try:
                rec, commit = self.calls.begin(t, method, path, len(raw), body, s)
                line = dump(rec)
            except Exception as e:
                rec, commit = self.calls.bare(t, method, path, len(raw), s), lambda: None
                rec["attributes"]["lab.record_error"] = f"request not recorded: {type(e).__name__}"
                line = dump(rec)
            if write and self._write(line):
                commit()        # only now: what is not in the file must not count as seen
        return rec

    def end(self, rec, ms, s, reply=None, **kw):
        t = time.time()
        try:
            out = reply.result() if reply is not None else None
            line = dump(self.calls.end(rec, t, ms, s, out=out, bad=reply is not None and reply.bad, **kw))
        except Exception as e:
            a = {**rec["attributes"], "lab.duration_ms": ms, "error.type": "_OTHER", "lab.record_error": f"reply not recorded: {type(e).__name__}"}
            line = dump({**rec, "end_time": _iso(t), "status": "error", "error_message": "the reply could not be recorded", "attributes": a})
        with self._lock:
            self._write(line)


class Reply:
    """Reads a copy of the reply for the log: a JSON body, or a reply put together again from its SSE chunks or events."""

    def __init__(self, ctype, encoded, style=None):
        self.sse, self.keep = ctype.startswith("text/event-stream"), not encoded
        self.style, self.usage, self.items = style, {}, {}       # items: index of a block or output item -> its tool call
        self.size, self.done, self.bad, self.buf, self.data = 0, False, False, bytearray(), []
        self.content, self.reasoning, self.calls, self.other = [], [], [], {}

    def feed(self, piece):
        self.size += len(piece)
        if not self.keep:
            return
        if len(self.buf) + len(piece) > MAX_REPLY or (self.sse and self.size > MAX_REPLY):
            self.keep, self.bad = False, True
            self.buf.clear()
            return
        self.buf += piece
        if self.sse and b"\n" in piece:
            *lines, rest = bytes(self.buf).split(b"\n")
            self.buf = bytearray(rest)
            for line in lines:
                self._line(line.rstrip(b"\r"))

    def _line(self, line):
        if line.startswith(b"data:"):
            self.data.append(line[5:].strip())
        elif not line and self.data:
            raw, self.data = b"\n".join(self.data), []
            if raw == b"[DONE]":
                self.done = True
                return
            d = _loads(raw)
            if isinstance(d, dict):
                self._take(d, "delta")
            else:
                self.bad = True

    def _take(self, d, part):
        """One chunk or event (`delta`) or one whole reply (`message`)."""
        if self.style == "messages":
            return self._messages(d)
        if self.style == "responses":
            return self._responses(d, part == "message")
        for k in ("usage", "timings"):
            if isinstance(d.get(k), dict):
                self.other[k] = d[k]
        for k in ("id", "model"):
            if isinstance(d.get(k), str):
                self.other.setdefault(k, d[k])
        if d.get("error"):
            e = d["error"]
            self.other["error"] = _text(e.get("message") or e) if isinstance(e, dict) else _text(e)
        for c in d["choices"] if isinstance(d.get("choices"), list) else []:
            if not isinstance(c, dict) or c.get("index", 0) not in (0, None):       # only the first choice is logged
                continue
            if c.get("finish_reason"):
                self.other["finish_reason"] = c["finish_reason"]
            m = c.get(part) if isinstance(c.get(part), dict) else {}
            for out, v in ((self.content, m.get("content") or c.get("text")), (self.reasoning, m.get("reasoning_content") or m.get("reasoning"))):
                if v:
                    out.append(_text(v))
            for t in m["tool_calls"] if isinstance(m.get("tool_calls"), list) else []:
                self._call(t if isinstance(t, dict) else {}, part == "message")

    def _call(self, t, whole):
        f = t.get("function") if isinstance(t.get("function"), dict) else {}
        key = t.get("index")
        if whole or (key is None and t.get("id")):
            key = object()      # a call of its own
        cur = next((c for c in self.calls if c["key"] == key), None) if key is not None else (self.calls[-1] if self.calls else None)
        if cur is None:
            cur = {"key": key, "id": None, "name": "", "arguments": []}
            self.calls.append(cur)
        cur["id"] = cur["id"] or t.get("id")
        cur["name"] = cur["name"] or _text(f.get("name"))
        cur["arguments"].append(_text(f.get("arguments")))

    def _error(self, e):
        self.other["error"] = _text(e.get("message") or e) if isinstance(e, dict) else _text(e)

    def _names(self, d):
        for k in ("id", "model"):
            if isinstance(d.get(k), str):
                self.other.setdefault(k, d[k])

    def _tool_call(self, call_id, name, arguments="", initial=""):
        cur = {"key": None, "id": call_id, "name": _text(name), "arguments": [_text(arguments)], "input": initial}
        self.calls.append(cur)
        return cur

    def _content(self, b):
        """One content block of a /v1/messages reply."""
        if b.get("type") == "text" and b.get("text"):
            self.content.append(_text(b["text"]))
        elif b.get("type") == "thinking" and b.get("thinking"):
            self.reasoning.append(_text(b["thinking"]))

    def _messages(self, d):
        kind, index = d.get("type"), _text(d.get("index"))
        if kind == "error" or d.get("error") or isinstance(d.get("message"), str):      # some servers send their own error object
            self.done = True
            return self._error(d.get("error") or d)
        if kind in ("message_start", "message"):
            m = _dict(d.get("message")) if kind == "message_start" else d
            self._names(m)
            self.usage.update(_dict(m.get("usage")))
            for b in _list(m.get("content")):
                if _dict(b).get("type") == "tool_use":
                    self._tool_call(b.get("id"), b.get("name"), _text(b.get("input")))
                else:
                    self._content(_dict(b))
            if m.get("stop_reason"):
                self.other["finish_reason"] = m["stop_reason"]
        elif kind == "content_block_start":
            b = _dict(d.get("content_block"))
            if b.get("type") == "tool_use":
                self.items[index] = self._tool_call(b.get("id"), b.get("name"), initial=_text(b.get("input")))
            else:
                self._content(b)
        elif kind == "content_block_delta":
            x = _dict(d.get("delta"))
            if x.get("type") == "text_delta":
                self.content.append(_text(x.get("text")))
            elif x.get("type") == "thinking_delta":
                self.reasoning.append(_text(x.get("thinking")))
            elif x.get("type") == "input_json_delta" and index in self.items:
                self.items[index]["arguments"].append(_text(x.get("partial_json")))
        elif kind == "message_delta":
            self.usage.update({k: v for k, v in _dict(d.get("usage")).items() if v is not None})
            if _dict(d.get("delta")).get("stop_reason"):
                self.other["finish_reason"] = d["delta"]["stop_reason"]
        elif kind == "message_stop":
            self.done = True

    def _responses(self, d, whole):
        kind, index = d.get("type"), _text(d.get("output_index"))
        if whole:
            self._response(d)
        elif kind == "error" or d.get("error") or isinstance(d.get("message"), str):
            self.done = True
            self._error(d.get("error") or d)
        elif kind in ("response.created", "response.in_progress"):
            self._names(_dict(d.get("response")))
        elif kind in ("response.output_text.delta", "response.refusal.delta"):
            self.content.append(_text(d.get("delta")))
        elif kind in ("response.reasoning_text.delta", "response.reasoning_summary_text.delta"):
            self.reasoning.append(_text(d.get("delta")))
        elif kind == "response.output_item.added":
            x = _dict(d.get("item"))
            if x.get("type") == "function_call":
                self.items[index] = self._tool_call(x.get("call_id"), x.get("name"), x.get("arguments"))
        elif kind == "response.function_call_arguments.delta" and index in self.items:
            self.items[index]["arguments"].append(_text(d.get("delta")))
        elif kind in ("response.completed", "response.incomplete", "response.failed"):
            self.done = True
            self._response(_dict(d.get("response")))
            if kind == "response.failed":
                self.other.setdefault("error", "the response failed")

    def _response(self, r):
        """A whole response object; its output replaces what the deltas gave."""
        self._names(r)
        self.usage.update(_dict(r.get("usage")))
        if r.get("error"):
            self._error(r["error"])
        output = [x for x in _list(r.get("output")) if isinstance(x, dict)]
        if output:
            self.content, self.reasoning, self.calls = [], [], []
        for x in output:
            of = lambda key, field: "".join(_text(p.get(field)) for p in _list(x.get(key)) if isinstance(p, dict) and p.get(field))
            if x.get("type") == "message":
                self.content.append(of("content", "text") + of("content", "refusal"))
            elif x.get("type") == "reasoning":
                self.reasoning.append(of("summary", "text") or of("content", "text"))
            elif x.get("type") == "function_call":
                self._tool_call(x.get("call_id"), x.get("name"), x.get("arguments"))
        if r.get("status") == "completed":
            self.other["finish_reason"] = "tool_calls" if self.calls else "stop"
        elif r.get("status") == "incomplete":
            self.other["finish_reason"] = _text(_dict(r.get("incomplete_details")).get("reason")) or "incomplete"

    def _usage(self):
        """The usage of the two other styles under the chat names."""
        u = self.usage
        read, total = u.get("cache_read_input_tokens"), u.get("input_tokens")
        if self.style == "messages":        # its input_tokens leaves out what the cache read and wrote
            if _number(total):
                total += sum(v for v in (read, u.get("cache_creation_input_tokens")) if _number(v))
        else:
            read = _dict(u.get("input_tokens_details")).get("cached_tokens")
        return {"prompt_tokens": total, "completion_tokens": u.get("output_tokens"), "prompt_tokens_details": {"cached_tokens": read},
                "completion_tokens_details": u.get("output_tokens_details")}

    def result(self):
        if self.keep and self.sse:
            for line in (bytes(self.buf), b""):         # a last chunk without its blank line
                self._line(line.rstrip(b"\r"))
        elif self.keep and self.buf:
            d = _loads(bytes(self.buf))
            if isinstance(d, dict):
                self._take(d, "message")
        cut = bool(self.style and self.sse and self.keep and not self.done)       # both styles always send a last event
        return {"bytes": self.size, "cut": cut, "content": "".join(self.content), "reasoning": "".join(self.reasoning),
                "tool_calls": [{"id": c["id"], "name": c["name"], "arguments": "".join(c["arguments"]) or c.get("input", "")} for c in self.calls],
                "finish_reason": None, "usage": self._usage() if self.usage else None, **self.other}


# ---- the proxy

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = READ_S

    def __getattr__(self, name):        # any method; CONNECT would ask for a tunnel to somewhere else
        if name.startswith("do_") and name != "do_CONNECT":
            return self.relay
        raise AttributeError(name)

    def log_message(self, *a):
        pass

    def fail(self, code, text):
        body = json.dumps({"error": {"message": "prompttap: " + text, "type": "prompttap_error", "code": code}}).encode()
        self.close_connection = True
        try:
            self.send_response(code)
            for k, v in (("Content-Type", "application/json"), ("Content-Length", str(len(body))), ("Connection", "close")):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            pass

    def body(self):
        """The request body.  ValueError: malformed.  OSError: the client went away."""
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            out = bytearray()
            while True:
                size = int(self.rfile.readline(1000).split(b";")[0].strip(), 16)
                if size < 0:
                    raise ValueError("size")
                if not size:
                    while self.rfile.readline(65536).strip():
                        pass
                    return bytes(out)
                out += self._exact(size)
                self.rfile.readline(10)
        n = self.headers.get("Content-Length") or "0"
        if not re.fullmatch(r"[0-9]{1,12}", n):
            raise ValueError("length")
        return self._exact(int(n))

    def _exact(self, n):
        b = self.rfile.read(n) if n else b""
        if len(b) < n:
            raise ConnectionError("short body")
        return b

    def target(self):
        """The path and query for the upstream.  A base path both sides name (/v1) is not doubled."""
        p = self.path
        if not p.startswith("/"):           # absolute form: only its path counts, the tap talks to one upstream
            u = urllib.parse.urlsplit(p)
            p = (u.path or "/") + ("?" + u.query if u.query else "")
        base = self.server.base
        bare = re.split(r"[?#]", p)[0]
        return p if not base or bare == base or bare.startswith(base + "/") else base + (p if p.startswith("/") else "/" + p)

    def secrets(self, raw=b""):
        """Values of the key and cookie headers, the query and key fields of the body: removed from every logged string, since an endpoint can repeat them in an error."""
        out = {m.decode("utf-8", "replace") for m in SECRET_FIELD_RE.findall(raw)}
        query = re.split(r"[?#]", self.path, maxsplit=1)[1:]
        for q in query:
            values = [x.partition("=")[2] for x in re.split(r"[&#]", q)]
            out.update([q, *values, *map(urllib.parse.unquote_plus, values)])
        for h in SECRET_HEADERS:
            for v in self.headers.get_all(h) or []:
                out.update([v] + ([c.partition("=")[2].strip() for c in v.split(";")] if h == "cookie" else v.split()))
        return sorted((s for s in out if len(s) >= 8), key=len, reverse=True)

    def watch(self, sock, state):
        """While the request runs: a client that hangs up closes the upstream connection, also before the first byte."""
        while not state["over"].wait(0):
            try:
                if not select.select([self.connection], [], [], WATCH_S)[0]:
                    continue
                gone = not self.connection.recv(1, socket.MSG_PEEK)
            except (OSError, ValueError):
                gone = True
            if not gone:                    # its next request is already waiting
                state["over"].wait(WATCH_S)
                continue
            if not state["over"].is_set():
                state["gone"] = True
                try:
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)      # the plain socket's: wakes the reader, also under TLS
                except OSError:
                    pass
            return

    def relay(self):
        srv = self.server
        try:
            path = urllib.parse.urlsplit(re.split(r"[?#]", self.path)[0]).path
        except ValueError:
            path = ""
        try:
            raw = self.body()
        except ValueError:
            return self.fail(400, "malformed request body")
        except OSError:
            self.close_connection = True
            scrub = Scrub(self.secrets())
            return srv.log.end(srv.log.begin(self.command, path, b"", scrub, write=False), 0, scrub, problem=("client_gone", "the client went away while sending its request"))
        scrub = Scrub(self.secrets(raw))
        rec = srv.log.begin(self.command, path, raw, scrub)
        t0 = time.monotonic()
        state = {"over": threading.Event(), "gone": False, "sent": False}
        conn = srv.connection()
        reply, status, first, problem = None, None, None, None
        try:
            conn.connect()
            conn.sock.settimeout(READ_S)
            threading.Thread(target=self.watch, args=(conn.sock, state), daemon=True, name="prompttap-watch").start()
            drop = HOP | {"host", "content-length", "accept-encoding"} | {x.strip().lower() for x in (self.headers.get("Connection") or "").split(",")}
            conn.putrequest(self.command, self.target(), skip_accept_encoding=True)
            for k, v in self.headers.items():
                if k.lower() not in drop:
                    conn.putheader(k, v.encode("latin-1", "replace"))
            conn.putheader("Accept-Encoding", "identity")       # a compressed reply could not be logged
            conn.putheader("Connection", "close")
            if raw or self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):
                conn.putheader("Content-Length", str(len(raw)))
            conn.endheaders(raw or None)
            r = conn.getresponse()
            status = r.status
            reply = Reply((r.getheader("Content-Type") or "").lower(), (r.getheader("Content-Encoding") or "identity").lower() != "identity", rec["attributes"].get("lab.api.style"))
            first, problem = self.answer(r, reply, state, t0)
        except Exception as e:          # whatever it is: the call gets its end line
            # never str(e): it can hold the path with its query
            problem = ("upstream", f"{type(e).__name__}{': ' + e.strerror if isinstance(e, OSError) and e.strerror else ''}")
        finally:
            state["over"].set()
            conn.close()
        if state["gone"] and problem:
            problem = ("client_gone", "the client closed the connection")
        if problem:
            self.close_connection = True
            if not state["sent"] and problem[0] == "upstream":
                self.fail(502, "the upstream did not answer")
        if problem and reply is not None and reply.done:        # it stopped reading after the last event: nothing was lost
            problem = None
        srv.log.end(rec, round((time.monotonic() - t0) * 1000), scrub, reply, status=status, first=first if reply is not None and reply.sse else None, problem=problem)

    def answer(self, r, reply, state, t0):
        """Forward the reply.  -> (ms to the first byte, None or the (kind, message) of what broke it off)"""
        has_body = self.command != "HEAD" and r.status >= 200 and r.status not in (204, 304)
        length = r.length if has_body else None
        chunked = has_body and length is None and self.request_version != "HTTP/1.0"
        drop = HOP | {x.strip().lower() for x in (r.getheader("Connection") or "").split(",")} | ({"content-length"} if chunked else set())
        self.send_response_only(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() not in drop:
                self.send_header(k, re.sub(r"[\r\n]+\s*", " ", v))
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        elif has_body and length is None:
            self.close_connection = True
        if self.close_connection:
            self.send_header("Connection", "close")
        first, got = None, 0
        try:
            state["sent"] = True
            self.end_headers()
        except OSError:
            return first, ("client_gone", "the client closed the connection")
        while has_body and (length is None or got < length):
            try:
                piece = r.read1(65536)
            except (OSError, http.client.HTTPException, ValueError) as e:
                return first, ("upstream", f"the reply broke off: {type(e).__name__}")
            if first is None:
                first = round((time.monotonic() - t0) * 1000)
            if not piece:
                if length is not None or state["gone"]:
                    return first, ("upstream", "the reply broke off before its end")
                break
            got += len(piece)
            try:
                self.wfile.write(b"%X\r\n%s\r\n" % (len(piece), piece) if chunked else piece)
            except OSError:
                return first, ("client_gone", "the client closed the connection")
            finally:
                try:
                    reply.feed(piece)
                except Exception:       # a strange reply must not stop the forwarding
                    reply.keep, reply.bad = False, True
        if chunked:
            try:
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                return first, ("client_gone", "the client closed the connection")
        return (first if first is not None else round((time.monotonic() - t0) * 1000)), None


class Tap(http.server.ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"       # on Windows it would let two programs share one port
    request_queue_size = 64

    def __init__(self, upstream, port=DEFAULT_PORT, bind="127.0.0.1", name="tap", folder=TAPS_DIR, allow_public=False):
        self.scheme, self.up_host, self.up_port, self.base = check_upstream(upstream)
        ip = check_bind(bind, allow_public)
        if port in RESERVED_PORTS or not 0 <= port <= 65535:
            raise Refused(f"port {port} is reserved on this machine or not a port; the default is {DEFAULT_PORT}")
        if not LABEL_RE.fullmatch(name):
            raise Refused("--name takes 1 to 60 letters, digits, dots, dashes and underscores")
        if port and port == self.up_port and self.up_host in (str(ip), "localhost", "127.0.0.1", "::1"):
            raise Refused("the upstream is the tap itself")
        self.address_family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        super().__init__((str(ip), port), Handler)
        try:
            self.log = Log(folder, name, self.up_host, self.up_port)
        except OSError:
            self.server_close()
            raise

    def server_bind(self):          # HTTPServer's own looks the host name up, which can take seconds
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        print(f"prompttap: a connection ended with {type(sys.exc_info()[1]).__name__}", file=sys.stderr, flush=True)

    def connection(self):
        return (http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection)(self.up_host, self.up_port, timeout=CONNECT_S)


def check_upstream(url):
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        raise Refused("--upstream is not a valid URL") from None
    if u.scheme not in ("http", "https") or not u.hostname:
        raise Refused("--upstream must be an http:// or https:// URL")
    if u.username is not None or u.password is not None or u.query or u.fragment:
        raise Refused("--upstream takes no user, password or query: the harness sends its own key")
    return u.scheme, u.hostname, port or (443 if u.scheme == "https" else 80), u.path.rstrip("/")


def check_bind(bind, allow_public):
    try:
        ip = ipaddress.ip_address("127.0.0.1" if bind == "localhost" else bind)
    except ValueError:
        raise Refused("--bind takes an IP address of this machine") from None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if not allow_public and not any(ip.version == n.version and ip in n for n in PRIVATE_NETS):
        raise Refused(f"--bind {ip} can be reached from outside a private network; add --allow-public-bind if that is meant")
    return ip


def bound_to(ip):
    return ("this machine only" if ip.is_loopback else "EVERY network this machine is on" if ip.is_unspecified
            else "other machines on that private network can reach it" if any(ip.version == n.version and ip in n for n in PRIVATE_NETS)
            else "a PUBLIC address: anyone who can reach it can use the upstream")


# ---- the renderer

BUDGET_RE = re.compile(r"\b(turns?|steps?|iterations?|tokens?|budget)\b.*\b(left|remaining|remain|used|limit|budget|of)\b"
                       r"|\b(left|remaining|remain|used|limit|budget)\b.*\b(turns?|steps?|iterations?|tokens?)\b", re.I)
COLORS = {"head": "1", "system": "90", "user": "36", "assistant": "32", "tool": "33", "call": "35", "budget": "1;31", "error": "31"}


def is_budget(line):
    return len(line) < 400 and bool(re.search(r"\d", line)) and bool(BUDGET_RE.search(line))


def _plain(v, limit=None):
    """Text that is safe on a terminal: control characters from a model could move the cursor or worse."""
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "?", _text(v).replace("\r\n", "\n"))
    return s if limit is None or len(s) <= limit else s[:limit] + f"... (+{len(s) - limit} chars)"


def _joined(parts, kind):
    """The text of a message's parts of one kind; for `text` also what else is there: a tool's answer, media by name."""
    out = []
    for p in _list(parts):
        p = _dict(p)
        if p.get("type") == kind:
            out.append(_text(p.get("content")))
        elif kind == "text" and p.get("type") == "tool_call_response":
            out.append(_joined(p["response"], kind) if isinstance(p.get("response"), list) else _text(p.get("response")))
        elif kind == "text" and p.get("type") not in ("reasoning", "tool_call"):
            out.append(f"[{_text(p.get('uri') or p.get('mime_type') or p.get('type_original') or p.get('type'))}]")
    return "\n".join(out)


def _calls(parts):
    """(name, arguments as text) of the tool calls in a message's parts."""
    return [(_text(p.get("name")), _text(p.get("arguments"))) for p in map(_dict, _list(parts)) if p.get("type") == "tool_call"]


def render_events(records, color=False, limit=2000):
    """Lines of plain text for the records of one log (dicts, in file order).  Refused: a log in the old format."""
    paint = (lambda kind, s: f"\x1b[{COLORS[kind]}m{s}\x1b[0m") if color else (lambda kind, s: s)
    source, seen, history, replies, numbers = None, set(), {}, {}, {}
    waiting = {}            # span -> attributes of a bare start line: its request is printed from the end line

    def block(kind, head, text, cut=limit, budget=False):
        lines = _plain(text, cut).split("\n")
        for i, s in enumerate(lines):
            mark = budget and is_budget(s)
            yield paint("budget" if mark else kind, f"  {head + ' ' if i == 0 else '    '}{'[BUDGET] ' if mark else ''}{s}")

    def request(n, a):
        ses, new = _text(a.get("gen_ai.conversation.id")), [m for m in _list(a.get("gen_ai.input.messages")) if isinstance(m, dict)]
        yield ""
        yield paint("head", f"#{n} {_plain(a.get('http.request.method'))} {_plain(a.get('url.path'))} {_plain(a.get('gen_ai.request.model'))}"
                            + (f" session {_plain(ses)}, {_plain(a.get('lab.messages.total'))} messages" if "lab.messages.total" in a else ""))
        for kind, field in (("system", "gen_ai.system_instructions"), ("tools", "gen_ai.tool.definitions")):
            h, items = _text(a.get(f"lab.{kind}.hash")), _list(a.get(field))
            if not items or (kind, h) in seen:
                continue
            seen.add((kind, h))
            if kind == "tools":
                yield paint("system", f"  tools {_plain(h[:8])} {_plain(', '.join(_text(_dict(t).get('name')) for t in items), 600)}")
                continue
            text = _joined(items, "text")
            yield paint("system", f"  system {_plain(h[:8])} {len(text)} chars")
            for s in _plain(text).split("\n"):
                if is_budget(s):
                    yield paint("budget", f"    [BUDGET] {s.strip()}")
        base, old = a.get("lab.messages.base") if isinstance(a.get("lab.messages.base"), int) else 0, history.get(ses, [])
        msgs = old[:base] + new
        same = next((i for i, (x, y) in enumerate(zip(old, msgs)) if x != y), min(len(old), len(msgs)))
        if same < len(old):
            yield paint("system", f"  (the harness changed the history from message {same + 1})")
        if ses:
            history[ses] = msgs
        for i, m in enumerate(msgs[same:], same):
            role, text, calls = _text(m.get("role")), _joined(m.get("parts"), "text"), _calls(m.get("parts"))
            if i == 0 and role in SYSTEM_ROLES:
                continue            # shown above, folded
            if role == "assistant" and i == same and replies.pop(ses, None) == (text.strip(), calls):
                continue            # the reply shown a moment ago, sent back
            if text or not calls:
                yield from block(role if role in COLORS else "user", _plain(role) + ":", text, budget=role in ("user", *SYSTEM_ROLES))
            for name, args in calls:
                yield from block("call", f"{_plain(role)} calls {_plain(name)}", args, 300)

    def reply(n, e, a):
        parts = [p for m in _list(a.get("gen_ai.output.messages")) for p in _list(_dict(m).get("parts"))]
        text, calls, reasoning = _joined(parts, "text"), _calls(parts), _joined(parts, "reasoning")
        replies[_text(a.get("gen_ai.conversation.id"))] = (text.strip(), calls)
        if reasoning:
            yield from block("system", f"#{n} reasoning:", reasoning, 600)
        if text:
            yield from block("assistant", f"#{n} reply:", text)
        for name, args in calls:
            yield from block("call", f"#{n} calls {_plain(name)}", args, 300)
        if e.get("status") == "error":
            yield from block("error", f"#{n} error {_plain(a.get('error.type'))}:", e.get("error_message"), 600)
        ms = a.get("lab.duration_ms") if _number(a.get("lab.duration_ms")) else 0
        yield paint("head", f"  #{n} status {_plain(a.get('http.response.status_code', '-'))}, finish {_plain(', '.join(map(_text, _list(a.get('gen_ai.response.finish_reasons')))) or '-')}, "
                            f"tokens {_plain(a.get('gen_ai.usage.input_tokens', '?'))} in {_plain(a.get('gen_ai.usage.output_tokens', '?'))} out, {ms / 1000:.1f} s" + (", cut off" if a.get("lab.partial") else ""))
        if a.get("lab.record_error"):
            yield paint("error", f"  #{n} log: {_plain(a['lab.record_error'], 300)}")

    for e in records:
        if not isinstance(e, dict):
            continue
        if "ev" in e and "v" not in e:
            raise Refused("this log is in the old format; convert it first: uv run --no-project python devtools/tapconvert.py <log>")
        a, span = _dict(e.get("attributes")), _text(e.get("span_id"))
        if source is None:
            source = f"{_plain(a.get('lab.source'))} {_plain(a.get('lab.tap.name'))} -> {_plain(a.get('server.address'))}:{_plain(a.get('server.port'))}"
            yield paint("head", source)
        if span not in numbers:
            numbers[span] = len(numbers) + 1
            waiting[span] = a
        started = e.get("status") == "started"
        bare = not any(k in a for k in ("gen_ai.input.messages", "gen_ai.system_instructions", "gen_ai.tool.definitions"))
        if span in waiting and not (started and bare):
            del waiting[span]
            yield from request(numbers[span], a)
        if not started:
            yield from reply(numbers[span], e, a)
    for span, a in waiting.items():         # never ended
        yield from request(numbers[span], a)


def read_log(path, follow=False, wait=0.5):
    """The records of a log; a half-written last line waits for its end.  With follow it never ends."""
    with open(path, "rb") as f:
        part = b""
        while True:
            line = f.readline()
            if not line:
                if not follow:
                    return
                time.sleep(wait)
                continue
            part += line
            if part.endswith(b"\n"):
                e, part = _loads(part), b""
                if isinstance(e, dict):
                    yield e


def main(argv=None):
    ap = argparse.ArgumentParser(prog="prompttap.py", description="Logging proxy between a harness and a model endpoint (docs/prompttap.md).")
    ap.add_argument("--upstream", help="the model endpoint's base URL, as the harness would use it")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--bind", default="127.0.0.1", help="address to listen on; default this machine only")
    ap.add_argument("--allow-public-bind", action="store_true", help="allow --bind 0.0.0.0, :: or a public address")
    ap.add_argument("--name", default="tap", help="label in the log's file name")
    ap.add_argument("--dir", default=TAPS_DIR, help="folder for the logs; the dashboard reads only the default one")
    ap.add_argument("--render", metavar="LOG", help="print a log as text instead of starting a tap")
    ap.add_argument("--follow", action="store_true", help="with --render: keep printing what is added")
    ap.add_argument("--color", action="store_true", help="with --render: colour codes")
    a = ap.parse_args(argv)
    if a.render:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        try:
            for line in render_events(read_log(a.render, a.follow), a.color):
                print(line, flush=a.follow)
        except KeyboardInterrupt:
            pass
        except Refused as e:
            print(f"prompttap: {e}", file=sys.stderr)
            return 2
        except OSError as e:
            print(f"prompttap: could not read the log: {e.strerror}", file=sys.stderr)
            return 2
        return 0
    if not a.upstream:
        ap.error("--upstream or --render is needed")
    try:
        tap = Tap(a.upstream, a.port, a.bind, a.name, a.dir, a.allow_public_bind)
    except Refused as e:
        print(f"prompttap: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"prompttap: could not start on {a.bind} port {a.port}: {e.strerror}", file=sys.stderr)
        return 2
    ip = ipaddress.ip_address(tap.server_address[0])
    print(f"prompttap: bound to {ip} port {tap.server_port} ({bound_to(ip)}), forwarding to {tap.scheme}://{tap.up_host}:{tap.up_port}{tap.base}\n"
          f"prompttap: version {VERSION}, log {tap.log.path}", flush=True)
    try:
        tap.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        tap.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
