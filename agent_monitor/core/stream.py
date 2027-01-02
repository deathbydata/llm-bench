"""Reader of the prompt stream (docs/contracts/prompt-stream.md), for any agent harness.

Tail follows the day files of one folder and yields complete lines; Store turns lines into calls and conversations.
Everything stays in memory: nothing is written to disk, and no text from the stream is printed."""
import bisect
import collections
import datetime
import hashlib
import itertools
import json
import math
import os
import re
import threading
import time

DAY_FILE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\.jsonl")
MAX_LINE = 32 * 1024 * 1024         # a longer line is skipped
TOO_LONG = b"\n"                    # yielded for a skipped line: not a record, so Store counts it
ANCHOR = 4096                       # bytes kept from before the offset, to notice a rewritten file
MAX_BODY = 64 * 1024                # bytes of text kept of one message
MAX_TAIL = 32 * 1024                # bytes kept of the end of a conversation's first user message, when it is cut
MAX_DEPTH = 60
CUT = " [cut by the monitor]"
UNFINISHED_S = 30 * 60              # a running call is given up when its log had no new line for this long,
OVERTAKEN_S = 5 * 60                # or this long after a later call of its conversation ended
RERUN_S = 10 * 60                   # the same opening again, after more than this: a new run, not a retry
RETRY_S = 60                        # so it is from this on when the only call before ended in an error
MAX_PAST = 2000                     # conversations dropped whole that are remembered, without their calls
MAX_GONE = 50_000                   # dropped calls that are remembered by span id
MAX_EVENTS = 2000
MAX_LINES, MAX_LINE_TEXT = 400, 200     # tool lines kept, and the characters of a tool name or call id
MAX_ARG_TEXT = 2000                 # characters of a tool call's arguments kept on its line
MAX_MADE = 20_000                   # tool calls of the held calls that are known for the join with a target's log
MAX_RAW = 16 * 1024                 # characters of a tool call's arguments read for its line
NO_CONVERSATION = "(no conversation)"


# ---------------------------------------------------------------- the files

class _File:
    def __init__(self):
        self.id = self.sig = None
        self.offset = 0
        self.anchor = b""
        self.skipping = False       # the offset is inside a line that is not wanted


class Tail:
    """Follows the YYYY-MM-DD.jsonl files of `folder` by (file id, offset)."""

    def __init__(self, folder, tail_mb=32):
        self.folder = folder
        self.tail_bytes = max(1, int(tail_mb * 1024 * 1024))     # the first load's budget over all the day files
        self.files = {}             # name -> _File
        self.first = None           # the oldest file followed; None until the first load
        self.cut = False            # the first load left out something from before
        self.unplaced = {}          # files of the first load not opened yet: name -> (its size when listed, the bytes of its end to read)
        self.ok = False             # the folder could be listed at the last poll
        self.restarts = 0           # how often a file was replaced or truncated, and so read again from its start
        self.at = ("", None)        # the last yielded line's log: file name and time of its last change

    def poll(self):
        """Yields every complete line added since the last poll, oldest file first; TOO_LONG once for a line that is skipped."""
        try:
            names = sorted(n for n in os.listdir(self.folder) if DAY_FILE_RE.fullmatch(n))
        except OSError:
            self.ok = False
            return
        self.ok = True
        if not names:
            return
        if self.first is None:
            self.unplaced = self._allot(names)
            self.first = min(self.unplaced)
        for name in names:
            if name < self.first:
                continue
            f = self.files.get(name)
            try:
                if f is None:
                    f = _File()
                    if name in self.unplaced:
                        self._place(f, os.path.join(self.folder, name), *self.unplaced[name])
                        del self.unplaced[name]
                    self.files[name] = f
                yield from self._read(f, os.path.join(self.folder, name))
            except OSError:
                continue            # tried again at the next poll

    def _allot(self, names):
        """The first load's budget, newest file first: what one file does not use goes to the one before it.  Always
        includes the file before the newest: with nothing left it is followed from its end, for late lines."""
        left, take = self.tail_bytes, {}
        for i, name in enumerate(reversed(names)):
            if not left and i >= 2:
                self.cut = True
                break
            try:
                size = os.path.getsize(os.path.join(self.folder, name))
            except OSError:
                size = None         # unknown: it may need all of it
            take[name] = size, left
            left = 0 if size is None else max(0, left - size)
        return take

    def _place(self, f, path, size, take):
        """Where the first load of a file starts: `take` bytes before its end as it was listed, so that what is added
        while the older files are read leaves no gap."""
        with open(path, "rb") as h:
            st = os.fstat(h.fileno())
            f.id = (st.st_dev, st.st_ino)
            start = max(0, (st.st_size if size is None else size) - take)
            if start > st.st_size:  # truncated since
                start = 0
            if start:
                self.cut = True
                h.seek(start - 1)
                f.skipping = h.read(1) != b"\n"     # mid-line: drop the rest of it
            f.offset = start
            f.anchor = self._anchor(h, start)

    @staticmethod
    def _anchor(h, offset):
        n = min(ANCHOR, offset)
        h.seek(offset - n)
        return h.read(n)

    def _read(self, f, path):
        st = os.stat(path)
        sig = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if sig == f.sig:
            return
        with open(path, "rb") as h:
            st = os.fstat(h.fileno())
            fid = (st.st_dev, st.st_ino)
            if f.id is not None and (fid != f.id or st.st_size < f.offset or self._anchor(h, f.offset) != f.anchor):
                f.offset, f.anchor, f.skipping = 0, b"", False      # replaced or truncated: start this file again
                self.restarts += 1
            f.id = fid
            self.at = (os.path.basename(path), st.st_mtime)
            h.seek(f.offset)
            while True:
                line = h.readline(MAX_LINE)
                if line.endswith(b"\n"):
                    f.offset += len(line)
                    f.anchor = (f.anchor + line[-ANCHOR:])[-ANCHOR:]
                    if f.skipping:
                        f.skipping = False
                    else:
                        yield line
                elif line and (f.skipping or len(line) >= MAX_LINE):
                    f.offset += len(line)
                    f.anchor = (f.anchor + line[-ANCHOR:])[-ANCHOR:]
                    was, f.skipping = f.skipping, True
                    if not was:
                        yield TOO_LONG
                else:               # the end, or a half-written line: wait for its newline
                    break
        f.sig = sig


# ---------------------------------------------------------------- values from the stream

def clean(v, depth=0):
    """A copy that is always valid JSON: no NaN or Infinity, no lone surrogates, no endless nesting."""
    if isinstance(v, str):
        try:
            v.encode("utf-8")
            return v
        except UnicodeEncodeError:
            return v.encode("utf-8", "replace").decode("utf-8")
    if isinstance(v, float):
        return v if math.isfinite(v) else None
    if isinstance(v, (dict, list, tuple)):
        if depth >= MAX_DEPTH:
            return "[nested too deep]"
        if isinstance(v, dict):
            return {clean(str(k)): clean(x, depth + 1) for k, x in v.items()}
        return [clean(x, depth + 1) for x in v]
    return v


def _size(v):
    if isinstance(v, str):
        return len(v.encode("utf-8")) + 2
    if isinstance(v, dict):
        return 2 + sum(_size(k) + _size(x) for k, x in v.items())
    if isinstance(v, list):
        return 2 + sum(map(_size, v))
    return 8


def _cut_text(s, n):
    b = s.encode("utf-8")
    return s if len(b) <= n else b[:n].decode("utf-8", "ignore") + CUT


def cut_message(m):
    """The message, with its text cut to MAX_BODY bytes in all."""
    if not isinstance(m, dict):
        m = {"role": "_OTHER", "parts": [{"type": "_OTHER", "content": m}]}
    if _size(m) <= MAX_BODY:
        return m
    left = MAX_BODY

    def walk(v):
        nonlocal left
        if isinstance(v, str):
            s = _cut_text(v, left)
            left = max(0, left - len(v.encode("utf-8")))
            return s
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return [walk(x) for x in v] if isinstance(v, list) else v

    out = walk(m)
    if _size(out) > MAX_BODY + 4096:        # its bulk is not in its strings: keep it as cut text
        role = m.get("role")
        out = {"role": role if isinstance(role, str) and len(role) < 50 else "_OTHER",
               "parts": [{"type": "text", "content": _cut_text(json.dumps(m, ensure_ascii=False), MAX_BODY)}]}
    return out


def _first_user(messages, kept):
    """The first user message's (text, or "" when it holds more than text) if its copy in `kept` was cut, else None."""
    for m, k in zip(messages, kept):
        if isinstance(m, dict) and m.get("role") == "user":
            if k == m:
                return None
            said = m.get("parts", m.get("content"))
            if isinstance(said, list):
                said = [p.get("content") if isinstance(p, dict) and p.get("type") == "text" else None for p in said]
                said = "".join(said) if all(isinstance(t, str) for t in said) else None
            return said if isinstance(said, str) else ""
    return None


def _weight(messages):
    """About the bytes these messages take in memory: their text, and 1 KB each for the objects around it."""
    return sum(1024 + _size(m) for m in messages or ())


def _text(v, n=300):
    return v[:n] if isinstance(v, str) and v else None


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and abs(v) < 1 << 53 else None


# ---------------------------------------------------------------- tool calls, one line each

# white space, control characters, and those that show as nothing or turn the text around: bidi marks, zero width, fillers, tags
BLANK = re.compile("[\\s\\x00-\\x1f\\x7f-\\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e"
                   "\u2060-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e0fff]+")


def _one_line(s, limit=MAX_LINE_TEXT):
    """The start of a text on one line: each run of BLANK characters is one space."""
    out = BLANK.sub(" ", s[:4096])
    if len(out) < limit and len(s) > 4096:
        out = BLANK.sub(" ", s[:MAX_RAW])
    return out[:limit]


def _not_json(word):
    raise ValueError(word)


def _start(pieces):
    """The pieces joined, up to the one that passes MAX_RAW: the rest is not even made."""
    out, n = [], 0
    for p in pieces:
        out.append(p)
        n += len(p)
        if n > MAX_RAW:
            break
    return "".join(out)


def _json_pieces(v):
    """JSON.stringify(v), piece by piece."""
    if isinstance(v, (dict, list)):
        yield "{" if isinstance(v, dict) else "["
        for i, x in enumerate(v):
            yield "," if i else ""
            if isinstance(v, dict):
                yield json.dumps(x[:MAX_RAW], ensure_ascii=False) + ":"
                x = v[x]
            yield from _json_pieces(x)
        yield "}" if isinstance(v, dict) else "]"
    elif isinstance(v, float) and v.is_integer() and abs(v) < 1e21:
        yield str(int(v))
    else:
        yield json.dumps(v[:MAX_RAW] if isinstance(v, str) else v, ensure_ascii=False)


def arg_text(v):
    """A tool call's arguments on one line, as argText in static/model.js: "command: curl -s, timeout: 30"."""
    def flat(x):
        if isinstance(x, str):
            return x[:MAX_RAW]
        return "" if x is None else _start(_json_pieces(x))

    if isinstance(v, str) and len(v) <= MAX_BODY:       # the page has a longer one cut, so not as JSON either
        try:
            v = clean(json.loads(v, parse_constant=_not_json))
        except (ValueError, RecursionError):
            pass                        # plain text
    return _one_line(_start(f"{', ' if i else ''}{k[:MAX_RAW]}: {flat(x)}" for i, (k, x) in enumerate(v.items())) if isinstance(v, dict) else flat(v), MAX_ARG_TEXT)


def _parts(messages, kind):
    return [p for m in (messages if isinstance(messages, list) else ()) if isinstance(m, dict) and isinstance(m.get("parts"), list)
            for p in m["parts"] if isinstance(p, dict) and p.get("type") == kind]


def _call_id(p):
    return p["id"][:MAX_LINE_TEXT] if isinstance(p.get("id"), str) else None


class _Line:
    __slots__ = ("id", "span", "conversation", "time", "tool", "text", "status", "call", "order", "seq", "size",
                 "place",       # (message of the reply, tool call in it): the same in the reply as held, where a cut may cost later ones
                 "ended",       # when the call that brought the result began
                 "paths",       # what the tool call named on the target, for a subclass that knows it
                 "made")        # its _Made, also once its call is let go


def _line_size(x):
    return 512 + sum(_size(v) for v in (x.id, x.conversation, x.tool, x.text, x.call, x.ended, x.paths) if v)


class _Made:
    """One tool call of a held call, shown as a line or not.  It goes with its call."""
    __slots__ = ("id", "span", "place", "conversation", "time", "ended", "status", "tool", "call",      # as of its line
                 "order",       # (its call's order, the number in the reply)
                 "born",        # a later one was read later: the order of the lines
                 "key",         # tells it from another call's under its id; no text of the arguments is kept
                 "paths")       # all it named on the target, for a subclass that knows it


def _made_size(m):
    return 512 + _size(m.tool) + _size(m.call or "") + sum(100 + _size(p) for p in m.paths)


# ---------------------------------------------------------------- calls and conversations

class _Call:
    __slots__ = ("info", "input", "output", "tail", "base", "order", "open", "log", "seq", "size", "weight", "moved", "stream",
                 "heard",       # when its end line came, as `heard` of its log has it; None while it runs
                 "made", "made_size")       # its _Made, in the reply's order, and what of `size` is theirs


class _Conversation:
    """One segment of a stream id's calls: from a call that begins at the opening to the next one that does so again."""

    def __init__(self, cid, stream, began):
        self.id, self.stream, self.began = cid, stream, began       # began: the order of the call that made it
        self.opening, self.grown = None, False      # of the dropped calls: what the first full list was, whether a later one had more messages
        self.calls = []             # by the order of each call's first line
        self.dropped = 0
        self.last = None            # of the latest dropped call: (order, how many messages it had, its status)
        self.last_start = None      # when the latest of the dropped calls began, in seconds
        self.totals = [0, 0, 0, 0]  # of the dropped calls, as _figures
        self.returned = False       # it was dropped whole and came back
        self.prefix = (0, [])       # what the dropped calls leave behind, as _fold gives it
        self.prefix_size = 0
        self.seq = 0
        self.lost = None            # (from, to) in seconds: when the tool calls were in flight that are not held any more
        self.waits = False          # the last of them had no result yet: they were in flight until the next call at most
        self.stirred = 0            # goes up when what is known of its tool calls changes


def _fold(missing, messages, call):
    """The contract's rule, messages = messages[:base] + input, when the first `missing` messages were never read."""
    if call.input is None:          # a bare start line says nothing about the messages
        return missing, messages
    if missing < call.base <= missing + len(messages):
        return missing, messages[:call.base - missing] + call.input
    return call.base, call.input


def _count(call):
    """How many messages the call's request had."""
    return (call.info["messages_total"] or 0) if call.input is None else call.base + len(call.input)


def _figures(call):
    """Tokens in, out and from the cache, and 1 for an error."""
    i = call.info
    return i["input_tokens"] or 0, i["output_tokens"] or 0, i["cache_read_tokens"] or 0, int(i["status"] == "error")


def _seconds(text):
    """Seconds of an ISO time, or None; one without an offset is UTC."""
    try:
        t = datetime.datetime.fromisoformat(text)
        return (t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _opening(messages):
    """(count, digest of the first user message or None, digest of them all)"""
    digest = lambda v: hashlib.sha256(json.dumps(v, sort_keys=True).encode()).digest()
    user = next((m for m in messages if m.get("role") == "user"), None)
    return len(messages), user and digest(user), digest(messages)


def _restarts(conv, call):
    """Whether the call begins again at the conversation's opening, after an earlier call had gone past it, or as _rerun says.  A writer that still
    knows the earlier run marks such a call as rewritten too: then every message must be the opening's, which a compaction's are not."""
    if call.base or not call.input or call.order <= conv.began:
        return False
    first, grown, count = None, conv.grown, conv.opening and conv.opening[0]
    for c in conv.calls:
        if grown or c.order >= call.order:
            break
        if count:
            grown = _count(c) > count
        elif c.input and not c.base:        # the first full list: the opening itself may be from before the lines read
            first, count = c, len(c.input)
    if count != len(call.input) or not grown and not _rerun(conv, call):
        return False
    opening = conv.opening or _opening(first.input)
    _, user, whole = _opening(call.input)
    return whole == opening[2] if call.info["rewritten"] else user is not None and user == opening[1]


def _rerun(conv, call):
    """Whether the opening again is a new run although the conversation never went past it: the latest call began more than
    RERUN_S before, or RETRY_S when it is the only one and ended in an error.  Anything else is a retry."""
    prior = [c for c in conv.calls if c.order < call.order]
    failed = conv.dropped + len(prior) == 1 and (prior[0].info["status"] if prior else conv.last and conv.last[2]) == "error"
    starts = [t for t in (conv.last_start, *(_seconds(c.info["start_time"]) for c in prior)) if t is not None]
    at = _seconds(call.info["start_time"])
    if not starts or at is None:
        return False
    gap = at - max(starts)
    return gap > RERUN_S or failed and gap >= RETRY_S


def _walk(conv):
    """After each call: (call, missing, messages, whether messages from before it were never read).  A start line without
    input leaves `missing` as it was, so its base is compared here; those after it may build on its input, still to come."""
    missing, messages = conv.prefix
    gap = waiting = False
    for c in conv.calls:
        if c.input is not None:
            gap = waiting = False
        elif not waiting:
            gap, waiting = c.base > missing + len(messages), True
        missing, messages = _fold(missing, messages, c)
        yield c, missing, messages, missing > 0 or gap


class Store:
    """The calls and conversations of the stream.  Thread-safe."""

    def __init__(self, max_conversations=400, max_calls=300, clock=time.time, max_bytes=256 << 20):
        self.max_conversations, self.max_calls, self.clock = max(1, max_conversations), max(1, max_calls), clock
        self.max_bytes, self.bytes = max_bytes, 0           # bytes: the calls with their _Made, the prefixes, the defs and the tool lines held, about
        self.changed = threading.Condition(threading.RLock())
        self.conversations = collections.OrderedDict()      # least recently changed first
        self.segments = {}          # stream id -> its conversations
        self.past = collections.OrderedDict()               # id -> a conversation dropped whole, without calls or text; the oldest is forgotten first
        self.past_segments = {}     # stream id -> those of `past`
        self.conversations_dropped = 0                      # dropped whole and not back
        self.calls = {}             # span_id -> _Call
        self.open = {}              # the calls that still run
        self.defs = {"system": {}, "tools": {}}             # hash -> the first full copy
        self.gc_at = 2 * self.max_conversations
        self.lines = {}             # id -> _Line, oldest first: the newest MAX_LINES tool calls of all conversations
        self.made, self.born = 0, 0     # how many _Made the calls hold; how many there ever were
        self.cut, self.first_at = False, None       # cut: the first load left out the start of the log; first_at: when the first line read was written, in seconds
        self.agents = {}            # conversation id -> agent id, for a subclass that knows them
        self.heard = {}             # log -> when it got its last line
        self.last_line = None       # when the latest line of any log came
        # span id of a dropped call -> (its conversation's id and began, its figures in the totals there, whether a start line is
        # refused, whether it was dropped alone): then a late end line only corrects the totals, else it brings the call back
        self.evicted = collections.OrderedDict()
        self.order = 0
        self.bad = 0
        # Starts at the clock, so a number from before a restart is older than every event here and gives a reset.
        self.seq = self.floor = int(clock() * 1000)         # floor: the newest change no longer in `events`
        self.events = collections.deque()                   # one per sequence number

    # ---- changes

    def _event(self, kind, cid, span=None, status=None):
        self.seq += 1
        self.events.append({"seq": self.seq, "type": kind, "conversation": cid, "span_id": span, "status": status})
        if len(self.events) > MAX_EVENTS:
            self.floor = self.events.popleft()["seq"]
        self.changed.notify_all()

    def _touch(self, call):
        cid = call.info["conversation"]
        self._event("call", cid, call.info["span_id"], call.info["status"])
        call.seq = self.conversations[cid].seq = self.seq
        self.conversations.move_to_end(cid)

    def feed(self, line, log="", at=None):
        """Takes one line of the log named `log`, last written at `at` (default: now).  True if it changed something; a line
        that is not a record is counted and skipped."""
        heard = self.heard[log] = min(self.clock(), math.inf if at is None else at)
        self.last_line = max(heard, self.last_line or heard)
        try:
            e = clean(json.loads(line))
        except (ValueError, RecursionError):
            e = None
        if not isinstance(e, dict) or not isinstance(e.get("span_id"), str) or not e["span_id"]:
            with self.changed:
                self.bad += 1
            return False
        a = e.get("attributes")
        a = a if isinstance(a, dict) else {}
        span = e["span_id"][:64]
        status = _text(e.get("status"), 40) or "unknown"
        is_open = status not in ("ok", "error") and (status == "started" or not e.get("end_time"))
        with self.changed:
            if self.first_at is None:
                self.first_at = _seconds(e.get("end_time") or e.get("start_time"))
            old = self.calls.get(span)
            gone = self.evicted.get(span)
            if is_open and (gone and gone[3] or old and not old.open):
                return False        # dropped, or a start line read again after its end line
            home = self._take_back(span) if gone and not gone[4] else None
            c = _Call()
            if old:
                c.order, c.log = old.order, old.log
            else:
                self.order += 1
                c.order, c.log = self.order, log
            c.open = is_open
            c.heard = None if is_open else old.heard if old and old.heard is not None else heard
            c.seq = 0
            c.made, c.made_size = [], 0
            c.base = max(0, int(_num(a.get("lab.messages.base")) or 0))
            c.input, c.output = ([cut_message(m) for m in v] if isinstance(v, list) else None
                                 for v in (a.get("gen_ai.input.messages"), a.get("gen_ai.output.messages")))
            c.weight = _weight(c.input)     # of the input alone: what it adds to a prefix
            c.size = 2048 + c.weight + _weight(c.output)
            reasons = a.get("gen_ai.response.finish_reasons")
            c.info = {
                "span_id": span, "conversation": None, "status": status,
                "start_time": _text(e.get("start_time"), 40), "end_time": _text(e.get("end_time"), 40),
                "operation": _text(a.get("gen_ai.operation.name")), "source": _text(a.get("lab.source")),
                "lane": _text(a.get("lab.lane")), "route": _text(a.get("lab.route")), "caller": _text(a.get("lab.caller")),
                "model": _text(a.get("gen_ai.request.model")), "response_model": _text(a.get("gen_ai.response.model")),
                "input_tokens": _num(a.get("gen_ai.usage.input_tokens")), "output_tokens": _num(a.get("gen_ai.usage.output_tokens")),
                "cache_read_tokens": _num(a.get("gen_ai.usage.cache_read.input_tokens")),
                "duration_ms": _num(a.get("lab.duration_ms")), "ttft_ms": _num(a.get("lab.ttft_ms")),
                "error_type": _text(a.get("error.type")), "error_message": _text(e.get("error_message")),
                "finish_reasons": [_text(r) for r in reasons[:10]] if isinstance(reasons, list) else None,
                "partial": a.get("lab.partial") is True, "rewritten": a.get("lab.messages.rewritten") is True,
                "messages_base": c.base, "messages_total": _num(a.get("lab.messages.total")),
                "system_hash": _text(a.get("lab.system.hash"), 64), "tools_hash": _text(a.get("lab.tools.hash"), 64)}
            if gone and gone[4]:
                return self._recount(span, _figures(c))
            sid = _text(a.get("gen_ai.conversation.id"), 256)
            if sid and home and home.stream == sid:
                cid = home.id       # where it was
            elif sid:
                cid = self._segment(sid, c, old, "lab.previous_response_id" in a)
            else:
                cid = old.info["conversation"] if old else NO_CONVERSATION
            c.info["conversation"], c.stream = cid, sid or cid
            # The end of a cut first user message: "" when there is none to give.  In `size` alone: a prefix does not take it over.
            c.tail = _first_user(a["gen_ai.input.messages"], c.input) if c.input and not c.base else None
            if c.tail is not None:
                conv = self.conversations.get(cid) or self.past.get(cid)
                first = not conv or not conv.dropped and (not conv.calls or c.order <= conv.calls[0].order)
                c.tail = c.tail[-MAX_TAIL:].encode("utf-8")[-MAX_TAIL:].decode("utf-8", "ignore") if first else ""
                c.size += _size(c.tail)
            c.moved = bool(old) and (old.moved or old.info["conversation"] != cid)     # a reader may hold it under another one
            self._link(c, old)
            self._follow_tools(c, old, a.get("gen_ai.output.messages"), a.get("gen_ai.input.messages"))
            for kind, key in (("system", "gen_ai.system_instructions"), ("tools", "gen_ai.tool.definitions")):
                h = c.info[kind + "_hash"]
                if h and a.get(key) and h not in self.defs[kind]:
                    self.defs[kind][h] = a[key]
                    self.bytes += _size(a[key])
            self._limit(cid)
        return True

    def _segment(self, sid, c, old, partial):
        """The id of the conversation, among those of the stream id, that the call belongs to; a new one when it restarts.
        partial: the server holds the history, so the call's messages are not all there are."""
        convs = self.segments.get(sid, []) + self.past_segments.get(sid, [])
        if not convs:
            return sid
        if old and (old.input is not None or c.input is None) and self.conversations[old.info["conversation"]].stream == sid:
            return old.info["conversation"]     # nothing new to tell it by
        convs = [v for v in convs if v.began < c.order] or convs
        conv = max(convs, key=lambda v: v.began)
        if not partial and _restarts(conv, c):
            return f"{sid}~{c.info['span_id']}"
        if len(convs) > 1 and (c.base or c.input):      # two runs at once: the one whose messages it continues
            def fit(v):
                if c.base:          # it builds on the last call the writer saw
                    last = next((k for k in reversed(v.calls) if k.order < c.order), None)
                    order, count = (last.order, _count(last)) if last else v.last[:2] if v.last and v.last[0] < c.order else (0, None)
                    return count == c.base, order
                missing, messages = v.prefix
                for k in v.calls:
                    if k.order < c.order:
                        missing, messages = _fold(missing, messages, k)
                same = 0 if missing else next((i for i, (m, n) in enumerate(zip(messages, c.input)) if m != n), min(len(messages), len(c.input)))
                return same, v.began
            best = max(convs, key=fit)
            if not c.base or fit(best)[0]:
                conv = best
        return conv.id

    def _unlist(self, conv):
        left = self.segments[conv.stream]
        left.remove(conv)
        if not left:
            del self.segments[conv.stream]

    def _link(self, c, old):
        span, cid = c.info["span_id"], c.info["conversation"]
        if old:
            was = self.conversations[old.info["conversation"]]
            was.calls.remove(old)
            self.bytes -= old.size
            self.made -= len(old.made)
            was.stirred += bool(old.made)
            if was.id != cid:       # the start line did not name the conversation yet
                if was.calls or was.dropped:
                    self._event("conversation", was.id)
                    was.seq = self.seq
                    self._trim(was)     # the call that left may be the running one that held the others
                else:
                    del self.conversations[was.id]
                    self._unlist(was)
                    self._event("removed", was.id)
        conv = self.conversations.get(cid)
        if conv is None:
            conv = self.conversations[cid] = self._recall(cid) or _Conversation(cid, c.stream, c.order)
            self.segments.setdefault(c.stream, []).append(conv)
        bisect.insort(conv.calls, c, key=lambda x: x.order)
        self.calls[span] = c
        self.bytes += c.size
        self.open.pop(span, None)
        if c.open:
            self.open[span] = c
        self._touch(c)

    # ---- tool lines.  A line's seq is that of the event that carries it, and never below its call's: a call that is sent
    # again brings all its lines.

    def _follow_tools(self, c, old, output, input):
        """Right after _link: the lines of the tool calls whose results this call was sent, and of those it makes itself."""
        span, cid = c.info["span_id"], c.info["conversation"]
        conv = self.conversations[cid]
        at = _seconds(c.info["start_time"]) if conv.waits else None
        if at is not None and at > conv.lost[1]:
            conv.lost, conv.waits = (conv.lost[0], at), False
        results = _parts(input, "tool_call_response")
        if results:
            before, asked = {m.id: m for k in conv.calls if k.order < c.order for m in k.made}, {}
            for x in self.lines.values():       # a line may outlive its call
                if x.conversation == cid and x.order < c.order:
                    before.setdefault(x.id, x.made)
            for m in sorted(before.values(), key=lambda m: m.order):
                asked.setdefault(m.call, []).append(m)
            for p in reversed(results):         # from the newest on: a framework may use an id again
                same = asked.get(_call_id(p))       # without ids: by their order
                m = same.pop() if same else None
                if m and m.status == "running":
                    m.status = "error" if p.get("is_error") is True else "ok"
                    m.ended = c.info["start_time"] or c.info["end_time"] or m.time
                    conv.stirred += 1
                    x = self.lines.get(m.id)
                    if x:
                        x.status, x.ended, x.seq = m.status, m.ended, self.seq
                        self._resize(x)
        # the tool calls of a broken reply were not made
        made = [] if c.open or c.info["status"] == "error" else [
            ((m, k), p) for m, said in enumerate(output if isinstance(output, list) else ()) for k, p in enumerate(_parts([said], "tool_call"))]
        had = {k: x for k, x in self.lines.items() if x.span == span}
        knew = {m.id: m for m in old.made} if old else {}
        self._drop_lines(had)       # its lines go last again, as in the copy a page keeps
        for n, (place, p) in enumerate(made):
            m, text = _Made(), arg_text(p.get("arguments"))
            self.born += 1
            m.id, m.span, m.place, m.conversation, m.order, m.born = f"{span}/{n}", span, place, cid, (c.order, n), self.born
            m.time = c.info["end_time"] or c.info["start_time"]
            m.tool = _one_line(p["name"]) if isinstance(p.get("name"), str) else ""
            m.call = _call_id(p)
            m.key = hash((m.tool, text, m.call))
            line = had.get(m.id)
            was = knew.get(m.id) or line and line.made
            same = was and was.key == m.key
            m.status, m.ended, m.paths = (was.status, was.ended, was.paths) if same else ("running", None, frozenset())
            c.made.append(m)
            if n < len(made) - MAX_LINES:
                continue
            x = _Line()
            x.id, x.span, x.conversation, x.order, x.seq, x.place, x.made = m.id, span, cid, c.order, self.seq, place, m
            x.time, x.tool, x.text, x.call, x.status, x.ended = m.time, m.tool, text, m.call, m.status, m.ended
            x.paths = line.paths if same and line else None
            x.size = _line_size(x)
            self.bytes += x.size
            self.lines[x.id] = x
        self.made += len(c.made)
        self._weigh(c)
        conv.stirred += bool(c.made or knew)
        self._drop_lines(list(itertools.islice(self.lines, max(0, len(self.lines) - MAX_LINES))))

    def _drop_lines(self, ids):
        for k in ids:
            x = self.lines.pop(k)
            self.bytes -= x.size
            conv = self.conversations.get(x.conversation)
            if conv:
                conv.stirred += 1       # it may have been all that was left of its tool call

    def _weigh(self, c):
        size = sum(map(_made_size, c.made))
        self.bytes += size - c.made_size
        c.size += size - c.made_size
        c.made_size = size

    def _lose(self, conv, call, after):
        """The call's tool calls are not held any more: when they were in flight is kept.  after: the conversation's next call, or None."""
        after = after and _seconds(after.info["start_time"])
        for m in call.made:
            at = _seconds(m.time)
            if at is not None:
                end = _seconds(m.ended) if m.ended else after       # with no result seen: until the next call at most
                start, last = conv.lost or (at, at)
                conv.lost, conv.waits = (min(start, at), max(last, at, at if end is None else end)), conv.waits or end is None
        conv.stirred += 1

    def _resize(self, x):
        size = _line_size(x)
        self.bytes += size - x.size
        x.size = size

    def _shown(self, x):
        return {"id": x.id, "span_id": x.span, "time": x.time, "conversation": x.conversation, "agent": self.agents.get(x.conversation),
                "tool": x.tool, "text": x.text, "status": x.status}

    def _forget(self, call):
        span = call.info["span_id"]
        self.bytes -= call.size
        self.made -= len(call.made)
        self.calls.pop(span, None)
        self.open.pop(span, None)

    def _set_prefix(self, conv, prefix, size):
        conv.prefix = prefix
        self.bytes += size - conv.prefix_size
        conv.prefix_size = size

    def _note(self, conv, call):
        """What the conversation keeps of a call that is dropped, but for its messages."""
        if not conv.opening and call.input and not call.base:
            conv.opening = _opening(call.input)
        conv.grown = conv.grown or bool(conv.opening) and _count(call) > conv.opening[0]
        conv.last = call.order, _count(call), call.info["status"]
        at = _seconds(call.info["start_time"])
        if at is not None:
            conv.last_start = at if conv.last_start is None else max(at, conv.last_start)
        conv.totals = [a + b for a, b in zip(conv.totals, _figures(call))]
        conv.dropped += 1

    def _set_gone(self, span, what):
        """Remembers a dropped call.  Returns the oldest one, (span id, what), when that is forgotten for it."""
        self.evicted[span] = what
        return self.evicted.popitem(last=False) if len(self.evicted) > MAX_GONE else None

    def _take_back(self, span):
        """A call dropped with its whole conversation is here again: that one, if it is known, no longer counts it as dropped."""
        cid, began, figures, *_ = self.evicted.pop(span)
        conv = self.conversations.get(cid) or self.past.get(cid)
        if conv is None or conv.began != began:         # forgotten, with its totals
            return None
        conv.totals = [a - b for a, b in zip(conv.totals, figures)]
        conv.dropped -= 1
        if cid in self.conversations:
            self._event("conversation", cid)            # the call may turn up in another one
            conv.seq = self.seq
        return conv

    def _recount(self, span, figures):
        """An end line of a call that was dropped alone: its figures replace those in the totals.  True if they differ."""
        cid, began, had, *rest = self.evicted[span]
        conv = self.conversations.get(cid) or self.past.get(cid)
        if conv is None or conv.began != began or figures == had:
            return False
        conv.totals = [a - b + c for a, b, c in zip(conv.totals, had, figures)]
        self.evicted[span] = cid, began, figures, *rest
        if cid in self.conversations:
            self._event("conversation", cid)
            conv.seq = self.seq
        return True

    def _leaving(self, conv):
        """The conversation is about to be dropped whole: for a subclass that keeps more of it."""

    def _forgotten(self, conv):
        """A conversation dropped whole is not even remembered any more: for a subclass that keeps more of it."""

    def _remember(self, conv):
        self.past[conv.id] = conv
        self.past_segments.setdefault(conv.stream, []).append(conv)
        self.conversations_dropped += 1
        if len(self.past) > MAX_PAST:
            self._forgotten(self._forget_past(next(iter(self.past))))

    def _forget_past(self, cid):
        conv = self.past.pop(cid)
        left = self.past_segments[conv.stream]
        left.remove(conv)
        if not left:
            del self.past_segments[conv.stream]
        return conv

    def _recall(self, cid):
        """The conversation of that id as it was dropped, or None."""
        if cid not in self.past:
            return None
        conv = self._forget_past(cid)
        conv.returned = True
        self.conversations_dropped -= 1
        return conv

    def _drop_call(self, conv):
        call = conv.calls.pop(0)
        self._note(conv, call)
        self._lose(conv, call, conv.calls[0] if conv.calls else None)
        missing, messages = conv.prefix
        if call.input is None:
            size = conv.prefix_size
        elif missing < call.base <= missing + len(messages):       # as _fold: only what is cut off and added is measured
            size = conv.prefix_size - _weight(messages[call.base - missing:]) + call.weight
        else:
            size = call.weight
        self._set_prefix(conv, _fold(missing, messages, call), size)
        self._forget(call)
        self._set_gone(call.info["span_id"], (conv.id, conv.began, _figures(call), True, True))
        self._event("call_removed", conv.id, call.info["span_id"])
        conv.seq = self.seq

    def _drop_conversation(self):
        """The least recently changed one, but one with a running call only when all have one; the newest stays."""
        running = {c.info["conversation"] for c in self.open.values()}
        ids = list(itertools.islice(self.conversations, max(1, len(self.conversations) - 1)))
        gone = next((cid for cid in ids if cid not in running), ids[0])
        conv = self.conversations.pop(gone)
        self._unlist(conv)
        self._leaving(conv)
        missing, messages = conv.prefix
        for call in conv.calls:
            missing, messages = _fold(missing, messages, call)
        self._set_prefix(conv, (missing + len(messages), []), 0)        # all of them count as not loaded from here on
        self._drop_lines([k for k, x in self.lines.items() if x.conversation == gone])
        for call, after in zip(conv.calls, [*conv.calls[1:], None]):
            self._lose(conv, call, after)
            self._forget(call)
            if call.moved:      # a reader that missed the move does not know it was in this conversation
                self._event("call_removed", gone, call.info["span_id"])
            self._note(conv, call)
            self._set_gone(call.info["span_id"], (gone, conv.began, _figures(call), not call.open, False))
        conv.calls = []
        self._remember(conv)
        self._event("removed", gone)

    def _drop_defs(self):
        for kind, d in self.defs.items():
            used = {c.info[kind + "_hash"] for c in self.calls.values()}
            self.bytes -= sum(_size(v) for h, v in d.items() if h not in used)
            self.defs[kind] = {h: v for h, v in d.items() if h in used}
        self.gc_at = 2 * max(self.max_conversations, sum(map(len, self.defs.values())))

    def _trim(self, conv):
        """max_calls: drops the oldest calls, but none from a running one on: its messages are still to come, and the
        prefix is folded in start order.  max_bytes still drops it."""
        while len(conv.calls) > self.max_calls and not conv.calls[0].open:
            self._drop_call(conv)

    def _limit(self, cid):
        conv = self.conversations[cid]          # the newest: _touch put it last
        self._trim(conv)
        for call in list(self.calls.values()) if self.made > MAX_MADE else ():      # the oldest calls stay, without their _Made
            if call.made:
                of = self.conversations[call.info["conversation"]]
                self._lose(of, call, next((k for k in of.calls if k.order > call.order), None))
                self.made -= len(call.made)
                call.made = []
                self._weigh(call)
                if self.made <= MAX_MADE:
                    break
        while len(self.conversations) > self.max_conversations:
            self._drop_conversation()
        if sum(map(len, self.defs.values())) > self.gc_at:
            self._drop_defs()
        while self.bytes > self.max_bytes:
            if len(self.conversations) > 1:
                self._drop_conversation()
            elif conv.prefix[1]:                # its messages count as not loaded from here on
                self._set_prefix(conv, (conv.prefix[0] + len(conv.prefix[1]), []), 0)
            elif len(conv.calls) > 1:
                self._drop_call(conv)
            else:
                break
            self._drop_defs()
        self._trim(conv)        # max_bytes may have dropped the running call that held the others

    def sweep(self):
        """Marks the running calls whose end line is not expected any more: a later call of the conversation ended over OVERTAKEN_S
        ago, or the log has had no new line for over UNFINISHED_S.  A later end line still replaces the mark."""
        with self.changed:
            now = self.clock()

            def overtaken(call):
                cid = call.info["conversation"]
                return cid != NO_CONVERSATION and any(        # the calls without one have nothing to do with each other
                    c.order > call.order and c.heard is not None and now - c.heard >= OVERTAKEN_S for c in self.conversations[cid].calls)

            quiet = [c for c in self.open.values() if now - self.heard[c.log] > UNFINISHED_S or overtaken(c)]
            for call in quiet:
                call.open = False
                call.info["status"] = "unfinished"
                del self.open[call.info["span_id"]]
                self._touch(call)
            for cid in dict.fromkeys(c.info["conversation"] for c in quiet):
                self._trim(self.conversations[cid])

    # ---- views

    def _summary(self, conv):
        infos = [c.info for c in conv.calls]

        def last(key):
            return next((i[key] for i in reversed(infos) if i[key] is not None), None)

        missing, messages = conv.prefix
        earlier = missing > 0
        for _, missing, messages, earlier in _walk(conv):
            pass
        totals = [sum(n) for n in zip(conv.totals, *map(_figures, conv.calls))]
        return {"id": conv.id, "seq": conv.seq, "caller": last("caller"), "route": last("route"), "lane": last("lane"), "model": last("model"),
                "calls": len(infos), "calls_dropped": conv.dropped, "running": sum(c.open for c in conv.calls),
                "errors": sum(i["status"] == "error" for i in infos), "unfinished": sum(i["status"] == "unfinished" for i in infos),
                "input_tokens": sum(i["input_tokens"] or 0 for i in infos), "output_tokens": sum(i["output_tokens"] or 0 for i in infos),
                **dict(zip(("total_input_tokens", "total_output_tokens", "total_cache_read_tokens", "total_errors"), totals)),
                "first_time": infos[0]["start_time"] if infos else None, "last_time": last("end_time") or last("start_time"),
                "messages": missing + len(messages), "earlier_missing": earlier, "returned": conv.returned}

    def _is_reset(self, after):
        return after < self.floor or after > self.seq

    def state(self, after=0):
        """What changed after `after`, without message text but for the tool lines.  reset: this is everything, replace what you hold."""
        with self.changed:
            reset = self._is_reset(after)
            convs = [c for c in self.conversations.values() if reset or c.seq > after]
            gone = [] if reset else list(itertools.islice(self.events, after - self.floor, None))
            return {"seq": self.seq, "reset": reset, "conversations_dropped": self.conversations_dropped,
                    "removed_conversations": [e["conversation"] for e in gone if e["type"] == "removed"],
                    "removed_calls": [e["span_id"] for e in gone if e["type"] == "call_removed" and e["span_id"] not in self.calls],
                    "conversations": [self._summary(c) for c in convs],
                    "calls": [{**k.info, "seq": k.seq} for c in convs for k in c.calls if reset or k.seq > after],
                    "tool_lines": [self._shown(x) for x in self.lines.values() if reset or x.seq > after]}

    def conversation(self, cid):
        """One conversation: `messages` as rebuilt after its last call, and each call's own new messages and reply; or None."""
        with self.changed:
            conv = self.conversations.get(cid)
            if conv is None:
                return None
            missing, messages = conv.prefix
            calls = []
            for c, missing, messages, earlier in _walk(conv):
                calls.append({**c.info, "seq": c.seq, "input": c.input, "output": c.output, "earlier_missing": earlier})
            return {"seq": self.seq, "conversation": self._summary(conv), "messages_missing": missing, "messages": messages, "calls": calls,
                    **{kind: {h: d.get(h) for h in {c.info[kind + "_hash"] for c in conv.calls} if h} for kind, d in self.defs.items()}}

    def wait(self, after, timeout, limit=500):
        """(events after `after`, reset, current seq), as soon as there is one or after `timeout` seconds.
        An event has `tool_lines` when it is the latest change of any."""
        with self.changed:
            self.changed.wait_for(lambda: self.seq != after, timeout)
            if self._is_reset(after):
                return [], True, self.seq
            start = after - self.floor
            events, lines = list(itertools.islice(self.events, start, start + limit)), {}
            for x in self.lines.values() if events else ():
                if x.seq > after:
                    lines.setdefault(x.seq, []).append(self._shown(x))
            return [{**e, "tool_lines": lines[e["seq"]]} if e["seq"] in lines else e for e in events], False, self.seq
