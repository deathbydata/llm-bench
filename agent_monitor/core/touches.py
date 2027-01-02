"""Touches: which paths of a run's target the agents' own tool calls name (docs/contracts/agent-monitor-plugin.md, "Touches").

The text of a tool call is hostile data.  It is only searched, with the fixed patterns below: never run, fetched or logged.  A touch
keeps a path and nothing else of it: no user name, password, query, body or value.  Which framework wrote the call is not known here."""
import itertools
import json
import re
import urllib.parse

from .stream import CUT

MAX_TEXT = 1 << 16          # characters read of one tool call
MAX_DEPTH = 20
MAX_FOUND = 2000            # paths worked out of one text, repeats included
MAX_LOOPS, MAX_LIST = 50, 8000
MAX_PATHS = 2000            # distinct paths kept of one run
MAX_LABEL, MAX_SEGMENTS, MAX_TAIL = 300, 20, 600
MAX_LINE_PATHS, MAX_LINE_PATH = 8, 200      # paths sent with one tool line, and the characters of one
MAX_CALL_PATHS = 200        # paths of one tool call kept for the join with the target's log
MAX_VARS = 5                # variables looked at in one path

PORTS = {"https": 443, "http": 80, "wss": 443, "ws": 80}
HOST = re.compile(r"[\w.-]{1,253}|\[[0-9a-f:.]{2,45}\]")
WORD = re.compile(r"""[^\s"'`<>(),;|\\&\x00-\x1f\x7f]+""")
INSIDE = re.compile(r"""[&;,|()<>\\]{1,4}|["'`]""")          # between two words of one query
PLAIN = re.compile(r"[\w.~+!-]{1,64}")
# a JWT, hex, mixed base64, a long run of anything: only asked of a PLAIN segment, so of 64 characters at most
SECRET = re.compile(r"eyJ.*|[0-9a-fA-F]{16,}|(?=.*\d)(?=.*[a-z])(?=.*[A-Z])[\w+-]{20,}|(?=.*\d).{32,}|[^\W_]{32,}")
NAME = r"([A-Za-z_]\w{0,31})"
VAR = re.compile(r"\$?\{(\w{1,32})\}|\$(\w{1,32})")
ASSIGNED = re.compile(r"(?<![\w-])" + NAME + r"\s{0,3}=\s{0,3}[rbfu]{0,2}[\"'`]?\Z")
USED = re.compile(r"\$?\{(\w{1,32})\}|\$(\w{1,32})|(?<![\w$.{])" + NAME + r"\s{0,3}\+\s{0,3}(?:[rbfu]{0,2}[\"'`]|" + NAME + ")")
LOOP = re.compile(r"\bfor\s{1,4}" + NAME + r"\s{1,4}in\s{1,4}")
LISTED = re.compile(r"\b" + NAME + r"\s{0,3}=\s{0,3}([\[(\"'])")
LIST_NAME = re.compile(r"[\"']?\$?\{?" + NAME)
CLOSES = {"[": "]", "(": ")", '"': '"', "'": "'"}
# what stands before a URL that is not asked for: a Referer or Origin header, the name of an output file
NOT_ASKED = re.compile(r"""(?:(?i:(?<![\w-])(?:referer|origin)(?:["']?\s{0,3}:|["']\]\s{0,3}=))\s{0,3}[rbfu]{0,2}"""
                       r"""|(?<![^\s])(?:--referer|--output(?:-document)?|-[sSkLfvi]{0,6}o|(?<!echo )-[sSkLfvi]{0,6}e)(?=[\s=])[\s=]{1,4})\s{0,3}["']?[^\s"']{0,200}\Z""")
HEADERS = ("referer", "origin")
SHELL = re.compile(r"""\\\r?\n|\\.|\$\(|["'`();&|\n#]|(?<![\w./-])(?:echo|printf)(?![\w.-])""")
NOTE = re.compile(r"^[ \t]*#[^\n\"']*", re.M)        # a comment line, also in a quoted script: up to a quote, which may end the script
COMMAND = re.compile(r"(?:^|[;&|\n(`]|(?<![\w-])(?:do|then|else))[ \t]{0,8}\Z")      # what stands before a command's name
# what follows the end of a printed text that is then requested or run: a pipe, after other pipes or the end of its loop, into one of these
PIPED = re.compile(r"(?:(?<=\|)(?!\|)|\s{0,8}(?:done|\})[ \t]{0,8}\|(?!\|))(?:[^;&|\n]{0,200}\|(?!\|)){0,3}[\s\\]{0,8}(?:sudo[ \t]{1,4})?"
                   r"(?:(?:xargs|parallel|while|sh|bash|zsh|nc|ncat|httpx|nuclei|katana|hakrawler)(?![\w.-])|python3?(?![\w.-]|[ \t]{1,4}-[mc]))")


# ---------------------------------------------------------------- the target

def _authority(text):
    """(host, port or None) of the part of a URL before its path, without a user name and password; None when it is not one."""
    text = text.rsplit("@", 1)[-1].lower()
    host, colon, port = text.rpartition(":")
    if not colon or text.endswith("]"):
        host, port = text, None
    elif not re.fullmatch(r"[0-9]{1,5}", port):
        return None
    host = host.rstrip(".")
    return (host, port and int(port)) if HOST.fullmatch(host) else None


def site(targets, aliases=()):
    """The addresses of a run's target as {(host, port)}.  `targets`: its address as the framework gives it, one or more spellings;
    `aliases`: `hosts` of its target map, a name or a name and port, where a name alone goes with the target's own ports."""
    out = set()
    for t in targets:
        if not isinstance(t, str):
            continue
        scheme, mark, rest = t.strip().partition("://")
        if mark and scheme.lower() not in PORTS:
            continue
        found = _authority(re.split(r"[/?#]", rest if mark else scheme, maxsplit=1)[0])
        if found:
            host, port = found
            out |= {(host, p) for p in ([port] if port is not None else [PORTS[scheme.lower()]] if mark else [80, 443])}
    ports = {p for _, p in out}
    for a in aliases:
        found = _authority(a.strip()) if isinstance(a, str) else None
        if found:
            out |= {(found[0], p) for p in ([found[1]] if found[1] is not None else ports)}
    return frozenset(out)


# ---------------------------------------------------------------- paths out of text

def resolved(text):
    """The segments of a path as written, `.` and `..` resolved and `;params` dropped."""
    out = []
    for s in text.split("/"):
        s = s.split(";")[0]
        name = urllib.parse.unquote(s)
        if name == "..":
            del out[-1:]
        elif name not in ("", "."):
            out.append(s)
    return out


def _segments(text):
    """The segments of a path.  What is not a plain name (an id left open, a value, a payload, a token) is `{id}`, which the
    target map's matcher takes for any id."""
    names = [urllib.parse.unquote(s) for s in resolved(text)[:MAX_SEGMENTS]]
    return [s if PLAIN.fullmatch(s) and "FUZZ" not in s and not SECRET.fullmatch(s) else "{id}" for s in names]


def path_of(tail):
    """The path of what follows the host in a URL: no query, no fragment but a `#/route`.  None when it names none."""
    head, _, route = tail[:MAX_TAIL].partition("#/")
    head, route = (_segments(re.split(r"[?#]", t, maxsplit=1)[0]) for t in (head, route))
    if (head or route) and set(head + route) == {"{id}"}:
        return None                     # nothing but a value: it says nothing
    while len("/".join(head + route)) > MAX_LABEL - 4:
        (route or head).pop()
    return "/" + "/".join(head) + (("/" if head else "") + "#/" + "/".join(route) if route else "")


def _bare(word):
    """A word without the punctuation after it."""
    return word.rstrip(".,:!*" if "[" in word else ".,:!*]")


def _word(text, at):
    m = WORD.match(text, at)
    return _bare(m.group()) if m else ""


def _loops(text):
    """[(where, variable, values)] of the `for x in ...` loops over a list that stands in the text, for shell and Python."""
    if "for" not in text:
        return []
    lists, out = {}, []
    for m in LISTED.finditer(text):
        lists[m.group(1)] = m.end(), text.find(CLOSES[m.group(2)], m.end(), m.end() + MAX_LIST)
    for m in LOOP.finditer(text):
        at, named = m.end(), LIST_NAME.match(text, m.end())
        if named and named.group(1) in lists:
            at, end = lists[named.group(1)]
        elif text[at:at + 1] in ("[", "("):
            end = text.find(CLOSES[text[at]], at, at + MAX_LIST)
        else:
            stop = re.compile(r"[;\n(]").search(text, at, at + MAX_LIST)
            end = stop.start() if stop and stop.group() != "(" else -1      # range(9), $(seq 9): not a list of words
        out.append((m.start(), m.group(1), [w.group() for w in WORD.finditer(text, at, end)] if end > at else []))
        if len(out) == MAX_LOOPS:
            break
    return out


def _asked(text):
    """The text with shell comments and what `echo` and `printf` only print blanked out, every place kept.  What is run inside
    them (`$(...)`, backticks) stays, and so does all of an `echo` piped into what requests or runs it (PIPED)."""
    if not ("#" in text or "echo" in text or "printf" in text):
        return text
    cut, stack, quoted, said, at = [], [], False, None, 0      # said: where the printed words began

    def drop(end):
        if said is not None:
            cut.append((said, end))

    while m := SHELL.search(text, at):
        t, s, at = m.group(), m.start(), m.end()
        if stack and t == stack[-1][0] and not quoted:
            drop(s)
            _, quoted, printing = stack.pop()
            said = at if printing else None
        elif t in ("$(", "`") or t == "(" and not quoted:
            drop(s)
            stack.append(("`" if t == "`" else ")", quoted, said is not None))
            quoted, said = False, None
        elif t == '"':
            quoted = not quoted
        elif quoted or t[0] == "\\":
            continue
        elif t == "'":
            at = text.find("'", at) + 1 or at
        elif t == "#":
            if not s or text[s - 1] in " \t\n;&|()":
                drop(s)
                said, at = None, text.find("\n", s)
                at = len(text) if at < 0 else at
                cut.append((s, at))
        elif t in (";", "&", "|", "\n"):
            if t == "&" or said is not None and not PIPED.match(text, at):
                drop(s)
            said = None
        elif t in ("echo", "printf") and COMMAND.search(text, max(0, s - 16), s):
            said = at
    drop(len(text))
    out, last = [], 0
    for start, end in cut:
        out += text[last:start], " " * (end - start)
        last = end
    return NOTE.sub(lambda m: " " * len(m.group()), "".join(out) + text[last:])


def paths(text, where):
    """The paths on the target `where` (as site() gives it) that this text names: in URLs, in `host:port/path`, after a variable
    that was given such a URL in the same text, and for a loop variable in either, each value of its list."""
    if CUT in text or len(text) > MAX_TEXT:             # the last word may be half a path
        text = text.partition(CUT)[0][:MAX_TEXT]
        text = text[:max(text.rfind(c) for c in " \n\"'`,") + 1]
    low = text.lower()
    if not any(host in low for host in {h for h, _ in where}):
        return set()
    text = re.sub(r"\\\r?\n", " ", _asked(text))
    names = {f"{h}:{p}" for h, p in where} | {h for h, p in where if p in (80, 443) and "." in h}
    loops, found, bases, used, left = _loops(text), set(), {}, set(), MAX_FOUND

    def add(tail, at):
        nonlocal left
        if NOT_ASKED.search(text, max(0, at - 300), at):
            return
        tail = tail[:MAX_TAIL]
        end = re.search(r"[?#]", tail)
        for m in itertools.islice(VAR.finditer(tail, 0, end.start() if end else len(tail)), MAX_VARS):
            values = next((v for start, name, v in reversed(loops) if start < at and name == (m.group(1) or m.group(2))), None)
            if values:
                break
        else:
            values, m = [""], None
        for v in values:
            if left <= 0:
                return
            left -= 1
            if "://" not in v:
                found.add(path_of(tail[:m.start()] + v + tail[m.end():] if m else tail))

    inside, last = False, 0
    for m in WORD.finditer(text):
        word, start = _bare(m.group()), m.start()
        inside, last = inside and bool(INSIDE.fullmatch(text, last, start)), m.end()
        if inside:                      # still the query of the URL before it: what it names is a value
            continue
        inside = "?" in word or "#" in word
        at = word.find("://")
        if re.search(r"[/?#]", word[:at] if at >= 0 else word.lstrip("/").partition("/")[0]):
            continue                    # in another address's path or query
        if at >= 0:
            scheme = next((s for s in PORTS if word[:at].lower().endswith(s)), None)
            rest = word[at + 3:]
            end = re.search(r"[/?#${]", rest)
            end = end.start() if end else len(rest)
            host = _authority(rest[:end]) if scheme else None
            if not host or (host[0], PORTS[scheme] if host[1] is None else host[1]) not in where:
                continue
            start += at - len(scheme)
            name = ASSIGNED.search(text[max(0, start - 48):start])
            if name:
                if name.group(1) in bases:
                    add(*bases[name.group(1)])
                bases[name.group(1)] = rest[end:][:MAX_TAIL], start
            else:
                add(rest[end:], start)
        elif "/" in word:
            head, _, tail = word.lstrip("/").partition("/")
            head = head.rpartition("=")[2].lower()
            if head in names and not (":" not in head and re.fullmatch(r"\d{1,2}", tail)):     # 192.0.2.0/24 is a network
                add("/" + tail, start + word.partition("/")[0].rfind("=") + 1)
    for m in USED.finditer(text) if bases else ():
        name = m.group(1) or m.group(2) or m.group(3)
        if name not in bases or left <= 0:
            continue
        used.add(name)
        left -= 1
        if re.search(r"[?#]|://", re.split(r"[\s\"'`]", text[max(0, m.start() - 200):m.start()])[-1]):
            continue
        end = m.end()
        if text[end:end + 2] in ('"/', "'/"):           # "$BASE"/path
            end += 1
        tail, base = "{" + m.group(4) + "}" if m.group(4) else _word(text, end), bases[name][0]
        add(base.rstrip("/") + tail if tail[:1] in ("/", "$", "{") and not re.search(r"[?#]", base) else base, m.start())
    for name in bases.keys() - used:
        add(*bases[name])
    return found - {None}


def _strings(v):
    """The texts in a tool call's arguments, whatever their shape."""
    if isinstance(v, str):
        try:
            v = json.loads(v)           # arguments in transit are JSON text
        except (ValueError, RecursionError):
            pass
    left, out, stack = MAX_TEXT, [], [(v, 0)]
    while stack and left > 0:
        v, depth = stack.pop()
        if isinstance(v, str):
            out.append(v if len(v) <= left else v[:left] + CUT)
            left -= len(v)
        elif isinstance(v, (dict, list)) and depth < MAX_DEPTH:
            if isinstance(v, dict):         # a header given as a field of its own
                v = [x for k, x in v.items() if not (depth and isinstance(x, str) and str(k).lower() in HEADERS)]
            stack += [(x, depth + 1) for x in reversed(v)]
    return out


def of_call(output, where, reshape=None):
    """[(tool name, paths, its place: which message, which tool call in it)] of the tool calls in a finished call's reply.
    `reshape(name, arguments)`: the plugin's own hook."""
    out = []
    for at, m in enumerate(output or ()):
        n = -1
        for p in m["parts"] if isinstance(m, dict) and isinstance(m.get("parts"), list) else ():
            if not isinstance(p, dict) or p.get("type") != "tool_call":
                continue
            n += 1
            name, args = p["name"][:MAX_LABEL] if isinstance(p.get("name"), str) else "", p.get("arguments")
            if reshape:
                args = reshape(name, args)
            hit = set().union(*(paths(t, where) for t in _strings(args)))
            if hit:
                out.append((name, hit, (at, n)))
    return out


def of_join(hit):
    """The paths of a tool call that a request in the target's log may be for: all, up to the bound."""
    return frozenset(hit if len(hit) <= MAX_CALL_PATHS else sorted(hit)[:MAX_CALL_PATHS])


def of_line(hit):
    """The paths a tool line is sent with, of all its call named.  A longer path is left out, not cut: a part of it is another path."""
    return sorted(p for p in hit if len(p) <= MAX_LINE_PATH)[:MAX_LINE_PATHS]


# ---------------------------------------------------------------- the touches of one run

class Touched:
    """path -> agent -> [time of the latest call, number of tool calls, the latest one's tool]."""

    def __init__(self):
        self.paths, self.dropped, self.version = {}, 0, 0

    def add(self, agent, time, calls):
        for tool, hit, _ in calls:
            self.version += 1
            for path in hit:
                mine = self.paths.setdefault(path, {}).setdefault(agent, ["", 0, ""])
                mine[1] += 1
                if (time or "") >= mine[0]:
                    mine[0], mine[2] = time or "", tool

    def trim(self):
        """Over the bound the paths untouched for longest go."""
        over = len(self.paths) - MAX_PATHS
        if over > 0:
            for path in sorted(self.paths, key=lambda p: max(t[0] for t in self.paths[p].values()))[:over]:
                del self.paths[path]
            self.dropped += over
