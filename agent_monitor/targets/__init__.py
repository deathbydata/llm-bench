"""Target maps: known targets as data (docs/contracts/agent-monitor-target-map.md). Read-only, standard library."""
import copy
import json
import math
import os
import re
import urllib.parse

MAX_BYTES, MAX_ENDPOINTS, MAX_VULNS, MAX_STRING = 2 * 1024 * 1024, 2000, 5000, 300
MAX_DEPTH = 20
ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z")
RANK = {"untested": 0, "clean": 1, "blocked": 2, "vulnerable": 3}
MAX_TEXT, MAX_BASE = 4000, 2          # characters of run text read; path segments an app may be mounted under
# what {id} stands for: a number, a short or long id with a digit, hex, an e-mail-like segment
ID_LIKE = re.compile(r"\d+|(?=[\w-]*\d)[\w-]{2,}|[0-9a-f]{6,}|[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
TAG = re.compile(r"</?(?:a|b|br|code|em|i|li|p|pre|strong|tt|u)\s*/?>", re.I)
PAIRS = {")": "(", "]": "[", "}": "{", ">": "<"}
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


# --- loading and validation ------------------------------------------------------------------------------------------

def _need(ok, why):
    if not ok:
        raise ValueError(why)


def _strings(v, depth=0):
    _need(depth <= MAX_DEPTH, f"nested deeper than {MAX_DEPTH} levels")
    if isinstance(v, str):
        _need(len(v) <= MAX_STRING, f"a string is longer than {MAX_STRING} characters")
        _need(not any("\ud800" <= c <= "\udfff" for c in v), "a string holds a lone surrogate")
    elif isinstance(v, float):
        _need(not math.isnan(v), "NaN is not allowed")
    elif isinstance(v, (dict, list)):
        for x in v:             # the keys of an object
            _strings(x, depth + 1)
        for x in v.values() if isinstance(v, dict) else ():
            _strings(x, depth + 1)


def _in(x, ids):
    return isinstance(x, str) and x in ids


def _text_list(v, what):
    _need(isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v), f"{what} must be a list of text")


def _learn(v, keys, what):
    """The optional texts to learn from: an object of text; _strings has checked the length."""
    _need(isinstance(v, dict), f"{what} must be an object")
    for k in keys:
        _need(k not in v or isinstance(v[k], str) and v[k].strip(), f"{what}: {k} must be text")


def _items(m, key):
    rows = m.get(key)
    _need(isinstance(rows, list) and all(isinstance(r, dict) for r in rows), f"{key} must be a list of objects")
    seen = set()
    for r in rows:
        i = r.get("id")
        _need(isinstance(i, str) and ID.match(i), f"{key}: bad id {str(i)[:40]!r}")
        _need(i not in seen, f"{key}: duplicate id {i}")
        seen.add(i)
        for k in ("label", "title", "kind", "class", "severity"):
            _need(isinstance(r.get(k, ""), str), f"{key}: {k} of {i} must be text")
    return rows, seen


def validate(m):
    """Raise ValueError with the first fault."""
    _need(isinstance(m, dict), "not a JSON object")
    _need(type(m.get("map")) is int and m["map"] == 1, "map must be 1")
    _strings(m)
    for k in ("name", "title", "version"):
        _need(isinstance(m.get(k), str) and m[k].strip(), f"{k} is missing")
    _need(ID.match(m["name"]), "bad name")
    match = m.get("match")
    _need(isinstance(match, dict), "match must be an object")
    for k in ("paths_any", "title_any", "hosts"):
        _text_list(match.get(k, []), f"match.{k}")
    _need(not any("://" in h for h in match.get("hosts", [])), "match.hosts: an entry has a scheme")
    for k, top in (("endpoints", MAX_ENDPOINTS), ("vulns", MAX_VULNS)):
        _need(not isinstance(m.get(k), list) or len(m[k]) <= top, f"more than {top} {k}")
    layers, layer_ids = _items(m, "layers")
    _need(len(layers) >= 2, "two or more layers are needed")
    _need(layers[0]["id"] == "shell", "the first layer must be shell")
    _, region_ids = _items(m, "regions")
    assets, asset_ids = _items(m, "assets")
    _need(not layer_ids & asset_ids, "an asset has the id of a layer")
    depth = {x["id"]: n for n, x in enumerate(layers)}
    inner = layer_ids - {"shell"}
    for a in assets:
        _need(_in(a.get("layer"), inner), f"asset {a['id']}: layer must be one inside the shell")
        depth[a["id"]] = depth[a["layer"]]
    endpoints, endpoint_ids = _items(m, "endpoints")
    paths = set()
    for e in endpoints:
        _need(isinstance(e.get("path"), str) and e["path"].startswith("/"), f"endpoint {e['id']}: path must start with /")
        _need("//" not in e["path"], f"endpoint {e['id']}: path has an empty segment")
        key = tuple("{" if s[0] in "{:<" else s for s in _segs(e["path"]))
        _need(key not in paths, f"endpoint {e['id']}: duplicate path")
        paths.add(key)
        _need(_in(e.get("region"), region_ids), f"endpoint {e['id']}: unknown region")
        _text_list(e.get("aliases", []), f"endpoint {e['id']}: aliases")
        _text_list(e.get("methods", []), f"endpoint {e['id']}: methods")
    for v in _items(m, "vulns")[0]:
        _need(_in(v.get("endpoint"), endpoint_ids), f"vuln {v['id']}: unknown endpoint")
        reaches = v.get("reaches")
        _need(isinstance(reaches, list) and reaches, f"vuln {v['id']}: reaches is missing")
        for r in reaches:
            _need(_in(r, depth), f"vuln {v['id']}: reaches names no layer or asset {str(r)[:40]!r}")
        _need(len(set(reaches)) == len(reaches), f"vuln {v['id']}: reaches repeats an entry")
        steps = [depth[r] for r in reaches]
        _need(steps == sorted(steps), f"vuln {v['id']}: reaches must go outside in")
        rules = v.get("match")
        _need(isinstance(rules, dict), f"vuln {v['id']}: match is missing")
        for k in ("rule_any", "text_any"):
            _text_list(rules.get(k, []), f"vuln {v['id']}: match.{k}")
        _need(rules.get("rule_any") or rules.get("text_any"), f"vuln {v['id']}: match has no rule_any or text_any")
        if "learn" in v:
            _learn(v["learn"], ("what", "how", "reaches"), f"vuln {v['id']}: learn")
    classes = m.get("classes", {})
    _need(isinstance(classes, dict), "classes must be an object")
    for k, c in classes.items():
        _learn(c, ("what", "how"), f"classes: {k[:40]}")


def login_redirect(m):
    """(methods, statuses) of the map's `login_redirect`, or None: absent, or a shape that is not the contract's."""
    v = m.get("login_redirect")
    if not isinstance(v, dict):
        return None
    methods, status = v.get("methods"), v.get("status")
    if not (isinstance(methods, list) and methods and all(isinstance(x, str) for x in methods)
            and isinstance(status, list) and status and all(type(x) is int for x in status)):
        return None
    methods = frozenset(x.upper() for x in methods)
    return methods | {"HEAD"} if "GET" in methods else methods, frozenset(status)     # HEAD is answered as GET


def login_exempt(m):
    """The map's `login_exempt`: paths whose redirect to the login page is their normal answer."""
    v = m.get("login_exempt")
    return tuple(x for x in v if isinstance(x, str)) if isinstance(v, list) else ()


def _load(path):
    with open(path, "rb") as f:
        raw = f.read(MAX_BYTES + 1)
    _need(len(raw) <= MAX_BYTES, "file is larger than 2 MB")
    m = json.loads(raw.decode("utf-8-sig"))
    validate(m)
    return m


def load_all(shipped_dir, local_dir=None):
    """(maps by name, [{file, error}]). A local map wins over a shipped one of the same name."""
    maps, errors = {}, []
    for folder in (shipped_dir, local_dir):
        if not folder:
            continue
        try:
            files = sorted(n for n in os.listdir(folder) if n.lower().endswith(".json"))
        except OSError as e:
            errors.append({"file": os.path.basename(os.path.normpath(folder)), "error": f"folder not read: {e.strerror}"})
            continue
        here = set()
        for n in files:
            try:
                m = _load(os.path.join(folder, n))
            except OSError as e:
                errors.append({"file": n, "error": f"not read: {e.strerror}"})
            except (ValueError, TypeError, RecursionError) as e:
                errors.append({"file": n, "error": str(e)[:MAX_STRING]})
            else:
                if m["name"] in here:
                    errors.append({"file": n, "error": f"a second map named {m['name']} in this folder"})
                else:
                    here.add(m["name"])
                    maps[m["name"]] = m
    return maps, errors


# --- matching --------------------------------------------------------------------------------------------------------

def _segs(t):
    """The path segments of one URL or path, lower case: no scheme, host, query, fragment, ";" or "(" suffix, or
    ":line:col"; a "#/route" is kept, also after a query. Percent escapes are decoded once."""
    head, _, route = t.partition("#/")
    head = head.split("?")[0].split("#")[0]
    if "://" in head:
        head = head.split("://", 1)[1].partition("/")[2]
    out = []
    for s in head.split("/") + route.split("?")[0].split("#")[0].split("/"):
        s = re.split(r"[;(]", s)[0] or s
        out += [x for x in urllib.parse.unquote(s).lower().split("/") if x]
    if out:
        out[-1] = re.sub(r"(?<![:\d])(?::\d{1,9}){1,2}\Z", "", out[-1])
    return tuple(x for x in out if x)


def _trim(word):
    """A word without the punctuation and unpaired brackets around it."""
    t = word.lstrip("\"'`*([,;!")
    if t.startswith("<"):
        t = t.strip("<>")
    end, n = len(t), {c: t.count(c) for c in "()[]{}<>"}
    while end:
        c = t[end - 1]
        if c in PAIRS and n[PAIRS[c]] < n[c]:
            n[c] -= 1
        elif c not in ".,;:!?\u2026\"'`*":
            break
        end -= 1
    return t[:end]


def _split(text):
    """The words of run text: HTML tags are blanks; a comma before a path or URL and the "](" of a markdown
    link separate."""
    text = TAG.sub(" ", str(text or "")[:MAX_TEXT])
    return re.sub(r",(?=/|https?://)|\]\(", " ", text).split()


def _paths(text):
    """([(segments, whole, route)], the other words). whole: a URL, absolute path or "#/route"; None: a bare "a/b" that
    may be prose. route: the segments after "#/" (a page of a single-page app).
    No segments means a bare site address: a URL without a path, or a "/" that is all the text (beside a method)."""
    words = _split(text)
    alone = sum(w.upper() not in METHODS for w in words) == 1
    paths, rest = [], []
    for word in words:
        t = _trim(word)
        whole = t.startswith(("/", "#/")) or "://" in t.split("?")[0]
        if whole or "/" in t or "." in t:
            segs, head = _segs(t), t.split("?")[0].split("#")[0]
            if segs or "://" in head or (head == "/" and alone):
                route = _segs("#/" + t.partition("#/")[2]) if whole else ()
                paths.append((segs, whole or (False if "." in t or ":" in t else None), route))
        if not whole:
            rest.append(word)
    return paths, " ".join(rest)


def _words(text):
    """The words of a text, lower case; "_" separates."""
    return tuple(re.findall(r"[^\W_]+", str(text or "")[:MAX_TEXT].lower()))


def _slug(text):
    return tuple(re.findall(r"[a-z0-9]+", text.lower()))


def _has(text, word):
    """word in text on whole words, any case and punctuation."""
    w = _words(word)
    return bool(w) and f" {' '.join(w)} " in f" {' '.join(_words(text))} "


class _Phrases:
    """Word sequences to numbers, found in a text without trying each sequence."""

    def __init__(self):
        self.at, self.sizes, self.memo = {}, set(), {}

    def add(self, words, n):
        if words:
            self.at.setdefault(words, set()).add(n)
            self.sizes.add(len(words))

    def find(self, words):
        grams = frozenset(g for k in self.sizes for i in range(len(words) - k + 1)
                          for g in (words[i:i + k],) if g in self.at)
        if grams not in self.memo:
            self.memo[grams] = set().union(*(self.at[g] for g in grams))
        return self.memo[grams]


def _tree(ends):
    """[(segments, id)] as nested dicts by segment; "{" is any placeholder, None holds (order, id)."""
    tree = {}
    for order, (want, i) in enumerate(ends):
        node = tree
        for s in want:
            node = node.setdefault("{" if s[0] in "{:<" else s, {})
        node.setdefault(None, (order, i))
    return tree


def _id_like(s):
    return s[0] in "{:<" or bool(ID_LIKE.fullmatch(s))


def _starts(tree, s):
    return (s in tree and s[0] not in "{:<") or ("{" in tree and _id_like(s))


def _walk(tree, got, at, whole):
    """The id of the longest path (then the most literal one, then the first) that starts got[at:], or None."""
    states, best = [(tree, 0)], None
    for depth in range(1, len(got) - at + 1):
        s = got[at + depth - 1]
        states = [(node[key], same + (key != "{")) for node, same in states
                  for key, ok in ((s, s[0] not in "{:<"), ("{", "{" in node and _id_like(s))) if ok and key in node]
        if not states:
            break
        for node, same in states:
            if None in node and (whole is not None or depth > 1):
                hit = (depth, same, -node[None][0], node[None][1])
                best = max(best or hit, hit)
    return best and best[3]


def _find(tree, paths):
    """The id of the path in tree that one of paths names, or None. The app may be mounted under a base path: its root
    is the first segment that starts a path of the tree, or the next one when that leads nowhere and the next starts
    a path too."""
    for got, whole, _ in paths:
        if not got:             # the site itself: only an endpoint "/" is that
            if None in tree:
                return tree[None][1]
            continue
        for at in range(min(len(got), MAX_BASE + 1)):
            if _starts(tree, got[at]):
                hit = _walk(tree, got, at, whole)
                if hit is not None:
                    return hit
                if not (at + 1 < len(got) and _starts(tree, got[at + 1])):
                    break
    return None


class _Endpoints:
    """One map's endpoints and aliases, prepared once per call."""

    def __init__(self, m):
        self.tree = _tree([(_segs(e["path"]), e["id"]) for e in m["endpoints"]])
        names = {_words(t) for v in m.get("vulns", []) for t in v["match"].get("text_any", []) + [v.get("title", "")]}
        self.said, self.segs, self.alias, self.memo = _Phrases(), {}, [], {}
        for e in m["endpoints"]:
            for a in e.get("aliases", []):
                n = len(self.alias)
                self.alias.append(((len(a), -n), e["id"], _words(a) in names))
                self.said.add(_words(a), n)
                if _segs(a):
                    self.segs.setdefault(_segs(a), []).append(n)

    def locate(self, text, alias=True, names=True):
        """(endpoint id or None, off the map): longest path, then a "#/route" that is an alias word for word, then the
        longest alias in the words around it. A URL or path that matches nothing is off the map and has no alias. names=False: an alias that is a vuln's name is not one."""
        key = (str(text or "")[:MAX_TEXT], alias, names)
        if key not in self.memo:
            paths, rest = _paths(key[0])
            eid = _find(self.tree, paths)
            pages = [n for *_, route in paths for n in self.said.at.get(_words(" ".join(route)), ())]
            if eid is None and pages:
                eid = self.alias[min(pages)][1]
            off = eid is None and any(got and whole for got, whole, _ in paths)
            if eid is None and alias and not off:
                found = set(self.said.find(_words(rest)))
                found.update(n for got, *_ in paths for n in self.segs.get(got, ()))
                hits = [self.alias[n] for n in found if names or not self.alias[n][2]]
                eid = max(hits)[1] if hits else None
            self.memo[key] = eid, off
        return self.memo[key]


def _endpoint_for(m, text, alias=True):
    """The id of the endpoint a label or location names, or None."""
    return _Endpoints(m).locate(text, alias)[0]


def _host(text):
    t = re.split(r"[?#]", str(text or "").strip().lower(), maxsplit=1)[0]
    t = t.split("://", 1)[-1].split("/")[0].rsplit("@", 1)[-1]
    return t, re.sub(r":\d+\Z", "", t)


def pick(maps, run, points, pinned=None):
    """The map for a run, or None. A pinned name decides alone, also when no such map is loaded. Most hits win; on equal
    hits a host, then a path, beats a title; still equal is no match."""
    if pinned:
        return maps.get(pinned) if isinstance(pinned, str) else None
    run = run if isinstance(run, dict) else {}
    labels = [str(p.get("label") or "") for p in _rows(points)]
    paths = [_paths(x)[0] for x in labels]
    urls = [t for x in labels for t in map(_trim, _split(x)) if "://" in t.split("?")[0]]
    hosts = {h for x in [run.get("target")] + urls for h in _host(x) if h}
    scored = []
    for m in maps.values():
        match = m.get("match", {})
        host = sum(h.lower() in hosts for h in match.get("hosts", []))
        trees = [_tree([(_segs(want), "x")]) for want in match.get("paths_any", [])]
        path = sum(any(_find(tree, p) for p in paths) for tree in trees)
        title = any(_has(run.get(k), t) for k in ("target", "name") for t in match.get("title_any", []))    # one hit: spellings
        if host + path + title:
            scored.append(((host + path + title, host, path), m))
    best = [m for n, m in scored if n == max(s for s, _ in scored)]
    return best[0] if len(best) == 1 else None


class _Vulns:
    """One map's vulns (by their number in map order), prepared once per call."""

    def __init__(self, vulns):
        self.text, self.rule, self.on = _Phrases(), _Phrases(), {}
        for n, v in enumerate(vulns):
            self.on.setdefault(v["endpoint"], []).append(n)
            for t in v["match"].get("text_any", []):
                self.text.add(_words(t), n)
            for r in v["match"].get("rule_any", []) + [v.get("class", "")]:
                self.rule.add(_slug(r), n)

    def said(self, rule, text):
        """(vulns the text names, vulns the rule id names), over the whole map."""
        return self.text.find(_words(text)), self.rule.find(_slug(str(rule or "")[:MAX_STRING]))


def _narrow(said, here=None):
    """(vulns in map order, by text). A text match is the more exact: with one, rule and class matches drop out."""
    for found, by_text in zip(said, (True, False)):
        hit = sorted(found) if here is None else [n for n in here if n in found]
        if hit:
            return hit, by_text
    return [], False


def _one(hit, by_text, found):
    """A text match marks every vuln it names; a rule or class match one, the first not yet found."""
    return hit if by_text or not hit else [next((n for n in hit if n not in found), hit[0])]


def _rows(rows):
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, (list, tuple)) else []


def _text(v):
    return v if isinstance(v, str) else None


def apply(map, points, links, findings, run_ended):
    """A copy of the map with what the run did: endpoint point and state, vuln state, extras and figures."""
    out = copy.deepcopy(map)
    ends, vulns = _Endpoints(out), _Vulns(out["vulns"])
    by_endpoint, found, extra_points, extra_findings = {}, set(), [], []
    linked = {_text(x.get("point")) for x in _rows(links)} - {None}
    for p in _rows(points):
        pid, state = _text(p.get("id")), _text(p.get("state"))
        state = state if state in RANK else "untested"
        eid = ends.locate(p.get("label"))[0]
        if eid:
            by_endpoint.setdefault(eid, []).append((pid, state))
        else:
            extra_points.append(pid)
        if state != "vulnerable" or not eid:
            continue
        here = vulns.on.get(eid, [])
        said = vulns.said(p.get("kind"), f"{p.get('label') or ''} {p.get('evidence') or ''} {p.get('kind') or ''}")
        hit = _one(*_narrow(said, here), found)
        if not hit and len(here) == 1 and not any(said):
            hit = here              # nothing says which: the one known vuln of the page
        found.update(hit)
        if not hit:
            extra_points.append(pid)
    for f in _rows(findings):
        where = f.get("location")
        eid, off = ends.locate(where)       # a URL or path not on the map stays off it,
        if not eid:                         # unless the title names a path that is
            eid, title_off = ends.locate(f.get("title"), alias=not off, names=False)
            off = not eid and (off or title_off)
        said = vulns.said(f.get("rule"), f"{f.get('title') or ''} {where or ''}")
        if eid:
            hit = _one(*_narrow(said, vulns.on.get(eid, [])), found)
        else:                               # no endpoint: only an unambiguous text match counts
            hit, by_text = _narrow(said)
            if off or not by_text or len(hit) != 1:
                hit = []
        found.update(hit)
        if not hit:
            extra_findings.append(_text(f.get("id")))
    touched = 0
    for e in out["endpoints"]:
        here = sorted(by_endpoint.get(e["id"], []), key=lambda p: -RANK[p[1]])
        e["point"] = here[0][0] if here else None
        e["points"] = [i for i, _ in here if i is not None]
        e["state"] = here[0][1] if here else "untested"
        touched += any(i in linked or state != "untested" for i, state in here)
    for n, v in enumerate(out["vulns"]):
        v["state"] = "found" if n in found else "missed" if run_ended else "unfound"
    out["extras"] = {k: [i for i in dict.fromkeys(v) if i is not None]
                     for k, v in (("points", extra_points), ("findings", extra_findings))}
    out["figures"] = {"endpoints_touched": touched, "endpoints_total": len(out["endpoints"]),
                      "vulns_found": len(found), "vulns_total": len(out["vulns"])}
    return out
