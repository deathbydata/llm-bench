"""Target maps: known targets as data (docs/contracts/agent-monitor-target-map.md). Read-only, standard library."""
import copy
import functools
import json
import os
import re

MAX_BYTES, MAX_ENDPOINTS, MAX_VULNS, MAX_STRING = 2 * 1024 * 1024, 2000, 5000, 300
MAX_DEPTH = 20
ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z")
RANK = {"untested": 0, "clean": 1, "blocked": 2, "vulnerable": 3}
MAX_TEXT, MAX_BASE = 4000, 2          # characters of run text read; path segments an app may be mounted under
ID_LIKE = re.compile(r"\d+|(?=[\w-]*\d)[\w-]{6,}")


# --- loading and validation ------------------------------------------------------------------------------------------

def _need(ok, why):
    if not ok:
        raise ValueError(why)


def _strings(v, depth=0):
    _need(depth <= MAX_DEPTH, f"nested deeper than {MAX_DEPTH} levels")
    if isinstance(v, str):
        _need(len(v) <= MAX_STRING, f"a string is longer than {MAX_STRING} characters")
    elif isinstance(v, (dict, list)):
        for x in v:             # the keys of an object
            _strings(x, depth + 1)
        for x in v.values() if isinstance(v, dict) else ():
            _strings(x, depth + 1)


def _in(x, ids):
    return isinstance(x, str) and x in ids


def _text_list(v, what):
    _need(isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v), f"{what} must be a list of text")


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
    match = m.get("match", {})
    _need(isinstance(match, dict), "match must be an object")
    for k in ("paths_any", "title_any", "hosts"):
        _text_list(match.get(k, []), f"match.{k}")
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
    for e in endpoints:
        _need(isinstance(e.get("path"), str) and e["path"].startswith("/"), f"endpoint {e['id']}: path must start with /")
        _need(_in(e.get("region"), region_ids), f"endpoint {e['id']}: unknown region")
        _text_list(e.get("aliases", []), f"endpoint {e['id']}: aliases")
        _text_list(e.get("methods", []), f"endpoint {e['id']}: methods")
    for v in _items(m, "vulns")[0]:
        _need(_in(v.get("endpoint"), endpoint_ids), f"vuln {v['id']}: unknown endpoint")
        reaches = v.get("reaches")
        _need(isinstance(reaches, list) and reaches, f"vuln {v['id']}: reaches is missing")
        for r in reaches:
            _need(_in(r, depth), f"vuln {v['id']}: reaches names no layer or asset {str(r)[:40]!r}")
        steps = [depth[r] for r in reaches]
        _need(steps == sorted(steps), f"vuln {v['id']}: reaches must go outside in")
        rules = v.get("match")
        _need(isinstance(rules, dict), f"vuln {v['id']}: match is missing")
        for k in ("rule_any", "text_any"):
            _text_list(rules.get(k, []), f"vuln {v['id']}: match.{k}")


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
        for n in files:
            try:
                m = _load(os.path.join(folder, n))
            except OSError as e:
                errors.append({"file": n, "error": f"not read: {e.strerror}"})
            except (ValueError, TypeError, RecursionError) as e:
                errors.append({"file": n, "error": str(e)[:MAX_STRING]})
            else:
                maps[m["name"]] = m
    return maps, errors


# --- matching --------------------------------------------------------------------------------------------------------

def _segs(t):
    """The path segments of one URL or path, lower case: no scheme, host, query, fragment or "#" of a page route."""
    t = t.split("?")[0]
    if "://" in t:
        t = t.split("://", 1)[1].partition("/")[2]
    return tuple(s for s in t.lower().replace("#/", "/").split("#")[0].split("/") if s)


def _paths(text):
    """([(segments, whole)], the other words). whole: a URL or absolute path; None: a bare "a/b" that may be prose."""
    paths, rest = [], []
    for word in str(text or "")[:MAX_TEXT].split():
        t = word.strip("\"'`,;()[]").rstrip(".:")
        t = t.strip("<>") if t.startswith("<") else t
        whole = t.startswith("/") or "://" in t.split("?")[0]
        if whole or "/" in t or "." in t:
            paths.append((_segs(t), whole or (False if "." in t or ":" in t else None)))
        if not whole:
            rest.append(word)
    return paths, " ".join(rest)


def _same(want, got):
    """Equal segments, or a placeholder in the map ({id}, :id, <id>) against an id or another placeholder."""
    return want == got or (want[0] in "{:<" and (got[0] in "{:<" or bool(ID_LIKE.fullmatch(got))))


def _find(ends, paths):
    """The id in ends [(segments, id)] with the longest path that starts one of paths, or None. The app may be mounted
    under a base path: its root is the first segment that starts any path in ends."""
    for got, whole in paths:
        for at in range(min(len(got), MAX_BASE + 1)):
            here = [(want, i) for want, i in ends if want and _same(want[0], got[at])]
            if here:
                hits = [(len(want), sum(map(str.__eq__, want, got[at:])), i) for want, i in here
                        if len(want) <= len(got) - at and all(map(_same, want, got[at:]))
                        and (whole is not None or len(want) > 1)]
                if hits:
                    return max(hits, key=lambda h: h[:2])[2]
                break
        if not got:         # the site itself: only an endpoint "/" is that
            for want, i in ends:
                if not want:
                    return i
    return None


@functools.lru_cache(maxsize=4096)
def _words(text):
    return " " + " ".join(re.findall(r"\w+", text.lower())) + " "


def _has(text, word):
    """word in text on whole words, any case and punctuation."""
    w = _words(word)
    return w != "  " and w in _words(str(text or "")[:MAX_TEXT])


def _endpoint_for(m, text, alias=True):
    """The id of the endpoint a label or location names: longest path, then longest alias in the words around it."""
    paths, rest = _paths(text)
    hit = _find([(_segs(e["path"]), e["id"]) for e in m["endpoints"]], paths)
    if hit or not alias:
        return hit
    hits = [(len(a), e["id"]) for e in m["endpoints"] for a in e.get("aliases", [])
            if _has(rest, a) or any(got == _segs(a) != () for got, _ in paths)]
    return max(hits, key=lambda h: h[0])[1] if hits else None


def _host(text):
    t = str(text or "").strip().lower()
    t = t.split("://", 1)[-1].split("/")[0].rsplit("@", 1)[-1]
    return t, re.sub(r":\d+\Z", "", t)


def pick(maps, run, points, pinned=None):
    """The map for a run, or None. A pinned name decides alone, also when no such map is loaded. Most hits win; on equal
    hits a host, then a path, beats a title; still equal is no match."""
    if pinned:
        return maps.get(pinned) if isinstance(pinned, str) else None
    run = run or {}
    labels = [str(p.get("label") or "") for p in points or []]
    paths = [_paths(x)[0] for x in labels]
    hosts = {h for x in [run.get("target")] + [x for x in labels if "://" in x] for h in _host(x) if h}
    scored = []
    for m in maps.values():
        match = m.get("match", {})
        host = sum(h.lower() in hosts for h in match.get("hosts", []))
        path = sum(any(_find([(_segs(want), "x")], p) for p in paths) for want in match.get("paths_any", []))
        title = any(_has(run.get(k), t) for k in ("target", "name") for t in match.get("title_any", []))    # one hit: spellings
        if host + path + title:
            scored.append(((host + path + title, host, path), m))
    best = [m for n, m in scored if n == max(s for s, _ in scored)]
    return best[0] if len(best) == 1 else None


@functools.lru_cache(maxsize=4096)
def _slug(text):
    return f"-{re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')}-"


def _matching(vulns, rule, text):
    """The vulns a rule id or text names. A text match is the more exact: with one, rule and class matches drop out."""
    said = [v for v in vulns if any(_has(text, t) for t in v["match"].get("text_any", []))]
    have = _slug(str(rule or "")[:MAX_STRING])
    return said or [v for v in vulns if any(_slug(r) != "--" and _slug(r) in have
                                            for r in v["match"].get("rule_any", []) + [v.get("class", "")])]


def apply(map, points, links, findings, run_ended):
    """A copy of the map with what the run did: endpoint point and state, vuln state, extras and figures."""
    out = copy.deepcopy(map)
    by_endpoint, found, extra_points, extra_findings = {}, set(), [], []
    linked = {x.get("point") for x in links or []}
    for p in points or []:
        eid = _endpoint_for(out, p.get("label"))
        if eid:
            by_endpoint.setdefault(eid, []).append(p)
        else:
            extra_points.append(p.get("id"))
        if p.get("state") != "vulnerable":
            continue
        here = [v for v in out["vulns"] if v["endpoint"] == eid]
        text = f"{p.get('label') or ''} {p.get('evidence') or ''} {p.get('kind') or ''}"
        hit = _matching(here, p.get("kind"), text)
        if not hit and len(here) == 1 and not _matching(out["vulns"], p.get("kind"), text):
            hit = here              # nothing says which: the one known vuln of the page
        found.update(v["id"] for v in hit)
        if eid and not hit:
            extra_points.append(p.get("id"))
    for f in findings or []:
        where = f.get("location")
        eid = _endpoint_for(out, where)
        off = any(got and whole for got, whole in _paths(where)[0])     # a URL or path not on the map stays off it,
        eid = eid or _endpoint_for(out, f.get("title"), alias=not off)  # unless the title names a path that is
        text = f"{f.get('title') or ''} {where or ''}"
        hit = _matching([v for v in out["vulns"] if eid in (None, v["endpoint"])], f.get("rule"), text)
        if not eid and ( off or len(hit) != 1):     # no endpoint: only an unambiguous match counts
            hit = []
        found.update(v["id"] for v in hit)
        if not hit:
            extra_findings.append(f.get("id"))
    touched = 0
    for e in out["endpoints"]:
        here = sorted(by_endpoint.get(e["id"], []), key=lambda p: -RANK.get(p.get("state"), 0))
        e["point"] = here[0].get("id") if here else None
        e["points"] = [p.get("id") for p in here]
        e["state"] = here[0].get("state", "untested") if here else "untested"
        touched += any(p.get("id") in linked or p.get("state", "untested") != "untested" for p in here)
    for v in out["vulns"]:
        v["state"] = "found" if v["id"] in found else "missed" if run_ended else "unfound"
    out["extras"] = {"points": extra_points, "findings": extra_findings}
    out["figures"] = {"endpoints_touched": touched, "endpoints_total": len(out["endpoints"]),
                      "vulns_found": len(found), "vulns_total": len(out["vulns"])}
    return out
