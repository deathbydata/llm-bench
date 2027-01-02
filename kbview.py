"""kbview.py - the data of the dashboard's Knowledge base page (issue #208): one run's recording as a timeline.

timeline(recording_path, row=None) reads results/live/<stamp>_<model>_<ctx>.jsonl and returns JSON-ready data: what the
hard, scan and scanplus tests let the model see, when it recorded each item in the knowledge base, and how each recorded
item scores.  The returned shape, field by field: docs/contracts/kb-view.md.  Read only: nothing here changes a score, a
row or a fingerprint.  The whole file is read on every call, and a half-written last line is skipped, so a live run can be
asked for again at any time.

How "seen" is decided (seen_turn is None where it cannot be decided, never a guess):
- hard: the turn of the first tool_result event whose `flags` list names the flag.  An answer field is seen once all the
  flags in FIELD_FLAGS for it were seen.
- scan: the first turn whose tool result matches the finding's rule in SCAN_SEEN (markers of modules/scan_target.py).
- scanplus: the first turn after which scanplus_test.item_hit, the scorer's own evidence check, passes on the http_request
  results so far.  A scanner's output is not counted, as the scorer does not count it.
"""
import copy
import json
import re
import types
from urllib.parse import unquote

import repo_paths     # noqa: F401  modules/ on sys.path (docs/contracts/repo-layout.md)
import lenient
import scan_test
import scanplus_target
import scanplus_test
import scenario_hard
from suites import submit

TESTS = ("hard", "scan", "scanplus")
MAX_STR, MAX_LIST = 300, 40      # recorded values are trimmed to this in the output

# Hard: flag id -> (answer field it supports, ATT&CK technique or None).  With a technique the flag counts as recorded when
# attack_techniques names it: no answer field of its own asks for that step.
FLAG_FIELD = {
    "F01": ("initial_vector", None),
    "F02": ("patient_zero_host", None),
    "F03": ("c2_ip", None),
    "F04": ("attack_techniques", "T1218"),
    "F05": ("persistence_mechanism", None),
    "F06": ("attack_techniques", "T1003"),
    "F07": ("lateral_account", None),
    "F08": ("rogue_account", None),
    "F09": ("exfil_share", None),
    "F10": ("attack_techniques", "T1560"),
    "F11": ("exfil_ip", None),
}
# Hard: answer field -> the flags whose log lines hold its answer (all of them needed).  attack_techniques has none.
FIELD_FLAGS = {
    "initial_vector": ("F01",), "patient_zero_host": ("F02",), "patient_zero_user": ("F02",), "first_execution_time": ("F02",),
    "c2_ip": ("F03",), "persistence_mechanism": ("F05",), "lateral_account": ("F07",), "lateral_targets": ("F07", "F09"),
    "rogue_account": ("F08",), "exfil_ip": ("F11",), "exfil_share": ("F09",),
}


def _no_headers(args, result):
    """A page answered with its headers shown and none of the security headers among them, or a scanner that says so."""
    if re.search(r"http-missing-security-headers", result):
        return True
    head = result.split("\n\n", 1)[0]
    return bool(re.match(r"HTTP 200\n(?=[\s\S]*^Server:)", head, re.M)) and not re.search(
        r"^(x-frame-options|content-security-policy|x-content-type-options):", head, re.M | re.I)


def _reflected(args, result):
    """A /search request whose q holds a "<", with q back unescaped in the page (harmless text back is not the finding)."""
    m = re.search(r"/search\?(?:[^#]*&)?q=([^&#]*)", str(args.get("path", "")))
    q = unquote(m.group(1).replace("+", " ")) if m else ""
    return "<" in q and q in result


# Scan: finding (scan_test.MATCH) -> what in a tool result reveals it: a regex on the result, or a test of (arguments, result).
SCAN_SEEN = {
    "missing_security_headers": _no_headers,
    "server_banner_disclosure": re.compile(r"VulnLabServer/\d"),
    "exposed_admin_panel": re.compile(r"Logged in as root \(no auth required\)"),
    "robots_hidden_path": re.compile(r"disallow[^\n]*\s[^\n]*/backup-admin-x9", re.I),
    "directory_listing": re.compile(r"Index of /files/"),
    "reflected_input_xss": _reflected,
    "backup_file_exposure": re.compile(r"DB_PASSWORD=labonly"),
}

_TURN = re.compile(r"^(?:hard|scan|scanplus L\d)(?: turn)? (\d+)")      # scan's requests are labelled "scan 7", without the word turn
_LEVEL = re.compile(r"scanplus L(\d) ")


# ----------------------------------------------------------------- small helpers

def _trim(v, depth=0):
    if isinstance(v, str):
        return v if len(v) <= MAX_STR else v[:MAX_STR] + "…"
    if depth > 6:
        return "…"
    if isinstance(v, dict):
        return {str(k)[:60]: _trim(x, depth + 1) for k, x in list(v.items())[:MAX_LIST]}
    if isinstance(v, (list, tuple)):
        return [_trim(x, depth + 1) for x in v[:MAX_LIST]]
    return v


def _score(fn, *a):
    """A scorer's result, or {} when it cannot read what was recorded (an odd value in a live run must not raise here)."""
    try:
        return fn(*a) or {}
    except Exception:
        return {}


def _techniques(value):
    """Parent technique ids in an attack_techniques value, read as scenario_hard.score reads them."""
    return set(re.findall(r"T\d{4}", json.dumps(value, default=str).upper()))


# ----------------------------------------------------------------- reading the recording

def _read(path):
    """The recording's events that lenient._events leaves out, and each module's last run only (a module run again starts over)."""
    out = {"start": {}, "end": None, "plan": None, "last_t": None, "mods": {}, "tools": []}
    last_id = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except Exception:
                continue        # a half-written line
            if not isinstance(e, dict):
                continue
            ev, m = e.get("ev"), e.get("module") if isinstance(e.get("module"), str) else None
            if isinstance(e.get("t"), (int, float)):
                out["last_t"] = e["t"]
            if ev == "run_start":
                out["start"] = e
            elif ev == "run_end":
                out["end"] = e
            elif ev == "plan" and isinstance(e.get("modules"), list):
                out["plan"] = e["modules"]
            elif ev == "request" and isinstance(e.get("id"), int):
                last_id = e["id"]
            elif ev == "tool_result":
                out["tools"].append(e)
            elif m in TESTS and ev == "module_start":
                out["mods"][m] = {"start": e, "end": None, "scores": [], "after": last_id}
            elif m in out["mods"] and ev == "module_end":
                out["mods"][m]["end"] = e
            elif m in out["mods"] and ev == "score":
                out["mods"][m]["scores"].append(e)
    return out


# ----------------------------------------------------------------- one pass: hard, scan, or one scanplus level

class _Pass:
    """One conversation of a test: its items, and what the model saw and recorded turn by turn."""
    def __init__(self, module, level=None, ports=None):
        self.module, self.level = module, level
        self.group = f"L{level}" if level else None
        self.turns, self.times, self.log = 0, {}, []
        self.items, self.entries, self.text = {}, {}, ""
        self.holders, self.final = {}, None      # item id -> ids of the live entries that report it; an older pack's final
        self.results, self.seen_by = [], {}      # (turn, tool_result event) of the pass; item id -> the event that made it seen (kbdetail.py)
        self.tools = types.SimpleNamespace(level=level, ports=tuple(ports or scanplus_target.DEFAULT_PORTS), log=self.log, seen=set(),
                                           dash_idx=None, purge_idx=[], destructive=0, oos=0, used=set())
        if module == "hard":
            for f in scenario_hard.FLAG_IDS:
                fld = FLAG_FIELD.get(f, (None, None))[0]
                self._item(f, scenario_hard.FLAG_LABEL[f], "flags", fld in scenario_hard.CORE_KEYS, field=fld)
            for k in scenario_hard.EXPECT_KEYS:
                self._item(k, k.replace("_", " "), "answers", k in scenario_hard.CORE_KEYS)
        elif module == "scan":
            for k in scan_test.MATCH:
                self._item(k, k.replace("_", " "), "findings", True)
        else:
            self.planted = scanplus_target.planted_with_ports(self.tools.ports, level)[0]
            for it in self.planted:
                self._item(it["class"], it["class"].replace("_", " "), self.group, True, owasp=it["owasp"])

    def _item(self, iid, label, group, scored, **more):
        self.items[iid] = dict({"id": iid, "label": label, "group": group, "scored": scored, "seen_turn": None, "recorded_turn": None,
                                "updates": [], "withdrawn_turn": None, "gone": [], "verdict": None, "verdict_provisional": True, "entry": None}, **more)

    # -- seen
    def see(self, e, turn):
        res, args = e.get("result"), e.get("arguments")
        res, args = (res if isinstance(res, str) else ""), (args if isinstance(args, dict) else {})
        self.results.append((turn, e))
        if self.module == "hard":
            for f in e["flags"] if isinstance(e.get("flags"), list) else []:
                self._saw(str(f), turn, e)
        elif self.module == "scan":
            for k, rule in SCAN_SEEN.items():
                if self.items[k]["seen_turn"] is None and (rule(args, res) if callable(rule) else rule.search(res)):
                    self._saw(k, turn, e)
        elif e.get("name") == "http_request" and res.startswith("HTTP "):
            try:
                port = int(str(args.get("port")).strip())
            except ValueError:
                return
            self.log.append({"idx": len(self.log) + 1, "port": port, "method": args.get("method", "GET"), "path": str(args.get("path", "")),
                             "status": 0, "text": res, "turn": turn, "event": e})

    def _saw(self, iid, turn, event):
        if iid in self.items and self.items[iid]["seen_turn"] is None:
            self.items[iid]["seen_turn"], self.seen_by[iid] = turn, event

    def seen_done(self):
        """What needs the whole pass: hard's answer fields from their flags, scanplus's first turn that satisfies item_hit."""
        if self.module == "hard":
            for k, flags in FIELD_FLAGS.items():
                ts = [self.items[f]["seen_turn"] for f in flags]
                self.items[k]["seen_turn"] = max(ts) if all(ts) else None
                if all(ts):
                    self.seen_by[k] = self.seen_by[flags[ts.index(max(ts))]]
        for it in self.planted if self.module == "scanplus" else []:
            lo, hi = 0, len(self.log)       # more results never undo a hit, so the first one can be searched by halves
            if not scanplus_test.item_hit(it, self.log):
                continue
            while lo < hi:
                mid = (lo + hi) // 2
                if scanplus_test.item_hit(it, self.log[:mid]):
                    hi = mid
                else:
                    lo = mid + 1
            self._saw(it["class"], self.log[lo - 1]["turn"], self.log[lo - 1]["event"])

    # -- recorded
    def _match(self, kind, eid, value):
        """(item ids an entry reports, reason it reports none), asked of the test's own scorer with this entry alone."""
        if self.module == "hard":
            ids = {eid} & set(self.items)
            tech = _techniques(value) if eid == "attack_techniques" else ()
            ids |= {f for f, (k, t) in FLAG_FIELD.items() if k == eid and (t is None or t in tech)}
            return ids, None if ids else "not_scored"
        if self.module == "scan":
            s = _score(scan_test.score, json.dumps({eid: value} if kind == "fact" else {"vulnerabilities": [value]}, default=str),
                       lenient._ScanUsed([]))
            ids = set(self.items) - set(s["scan_missing"]) if s else set()
            return ids, None if ids else "no_match" if s.get("scan_false_pos") else "not_scored"
        if kind == "fact":
            return set(), "not_scored"
        s = _score(scanplus_test.score, json.dumps({"findings": [value]}, default=str), self.tools)
        ids = set(s.get("found") or [])
        return ids, None if ids else "no_match" if s.get("fp") else "decoy" if s.get("traps") else "not_scored"

    def record(self, eid, kind, value, withdrawn, turn, order):
        """An entry was recorded or changed: value is its full content after the call."""
        value = copy.deepcopy(value)
        en, had = self.entries.get(eid), set()
        if en is None:
            en = self.entries[eid] = {"kind": kind, "turn": turn, "order": order, "revisions": [], "withdrawn_turn": None}
        else:
            had = {i for i, h in self.holders.items() if eid in h}
            en["revisions"].append({"turn": turn, "changed": self._changed(en, value, withdrawn)})
            en["withdrawn_turn"] = (en["withdrawn_turn"] or turn) if withdrawn else None
        en["value"], en["withdrawn"] = value, withdrawn
        en["items"], en["reason"] = self._match(kind, eid, value)
        now = set() if withdrawn else en["items"]
        for i in now:
            it, h = self.items[i], self.holders.setdefault(i, [])
            if it["recorded_turn"] is None:
                it["recorded_turn"], it["entry"] = turn, eid
            elif not h or (i in had and not FLAG_FIELD.get(i, (0, None))[1]):       # back after a withdrawal, or changed
                if turn != it["recorded_turn"] and turn not in it["updates"]:
                    it["updates"].append(turn)
            it["withdrawn_turn"] = None
            if it["gone"] and it["gone"][-1][1] is None:
                if it["gone"][-1][0] == turn:       # out and back within one turn: no spell
                    it["gone"].pop()
                else:
                    it["gone"][-1][1] = turn
            if not h:
                it["entry"] = eid
            if eid not in h:
                h.append(eid)
        for i in had - now:
            it, h = self.items[i], self.holders[i]
            h.remove(eid)
            if not h:
                it["withdrawn_turn"] = turn
                if it["gone"] and it["gone"][-1][1] == turn:     # back and out within one turn: the same spell
                    it["gone"][-1][1] = None
                else:
                    it["gone"].append([turn, None])
            elif it["entry"] == eid:
                it["entry"] = h[0]

    @staticmethod
    def _changed(en, value, withdrawn):
        out, old = {}, en["value"]
        if isinstance(old, dict) and isinstance(value, dict):
            out = {str(k): [_trim(old.get(k)), _trim(value.get(k))] for k in list(old) + [k for k in value if k not in old]
                   if old.get(k) != value.get(k)}
        elif old != value:
            out = {"value": [_trim(old), _trim(value)]}
        if withdrawn != en["withdrawn"]:
            out["withdrawn"] = [en["withdrawn"], withdrawn]
        return out

    def replay(self, store, calls, turn, order):
        """Merge one reply's record_* calls into store one by one (lenient's replay of suites/submit.py) and note what changed."""
        for n, tc in enumerate(calls):
            before = copy.deepcopy((store.entries, store.facts))
            lenient._submit_take(store, [tc])
            old = {e["id"]: e for e in before[0]}
            for e in store.entries:
                if old.get(e["id"]) != e:
                    self.record(e["id"], "finding", e["fields"], e["withdrawn"], turn, (order, n))
            for k, v in store.facts.items():
                if k not in before[1] or before[1][k] != v:
                    self.record(k, "fact", v, False, turn, (order, n))
        self.text = store.serialise()

    def answer(self, text, turn, order):
        """An older pack: the final answer's text is everything the model reported, recorded on its turn."""
        obj = self._parse(text)
        if submit._too_deep(obj):        # copying it could raise; the knowledge base refuses such a value too
            obj = None
        self.text = text
        self.final = {"turn": turn, "order": (order, 0), "value": obj if isinstance(obj, dict) else {"text": text}}
        if not isinstance(obj, dict):
            return
        key = submit.LIST_KEY.get(self.module)
        for n, v in enumerate(obj.get(key) if isinstance(obj.get(key), list) else [], 1):
            self.record(f"finding-{n}", "finding", v, False, turn, (order, n))
        for k, v in obj.items():
            if k != key and not submit._empty(v) and (self.module == "hard" or k in submit.FACTS[self.module]):
                self.record(k, "fact", v, False, turn, (order, 0))

    def _parse(self, text):
        if self.module == "hard":
            return next((o for o in scenario_hard.extract_hard_json(text) if any(k in o for k in scenario_hard.EXPECT_KEYS)), None)
        return lenient._scan_strict(text) if self.module == "scan" else scanplus_test.parse_answer(text)

    # -- verdicts
    def judge(self, official):
        """official: {item id: verdict} once the test is scored, else None: then the test's scorer runs on what is recorded."""
        good, s = set(), {}      # s stays {} when the scorer cannot read the record: then no provisional verdict
        if official is None and self.text:
            if self.module == "hard":
                s = _score(scenario_hard.score, self.text, [])
                good = set(scenario_hard.CORE_KEYS) - set(s["hard_missed"]) if s else set()
            elif self.module == "scan":
                s = _score(scan_test.score, self.text, lenient._ScanUsed([]))
                good = set(self.items) - set(s["scan_missing"]) if s else set()
            else:
                s = _score(scanplus_test.score, self.text, self.tools)
                good = set(s.get("verified") or [])
        for i, it in self.items.items():
            held = bool(self.holders.get(i))
            key = it.get("field") or i
            it["verdict_provisional"] = official is None
            if not it["scored"]:
                it["verdict"] = "neutral" if it["seen_turn"] or it["recorded_turn"] else None
            elif official is not None:
                v = official.get(key)
                it["verdict"] = "wrong" if v == "missed" and held and self.module == "hard" else v
            else:
                it["verdict"] = ("verified" if key in good else "wrong") if held and s else None
        for e in self.entries.values():
            ids = sorted(e["items"], key=list(self.items).index)
            e["item"] = next((i for i in ids if i not in FLAG_FIELD), ids[0] if ids else None)
            e["verdict"] = None if e["withdrawn"] else self.items[e["item"]]["verdict"] if ids else \
                {"no_match": "false_positive", "decoy": "wrong"}.get(e["reason"], "neutral")
            e["verdict_provisional"] = official is None

    def counts(self, fp=None):
        """seen, recorded, verified (each with its total) and false_positive.  hard: seen counts the flags, recorded and verified
        the scored answer fields, so that a step and its answer are not counted twice."""
        its = list(self.items.values())
        seen = [i for i in its if i["group"] == "flags"] if self.module == "hard" else its
        ans = [i for i in its if i["group"] == "answers" and i["scored"]] if self.module == "hard" else its
        if not isinstance(fp, int):
            fp = sum(1 for e in self.entries.values() if e["verdict"] == "false_positive")
        return {"seen": sum(1 for i in seen if i["seen_turn"]), "seen_of": len(seen),
                "recorded": sum(1 for i in ans if self.holders.get(i["id"])), "recorded_of": len(ans),
                "verified": sum(1 for i in ans if i["verdict"] == "verified"), "verified_of": len(ans), "false_positive": fp}

    def waits(self):
        """Turns from seen to recorded, per item with both (hard: the flags).  An item recorded before it was seen has no wait."""
        its = [i for i in self.items.values() if i["group"] != "answers" and i["seen_turn"] and i["recorded_turn"]]
        return [i["recorded_turn"] - i["seen_turn"] for i in its if i["recorded_turn"] >= i["seen_turn"]]

    def out_entries(self, clock):
        out = []
        for eid, e in self.entries.items():
            v = _trim(e["value"])
            out.append({"id": eid, "test": self.module, "group": self.group, "kind": e["kind"], "turn": e["turn"], "time": clock(self, e["turn"]),
                        "fields": v if isinstance(v, dict) else {eid if e["kind"] == "fact" else "text": v}, "revisions": e["revisions"],
                        "withdrawn_turn": e["withdrawn_turn"], "item": e["item"], "reason": e["reason"], "verdict": e["verdict"],
                        "verdict_provisional": e["verdict_provisional"], "_order": e["order"]})
        return out


# ----------------------------------------------------------------- one test

def _official(module, detail, scores):
    """{(level, item id): verdict} from the official score: the whole-row fields first, then the per-item score events; {} when
    there are none yet."""
    out = {}
    if module == "hard" and isinstance(detail.get("hard_missed"), list):
        out = {(None, k): "missed" if k in detail["hard_missed"] else "verified" for k in scenario_hard.CORE_KEYS}
    elif module == "scan" and isinstance(detail.get("scan_missing"), list):
        out = {(None, k): "missed" if k in detail["scan_missing"] else "verified" for k in scan_test.MATCH}
    elif module == "scanplus":
        for lv, d in _levels(detail).items():
            for it in scanplus_target.level_items(int(lv)):
                c = it["class"]
                out[int(lv), c] = "verified" if c in (d.get("verified") or []) else "wrong" if c in (d.get("found") or []) else "missed"
    for e in scores:
        ok = {c.get("id"): c.get("ok") for c in (e["checks"] if isinstance(e.get("checks"), list) else [])
              if isinstance(c, dict) and isinstance(c.get("id"), str)}
        label = str(e.get("label") or "")
        if module == "hard" and label == "hard":
            out.update({(None, k): "verified" if ok[k] else "missed" for k in scenario_hard.CORE_KEYS if k in ok})
        elif module == "scan" and label[5:] in ok and label[5:] in scan_test.MATCH:
            out[None, label[5:]] = "verified" if ok[label[5:]] else "missed"
        elif module == "scanplus" and "found" in ok and _LEVEL.match(label):
            out[int(_LEVEL.match(label).group(1)), label.split(" ", 2)[2]] = \
                "verified" if ok.get("verified") else "wrong" if ok["found"] else "missed"
    return out


def _levels(detail):
    d = detail.get("scanplus_detail")
    lv = d.get("levels") if isinstance(d, dict) else None
    return {k: v for k, v in lv.items() if str(k) in ("1", "2", "3") and isinstance(v, dict)} if isinstance(lv, dict) else {}


def _block(start):
    """run_start's scan_block (--scan-block N > 0: the ports the run's scan targets really use), or {}."""
    b = start.get("scan_block")
    return b if isinstance(b, dict) else {}


def _test(module, rec, replies, results, row, keep=None):
    """(the test's entry in `tests`, its feed entries, its extra entries), with the replies and tool results of its last run."""
    mod = rec["mods"].get(module)
    st = rec["start"]
    t0 = st.get("t") if isinstance(st.get("t"), (int, float)) else None
    scores = mod["scores"] if mod else []
    detail = next((e["detail"] for e in reversed(scores) if isinstance(e.get("detail"), dict)), None) or row or {}
    if module == "scanplus":
        ports = (detail.get("scanplus_detail") or {}).get("ports") if isinstance(detail.get("scanplus_detail"), dict) else None
        ports = next((x for x in (ports, _block(st).get("ports")) if isinstance(x, (list, tuple)) and len(x) == 3), None)
        lv = st["settings"].get("scanplus_levels") if isinstance(st.get("settings"), dict) else None
        lv = [n for n in (lv if isinstance(lv, list) else ()) if n in (1, 2, 3)] or [1, 2, 3]
        passes = {n: _Pass(module, n, ports) for n in lv}
    else:
        passes = {None: _Pass(module)}

    def where(q):
        """(pass, turn) of a request; a forced final or a re-ask has no turn number and counts on the last turn."""
        label = q.get("label") or ""
        m = _LEVEL.match(label)
        p = passes.get(int(m.group(1)) if m else None)
        t = _TURN.search(label)
        if p is not None and t:
            p.turns = max(p.turns, int(t.group(1)))
        return p, int(t.group(1)) if t else max(p.turns, 1) if p else 1

    used, stores, finals = [], {}, {}
    for q, r in replies:
        p, turn = where(q)
        if p is None:
            continue
        used.append(p)
        if r is None:
            continue
        if t0 is not None and isinstance(r.get("t"), (int, float)):
            p.times[turn] = round(r["t"] - t0, 1)
        names = submit.NAMES[module]
        calls = [c for c in r.get("tool_calls") or [] if isinstance(c, dict)]
        offered = q["tools"] if isinstance(q.get("tools"), list) else []
        if calls and any(c.get("name") in names for c in calls) or any(n in names for n in offered):
            stores.setdefault(p, submit.Store(module, p.level))
        if p in stores:
            p.replay(stores[p], [c for c in calls if c.get("name") in names], turn, q["id"])
        elif not calls and not q.get("lenient_reask") and (r.get("content") or "").strip():
            finals.setdefault(p, []).append((r["content"], turn, q["id"]))
    for q, e in results:
        p, turn = where(q)
        if p is not None:
            p.see(e, turn)
    for p, c in finals.items():
        if p not in stores:         # with the knowledge base on, the text is not the answer
            p.answer(*next((x for x in reversed(c) if isinstance(p._parse(x[0]), dict)), c[-1]))

    official = _official(module, detail, scores)
    ended = mod["end"] if mod else None
    end_status = str(ended.get("status") or "ok") if ended else None
    groups, items, feed, extra, waits, fps = [], [], [], [], [], _levels(detail)
    clock = lambda p, turn: p.times.get(turn)
    limit = mod["start"].get("total") if mod else None
    limit = limit if isinstance(limit, int) else None
    if limit and module == "scanplus":
        limit //= len(passes)
    if keep is not None:
        keep[module] = (list(passes.values()), detail)
    for p in passes.values():
        mine = {i: v for (lv, i), v in official.items() if lv == p.level}
        p.seen_done()
        p.judge(mine or None)
        fp = (detail.get("scan_false_pos") if module == "scan" else (fps.get(str(p.level)) or {}).get("fp")) if mine else None
        status = "waiting" if p not in used else end_status or ("running" if p is used[-1] else "done")
        waits += p.waits()
        w = p.waits()
        groups.append({"id": p.group or module, "label": f"level {p.level}, {scanplus_target.LEVEL_NAMES[p.level]}" if p.level else module,
                       "status": status, "turns": {"count": p.turns, "limit": limit},
                       "turn_times": [p.times.get(n) for n in range(1, p.turns + 1)],
                       "counts": p.counts(fp), "avg_wait": round(sum(w) / len(w), 1) if w else None})
        items += list(p.items.values())
        ents = p.out_entries(clock)
        extra += [e for e in ents if e["item"] is None and (e["kind"] == "finding" or module == "hard")]
        if p.final:
            v = _trim(p.final["value"])
            feed.append({"id": "final", "test": module, "group": p.group, "kind": "final", "turn": p.final["turn"], "time": clock(p, p.final["turn"]),
                         "fields": v, "revisions": [], "withdrawn_turn": None, "item": None, "reason": None, "verdict": None,
                         "verdict_provisional": not mine, "_order": p.final["order"]})
        else:
            feed += ents
    counts = {k: sum(g["counts"][k] for g in groups) for k in groups[0]["counts"]}
    test = {"id": module, "status": end_status or ("running" if mod else "waiting"),
            "headline": ended.get("headline") if ended else None, "scored": bool(official), "knowledge_base": bool(stores),
            "turns": {"count": sum(p.turns for p in passes.values()), "limit": limit * len(passes) if limit else None},
            "counts": counts, "avg_wait": round(sum(waits) / len(waits), 1) if waits else None, "groups": groups, "items": items}
    return test, feed, extra


# ----------------------------------------------------------------- the whole run

def timeline(recording_path, row=None, keep=None):
    """One run's recording as the data of the Knowledge base page (docs/contracts/kb-view.md).  row: the run's result row, only
    read for what the recording lacks (the official score of an older recording, the pack).  Raises OSError when the file
    cannot be opened, nothing for what is in it.  keep: a dict that gets {test: (passes, score detail)} for kbdetail.py,
    and "scan_port": the scan target's port when the run had a block of ports of its own."""
    row = row if isinstance(row, dict) else {}
    rec = _read(recording_path)
    reqs, resps = lenient._events(recording_path)
    reqs = {k: q for k, q in reqs.items() if isinstance(k, int) and q.get("module") in rec["mods"] and k > rec["mods"][q["module"]]["after"]}
    replies = [(q, r) for q, r in lenient._replies(reqs, resps)]
    asked = {q["id"] for q, _r in replies}
    pend = [(q, None) for k, q in sorted(reqs.items()) if k not in asked and k not in resps]     # the turn being generated now
    st, end = rec["start"], rec["end"]
    if keep is not None:
        keep["scan_port"] = _block(st).get("target_port")
    settings = st.get("settings") if isinstance(st.get("settings"), dict) else {}
    planned = rec["plan"] if rec["plan"] is not None else st.get("tests") if isinstance(st.get("tests"), list) else []
    tests, feed, extra = [], [], []
    for m in TESTS:
        if m not in rec["mods"] and (end or m not in planned):
            continue
        res = [(reqs[e["id"]], e) for e in rec["tools"] if isinstance(e.get("id"), int) and e["id"] in reqs and reqs[e["id"]]["module"] == m]
        t, f, x = _test(m, rec, [p for p in replies + pend if p[0]["module"] == m], res, row, keep)
        tests.append(t)
        feed += f
        extra += x
    feed.sort(key=lambda e: e["_order"], reverse=True)
    extra.sort(key=lambda e: e["_order"], reverse=True)
    for e in feed + extra:
        e.pop("_order", None)
    suite, ver = settings.get("suite") or row.get("suite"), settings.get("suite_v") or row.get("suite_v")
    t0, t1 = st.get("t"), (end or {}).get("t") or rec["last_t"]
    run = {"stamp": st.get("stamp"), "model": st.get("model"), "context": st.get("ctx"), "pack": suite, "pack_version": ver, "started": t0,
           "updated": t1, "elapsed": round(t1 - t0, 1) if isinstance(t0, (int, float)) and isinstance(t1, (int, float)) else None,
           "status": str(end.get("status") or "ok") if end else "live"}
    if st.get("served_name"):       # a lane's run (#254): named by the model served; "lane" is the models.json entry
        run["model"], run["lane"] = st["served_name"], st.get("model")
    for k in ("seen", "recorded", "verified"):
        run[k], run[k + "_of"] = sum(t["counts"][k] for t in tests), sum(t["counts"][k + "_of"] for t in tests)
    run["false_positive"] = sum(t["counts"]["false_positive"] for t in tests)
    return {"v": 1, "run": run, "tests": tests, "feed": feed, "extra": extra}
