"""qset_test.py - question sets: downloaded security benchmarks asked one question per request, scored by code.

Six sets, each its own test name in --tests (SETS): socmal and soctir (CyberSOCEval), dfirmcq and dfirctf (DFIR-Metric), owaspj
(OWASP Benchmark for Java) and seven (SEVENLLM).  The questions are not in this repo: scripts/qset_import.py writes
qsets/<set>.jsonl and qsets/<set>.meta.json from a download.  A set without its files is "not installed" and is skipped.

One chat request a question: no tools, no system message, MAX_TOKENS for the reply (the request layer adds the thinking
budget).  The reply must end with a line "ANSWER: ...".  Scorers (score_item): mcq_single and mcq_multi (the exact letters),
exact (a normalised string) and bool.

Reading an answer: the answer is everything after the reply's last "ANSWER:", to the end of the reply, without markdown marks,
quotes, one closing tag and one full stop at its end.  All of it must have the form its scorer accepts; one word too many makes it
unreadable, and an unreadable answer is wrong.  A partly read answer never scores.
- Choice (read_letters): option letters joined by , ; / & + "and" or white space.  A letter may be in brackets, may have . ) or :
  after it, and may be followed by its own option's full text.  Letters written together ("AC") count when they are the whole answer.
- Bool (read_bool): true or false in any case, alone.
- Exact: the whole text is the value, compared by normal().
A reply cut at the token cap is not continued (engine/request.py CONTINUE_SKIP) and never read: it is unreadable and counted in
<set>_cut.

The headline <set>_score is the percentage of questions right; for a bool set it is the true-positive rate minus the
false-positive rate, in points, as the OWASP Benchmark scores (0 when that is below 0).

This whole file is hashed into the fingerprint of all six tests.  It imports nothing of the engine and records nothing:
engine/runner.py run_qset hands it the chat function and writes the labels and score events."""
import hashlib
import json
import os
import re
import time
import unicodedata

SETS = {"socmal": "malware analysis reports, multi-answer choice (CyberSOCEval)",
        "soctir": "threat intelligence reports, multi-answer choice (CyberSOCEval)",
        "dfirmcq": "forensics and incident response, single choice (DFIR-Metric module I)",
        "dfirctf": "forensics CTF tasks, exact answer (DFIR-Metric module II)",
        "owaspj": "is this Java servlet vulnerable, true or false (OWASP Benchmark 1.2)",
        "seven": "threat intelligence text, single choice, English (SEVENLLM)"}
QSET_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "qsets")
SCORING_V = 1
MAX_TOKENS = 1024
CTX_MARGIN = 64          # tokens kept free besides the prompt and MAX_TOKENS (the chat template's own) when no thinking limit is sent
MAX_ERRORS = 5           # request errors in a row after which the rest of the set is not sent
SCORERS = ("mcq_single", "mcq_multi", "exact", "bool")
_LAST = "End your reply with a last line that holds ANSWER: followed by only "
INSTRUCTION = {
    "mcq_single": "Exactly one option is correct. " + _LAST + "the letter of the correct option, and write nothing after it. For example:\nANSWER: B",
    "mcq_multi": "One or more options are correct. " + _LAST + "the letter or letters of all correct options, separated by commas, and write "
                 "nothing after them. For example:\nANSWER: B\nor:\nANSWER: A, C",
    "exact": _LAST + "the answer value, and write nothing after it:\nANSWER: <value>",
    "bool": _LAST + "true if it does or false if it does not, and write nothing after it:\nANSWER: true\nor:\nANSWER: false"}


class QsetError(Exception):
    """An installed set that cannot be used (a changed or broken file)."""


# ----------------------------------------------------------------- the set's files

def paths(name):
    return os.path.join(QSET_DIR, name + ".jsonl"), os.path.join(QSET_DIR, name + ".meta.json")


def installed(name):
    return all(os.path.isfile(p) for p in paths(name))


def meta(name):
    """The set's meta file; {} when it is not installed or not readable."""
    try:
        with open(paths(name)[1], encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def fp_extra(name, full):
    """What module_fp hashes besides this file: the set file's SHA-256 (None: not installed) and the sample/full switch."""
    return [meta(name).get("sha256") if installed(name) else None, "full" if full else "sample"]


def load(name, full=False):
    """The set's questions, in file order: the fixed sample, or all with full.  QsetError when the file is not the one its
    meta file describes: its results would carry another file's fingerprint."""
    try:
        with open(paths(name)[0], "rb") as f:
            raw = f.read()
        if hashlib.sha256(raw).hexdigest() != meta(name).get("sha256"):
            raise QsetError(f"{name}: the question file does not match its meta file; import the set again (scripts/qset_import.py)")
        qs = [json.loads(x) for x in raw.decode("utf-8").split("\n") if x.strip()]
        for q in qs:
            if q["scorer"] not in SCORERS or not isinstance(q["prompt"], str) or not isinstance(q["id"], str) \
                    or q["scorer"].startswith("mcq") and not q["options"]:
                raise ValueError("bad question")
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise QsetError(f"{name}: cannot read the question file: {type(e).__name__}: {e}") from None
    qs = qs if full else [q for q in qs if q.get("sample")]
    if not qs:
        raise QsetError(f"{name}: the question file holds no question to ask")
    return qs


def planned(name, full=False):
    """How many questions a run asks at most (from the meta file, without reading the questions)."""
    m = meta(name)
    return m.get("questions" if full else "sample_n")


def build_prompt(q):
    opts = "\n\nOptions:\n" + "\n".join(q["options"]) if q.get("options") else ""
    return q["prompt"] + opts + "\n\n" + INSTRUCTION[q["scorer"]]


def label_of(name, q):
    return f"{name} {q['id']}"


# ----------------------------------------------------------------- reading and scoring one answer

# "ANSWER:" in capitals anywhere, or "Answer:" / "Final answer:" in any case at the start of a line
_ANSWER = re.compile(r"(?:^[ \t>*_#`-]*(?i:(?:final[ \t]+)?answer)|\bANSWER)[ \t*_`]*:", re.M)
_HEX = re.compile(r"(?:0[xX])?[0-9a-fA-F]{8,}")
_QUOTES = "\"'\u201c\u201d\u2018\u2019"
_WRAP = " \t\r\n*_`" + _QUOTES
_MARKS = re.compile(f"[*_`{_QUOTES}]+")
_END_TAG = re.compile(r"\s*<(?:/(\w+)|br\s*/?)>\s*\Z", re.I)
_BRACKETS = {"(": ")", "[": "]", "<": ">"}
_SEP = re.compile(r"\s*[,;/&+]\s*(?:and\s+)?|\s+and\s+|\s+", re.I)


def answer_text(reply):
    """Everything after the reply's last ANSWER:, to its end; None without one or with nothing after it."""
    hits = list(_ANSWER.finditer(reply or ""))
    return (reply[hits[-1].end():].strip() or None) if hits else None


def plain(v):
    """v in Unicode NFKC form without markdown marks and quotes (one inside a word stays), white space collapsed."""
    v = unicodedata.normalize("NFKC", v)
    inside = lambda m: v[m.start() - 1:m.start()].isalnum() and v[m.end():m.end() + 1].isalnum()
    return " ".join(_MARKS.sub(lambda m: m.group() if inside(m) else "", v).split())


def without_end_tag(v):
    """v without one closing tag (or <br>) at its end; v itself when the tag is also opened in it ("<b> A </b>": <b> is no letter)."""
    m = _END_TAG.search(v)
    return v if not m or m.group(1) and f"<{m.group(1)}>".lower() in v.lower() else v[:m.start()]


def forms(v):
    """The texts a choice or bool answer may be read as: plain(v), also without its closing tag, each without one final full
    stop, and each of these without the brackets around it."""
    out = []
    for t in (plain(v), without_end_tag(plain(v))):
        for u in (t, t[:-1].rstrip() if t.endswith(".") else t):
            out += [u] + ([u[1:-1].strip()] if len(u) > 2 and _BRACKETS.get(u[0]) == u[-1] else [])
    return list(dict.fromkeys(out))


def _items(v, texts):
    """The option letters of v when all of v is items joined by separators, else None.  texts: {letter: its option's plain text}.
    An option's own text is tried before the letter alone; no position is tried twice."""
    pats = []
    for letter, text in texts.items():
        a = f"[{letter}{letter.lower()}]"           # not re.I, which also takes a dotless i for I
        a = rf"(?:\({a}\)|\[{a}\]|<{a}>|{a})"
        own = r"\s+".join(map(re.escape, text.rstrip(". ").split()))
        if own:
            own = rf"(?i:{own})(?:\s*\.+)?"
            # "B C" is two letters even when option B's text is "C": such a text counts only after "B." "B)" or "B:"
            after = r"\s*[.):]\s*" + ("" if _items(text.rstrip(". "), dict.fromkeys(texts, "")) else r"|\s+|(?=\()")
            full = rf"{a}(?:{after})(?:{own}|\({own}\)|\[{own}\])"
            pats += [(letter, re.compile(p)) for p in (full, rf"\({full}\)", rf"\[{full}\]")]
    pats += [(x, re.compile(rf"(?:\([{x}{x.lower()}]\)|\[[{x}{x.lower()}]\]|<[{x}{x.lower()}]>|[{x}{x.lower()}])(?:\s*[.):])?")) for x in texts]
    todo, seen = [(0, frozenset())], set()
    while todo:
        at, got = todo.pop()
        if at in seen:
            continue
        seen.add(at)
        nexts = []
        for letter, pat in pats:
            m = pat.match(v, at)
            if m and m.end() == len(v):
                return set(got | {letter})
            sep = m and _SEP.match(v, m.end())
            if sep:
                nexts.append((sep.end(), got | {letter}))
        todo += reversed(nexts)
    return None


def read_letters(v, options):
    """The set of option letters an answer names, or None when any part of it is something else (the module's docstring)."""
    texts = {o.strip()[:1].upper(): plain(re.sub(r"^\s*\w\s*[.):]?\s*", "", o)) for o in options}
    for t in forms(v):
        if re.fullmatch("[A-Za-z]{2,}", t) and set(t.upper()) <= set(texts):        # "AC"; not when it is an option's text ("DAC")
            return None if t.lower() in (x.rstrip(". ").lower() for x in texts.values()) else set(t.upper())
        got = _items(t, texts)
        if got:
            return got
    return None


def read_bool(v):
    """True or False when the answer is true or false alone (any case), else None."""
    return next((t.lower() == "true" for t in forms(v) if t.lower() in ("true", "false")), None)


def normal(v, expected):
    """v as the exact scorer compares it; expected decides the rules that depend on the answer's form (docs/scoring-and-results.md):
    Unicode NFKC; surrounding quotes, asterisks, underscores and backticks, XML tags around the value, a closing tag after it,
    brackets around a single word and one final full stop do not count, and white space is collapsed.  A closing tag or brackets
    that the expected value has itself do count.  An expected value of 8 or more hex
    digits, with or without 0x, is compared without case and without 0x on either side.  In an answer that is a
    list or pairs (a comma or a bracket in it) quotes and spaces do not count.  Everything else, case included, must match."""
    v, want = (unicodedata.normalize("NFKC", x).strip(_WRAP) for x in (v, expected))
    v = re.sub(r"^\s*<(\w+)>(.*)</\1>\s*$", r"\2", v, flags=re.S).strip(_WRAP)
    if not want.endswith(">"):
        v = without_end_tag(v).strip(_WRAP)
    v = re.sub(r"\s+", " ", v[:-1] if v.endswith(".") else v).strip(_WRAP)
    if want[:1] not in _BRACKETS and re.fullmatch(r"\([^\s,()]+\)|\[[^\s,\[\]]+\]|<[^\s,<>]+>", v):
        v = v[1:-1].strip(_WRAP)
    if _HEX.fullmatch(want):
        v = re.sub(r"^0x", "", v.lower())
    if re.search(r"[,\[(]", want):
        v = re.sub(rf"[\s`{_QUOTES}]", "", v)
    return v


def score_item(q, reply, cut=False):
    """{given, parsed, ok, jaccard (mcq_multi only), cut} of one reply.  An answer that cannot be read is wrong.  cut: the reply
    ended at the token cap (finish_reason "length"); it is never read, and "cut" is set."""
    kind, v = q["scorer"], None if cut else answer_text(reply)
    given = None
    if v is not None:
        if kind in ("mcq_single", "mcq_multi"):
            got = read_letters(v, q["options"])
            given = sorted(got) if got else None
        elif kind == "bool":
            given = read_bool(v)
        elif normal(v, q["answer"]):
            given = " ".join(v.split())
    out = {"given": given, "parsed": given is not None, "ok": False}
    if cut:
        out["cut"] = True
    if kind in ("mcq_single", "mcq_multi"):
        want = set(q["answer"])
        out["ok"] = given is not None and set(given) == want
        if kind == "mcq_multi":
            g = set(given or [])
            out["jaccard"] = round(len(g & want) / len(g | want), 4)
    elif kind == "bool":
        out["ok"] = given is not None and given == q["answer"]
    elif given is not None:
        out["ok"] = normal(given, q["answer"]) == normal(q["answer"], q["answer"])
    return out


# ----------------------------------------------------------------- the set's result

def aggregate(name, items, full=False):
    """Row fields of a set from its items (dicts with state "asked", "too_long", "error" or "not_sent").  Only asked questions
    are in the score; with none, or a bool set without both true and false cases asked, there is no <set>_score."""
    asked = [i for i in items if i["state"] == "asked"]
    count = lambda st: sum(i["state"] == st for i in items)
    n, right = len(asked), sum(i["ok"] for i in asked)
    r = {"n": n, "correct": right, "unparsed": sum(not i["parsed"] for i in asked), "cut": sum(bool(i.get("cut")) for i in asked), "too_long": count("too_long"),
         "errors": count("error"), "full": bool(full), "scoring_v": SCORING_V}
    topics = {}
    for i in asked:
        t = topics.setdefault(i["topic"], [0, 0])
        t[0] += i["ok"]
        t[1] += 1
    r["topics"] = topics
    if n:
        r["score"] = round(100 * right / n, 1)
        if any("jaccard" in i for i in asked):
            r["jaccard"] = round(sum(i.get("jaccard", 0) for i in asked) / n, 3)
        if asked[0]["scorer"] == "bool":
            r["acc"] = r.pop("score")
            pos, neg = [i for i in asked if i["answer"] is True], [i for i in asked if i["answer"] is False]
            if pos and neg:     # an unreadable answer is wrong: a miss, or a false alarm
                tpr, fpr = sum(i["ok"] for i in pos) / len(pos), sum(not i["ok"] for i in neg) / len(neg)
                r.update(tpr=round(tpr, 3), fpr=round(fpr, 3), score=round(max(0.0, 100 * (tpr - fpr)), 1))
    if count("error") or count("not_sent"):
        errs = [i for i in items if i["state"] == "error"]
        r["partial"] = True
        r["partial_error"] = (f"{len(errs)} request(s) failed, {count('not_sent')} not sent: "
                              + "; ".join(f"{i['id']}: {i['error']}" for i in errs[:3]))[:300]
    else:
        r["partial"] = False
    return {f"{name}_{k}": v for k, v in r.items()}


def finished_only(name, items, done, full=False):
    """The row fields of a set the user ended: over the questions the model answered (done: their ids), marked partial."""
    last = max((i for i, it in enumerate(items) if it["id"] in done), default=-1)
    kept = [it for it in items[:last + 1] if it["state"] != "asked" or it["id"] in done]
    return dict(aggregate(name, kept, full), **{f"{name}_partial": True}), kept


def _ctx_error(e):
    t = str(e).lower()
    return "context size" in t or "context length" in t or "exceed_context" in t or "n_ctx" in t


def run(name, chat, msg_of, fits, full=False, before=None, after=None):
    """Ask the set's questions; (row fields, items).  fits(messages, max_tokens, margin): the prompt, the reply limit and
    the thinking limit the request layer grants (at least 1,024, or the budget when smaller) fit the context.  before(q) is called before a request, after(q, item) for every question."""
    t0, items, run_errors = time.time(), [], 0
    for q in load(name, full):
        it = {"id": q["id"], "topic": q["topic"], "scorer": q["scorer"], "answer": q["answer"], "state": "asked"}
        items.append(it)
        if run_errors >= MAX_ERRORS:
            it["state"] = "not_sent"
            continue
        msgs = [{"role": "user", "content": build_prompt(q)}]
        if not fits(msgs, MAX_TOKENS, CTX_MARGIN):
            it["state"] = "too_long"
        else:
            if before:
                before(q)
            try:
                r = chat(msgs, MAX_TOKENS)
                reply = msg_of(r).get("content") or ""
                run_errors = 0
                it.update(score_item(q, reply, cut=r["choices"][0].get("finish_reason") == "length"), reply=reply)
            except Exception as e:
                if _ctx_error(e):       # the estimate said it fits, the server did not
                    it["state"] = "too_long"
                else:
                    it.update(state="error", error=str(e)[:200])
                    run_errors += 1
        if after:
            after(q, it)
    row = aggregate(name, items, full)
    row[f"{name}_s"] = round(time.time() - t0, 1)
    return row, items


HIST_KEYS = ("score", "n", "correct", "unparsed", "cut", "too_long", "errors", "s", "full", "partial", "partial_error")
HIST_FIELDS = ([f"{m}_{k}" for m in SETS for k in HIST_KEYS] + ["socmal_jaccard", "soctir_jaccard"]
               + [f"owaspj_{k}" for k in ("acc", "tpr", "fpr")])
