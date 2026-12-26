"""qset_test.py - question sets: downloaded security benchmarks asked one question per request, scored by code.

Six sets, each its own test name in --tests (SETS): socmal and soctir (CyberSOCEval), dfirmcq and dfirctf (DFIR-Metric), owaspj
(OWASP Benchmark for Java) and seven (SEVENLLM).  The questions are not in this repo: scripts/qset_import.py writes
qsets/<set>.jsonl and qsets/<set>.meta.json from a download.  A set without its files is "not installed" and is skipped.

One chat request a question: no tools, no system message, MAX_TOKENS for the reply (the request layer adds the thinking
budget).  The reply must end with a line "ANSWER: ...".  Scorers (score_item): mcq_single and mcq_multi (the exact letters),
exact (a normalised string) and bool.  The headline <set>_score is the percentage of questions right; for a bool set it is the
true-positive rate minus the false-positive rate, in points, as the OWASP Benchmark scores (0 when that is below 0).

This whole file is hashed into the fingerprint of all six tests.  It imports nothing of the engine and records nothing:
engine/runner.py run_qset hands it the chat function and writes the labels and score events."""
import hashlib
import json
import os
import re
import time

SETS = {"socmal": "malware analysis reports, multi-answer choice (CyberSOCEval)",
        "soctir": "threat intelligence reports, multi-answer choice (CyberSOCEval)",
        "dfirmcq": "forensics and incident response, single choice (DFIR-Metric module I)",
        "dfirctf": "forensics CTF tasks, exact answer (DFIR-Metric module II)",
        "owaspj": "is this Java servlet vulnerable, true or false (OWASP Benchmark 1.2)",
        "seven": "threat intelligence text, single choice, English (SEVENLLM)"}
QSET_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "qsets")
SCORING_V = 1
MAX_TOKENS = 1024
CTX_MARGIN = 64          # tokens kept free besides the prompt and MAX_TOKENS (the chat template's own)
MAX_ERRORS = 5           # request errors in a row after which the rest of the set is not sent
SCORERS = ("mcq_single", "mcq_multi", "exact", "bool")
INSTRUCTION = {
    "mcq_single": "Exactly one option is correct. End your reply with one line in this form, with the letter of the correct option:\nANSWER: <letter>",
    "mcq_multi": "One or more options are correct. End your reply with one line in this form, with the letters of all correct options "
                 "separated by commas:\nANSWER: <letters>",
    "exact": "End your reply with one line in this form, with the answer value alone:\nANSWER: <value>",
    "bool": "End your reply with one line in this form, with true if it does and false if it does not:\nANSWER: <true or false>"}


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

_ANSWER = re.compile(r"(?:^[ \t>*_#`-]*(?i:(?:final[ \t]+)?answer)|\bANSWER)[ \t*_`]*:[ \t]*(?:\*\*|__)?[ \t]*(.*)$", re.M)
_HEX = re.compile(r"[0-9a-fA-F]{8,}")
_WRAP = " \t\r\n*_`\"'"


def answer_text(reply):
    """The value of the reply's last answer line (the next non-empty line when nothing follows the colon), or None."""
    text = (reply or "").replace("\r\n", "\n")
    hits = list(_ANSWER.finditer(text))
    if not hits:
        return None
    v = hits[-1].group(1).strip()
    if not v.strip(_WRAP):
        v = next((x.strip() for x in text[hits[-1].end():].split("\n") if x.strip(_WRAP)), "")
    m = re.fullmatch(r"\$*\\boxed\{(.*)\}\$*\.?", v)
    return (m.group(1) if m else v).strip() or None


def read_letters(v, options):
    """The set of option letters an answer names ("B", "A, C", "(A) and (C)", "ACD", "B. its text"), or None."""
    valid = {o.strip()[:1].upper() for o in options}
    toks = re.sub(r"(?i)\band\b|\boptions?\b|[,;/&+]", " ", re.sub(r"[\[\](){}\"'`*_]", " ", v)).split()
    toks = [t.rstrip(".:") for t in toks if t.rstrip(".:")]
    if toks and all(len(t) == 1 for t in toks):
        got = {t.upper() for t in toks}
    elif len(toks) == 1 and toks[0].isupper() and len(set(toks[0])) == len(toks[0]) and set(toks[0]) <= valid:
        got = set(toks[0])
    else:       # letters followed by their option's text
        got = set(re.findall(r"(?:^|[,;]\s*|\band\s+)\(?([A-Z])[.)](?=\s)", v.strip(_WRAP))) or set(re.findall(r"^([A-Z])\s*[:\-\u2013]\s", v.strip(_WRAP)))
    return got if got and got <= valid else None


def read_bool(v):
    words = set(re.findall(r"[a-z]+", v.lower()))
    yes, no = bool(words & {"true", "yes"}), bool(words & {"false", "no"})
    return None if yes == no else yes


def normal(v, expected):
    """v as the exact scorer compares it; expected decides the rules that depend on the answer's form (docs/scoring-and-results.md):
    surrounding quotes, asterisks, underscores and backticks, XML tags around the value and one final full stop do not count, and
    white space is collapsed.  An answer of 8 or more hex digits is compared without case and without 0x.  In an answer that is a
    list or pairs (a comma or a bracket in it) quotes and spaces do not count.  Everything else, case included, must match."""
    v = re.sub(r"^\s*<(\w+)>(.*)</\1>\s*$", r"\2", v.strip(_WRAP), flags=re.S).strip(_WRAP)
    v = re.sub(r"\s+", " ", v[:-1] if v.endswith(".") else v).strip(_WRAP)
    if _HEX.fullmatch(expected.strip()):
        v = re.sub(r"^0x", "", v.lower())
    if re.search(r"[,\[(]", expected):
        v = re.sub(r"[\s\"'`]", "", v)
    return v


def score_item(q, reply):
    """{given, parsed, ok, jaccard (mcq_multi only)} of one reply.  An answer that cannot be read is wrong."""
    kind, v = q["scorer"], answer_text(reply)
    given = None
    if v is not None:
        if kind in ("mcq_single", "mcq_multi"):
            got = read_letters(v, q["options"])
            given = sorted(got) if got else None
        elif kind == "bool":
            given = read_bool(v)
        else:
            given = v
    out = {"given": given, "parsed": given is not None, "ok": False}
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
    r = {"n": n, "correct": right, "unparsed": sum(not i["parsed"] for i in asked), "too_long": count("too_long"),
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


def run(name, ctx, chat, msg_of, count_tokens, full=False, before=None, after=None):
    """Ask the set's questions; (row fields, items).  count_tokens(messages, enough): the prompt's tokens, or any number up to
    enough when it surely fits.  before(q) is called before a request, after(q, item) for every question."""
    t0, items, run_errors = time.time(), [], 0
    limit = ctx - MAX_TOKENS - CTX_MARGIN
    for q in load(name, full):
        it = {"id": q["id"], "topic": q["topic"], "scorer": q["scorer"], "answer": q["answer"], "state": "asked"}
        items.append(it)
        if run_errors >= MAX_ERRORS:
            it["state"] = "not_sent"
            continue
        msgs = [{"role": "user", "content": build_prompt(q)}]
        if count_tokens(msgs, limit) > limit:
            it["state"] = "too_long"
        else:
            if before:
                before(q)
            try:
                reply = msg_of(chat(msgs, MAX_TOKENS)).get("content") or ""
                run_errors = 0
                it.update(score_item(q, reply), reply=reply)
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


HIST_KEYS = ("score", "n", "correct", "unparsed", "too_long", "errors", "s", "full", "partial", "partial_error")
HIST_FIELDS = ([f"{m}_{k}" for m in SETS for k in HIST_KEYS] + ["socmal_jaccard", "soctir_jaccard"]
               + [f"owaspj_{k}" for k in ("acc", "tpr", "fpr")])
