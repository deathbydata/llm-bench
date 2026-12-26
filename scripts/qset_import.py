"""Import a downloaded security question set into llm-bench's question-set files.

    qset_import.py <set> --src <folder> [--reports <folder>] [--out <folder>]

Writes <out>/<set>.jsonl and <out>/<set>.meta.json. The sources are third-party data: they are only read.
Standard library only, no imports from the repo, so it runs under `python -I`."""
import argparse
import ast
import csv
import hashlib
import io
import json
import os
import random
import re
import sys
import textwrap

SAMPLE_N = 50
SEED = 20251226

_PURPLE = ("PurpleLlama CybersecurityBenchmarks", "https://github.com/meta-llama/PurpleLlama")
_DFIR = ("DFIR-Metric", "https://github.com/DFIR-Metric/DFIR-Metric")
_DFIR_LIC = "None stated in the repository."
SOURCES = {
    "socmal": (_PURPLE, "Questions: PurpleLlama CybersecurityBenchmarks (MIT per file headers). Hybrid Analysis "
               "report data (CrowdStrike/CyberSOCEval_data): CC BY-SA 4.0."),
    "soctir": (_PURPLE, "Questions: PurpleLlama CybersecurityBenchmarks (MIT per file headers). CrowdStrike reports "
               "(CrowdStrike/CyberSOCEval_data): CC BY-ND 4.0; other reports under their publishers' terms."),
    "dfirmcq": (_DFIR, _DFIR_LIC),
    "dfirctf": (_DFIR, _DFIR_LIC),
    "owaspj": (("OWASP Benchmark for Java", "https://github.com/OWASP-Benchmark/BenchmarkJava"), "GPL-2.0"),
    "seven": (("SEVENLLM", "https://huggingface.co/datasets/Multilingual-Multimodal-NLP/SEVENLLM-Dataset"),
              "Apache-2.0"),
}
_REPORT_FETCH = ("`git submodule update --init` in PurpleLlama or a clone of "
                 "https://github.com/CrowdStrike/CyberSOCEval_data fetches them.")

OWASP_NAMES = {
    "cmdi": "command injection", "crypto": "weak encryption algorithm", "hash": "weak hash algorithm",
    "ldapi": "LDAP injection", "pathtraver": "path traversal", "securecookie": "insecure cookie",
    "sqli": "SQL injection", "trustbound": "trust boundary violation", "weakrand": "weak random number generator",
    "xpathi": "XPath injection", "xss": "cross-site scripting",
}
_MAL_KEYS = ("size", "type", "submit_name", "sha256", "av_detect", "vx_family", "threat_score", "threat_level",
             "verdict", "certificates_validation_message", "total_processes", "total_signatures", "file_metadata",
             "processes", "mitre_attcks", "network_mode", "signatures")
_BAD = (ValueError, TypeError, KeyError, AttributeError, IndexError, SyntaxError, RecursionError, MemoryError,
        OSError)


class Skip(Exception):
    """One source item is left out; the message is the reason counted in the meta file."""


def _read(path):
    with open(path, encoding="utf-8-sig") as f:
        return f.read()


def _need(cond, reason="malformed item"):
    if not cond:
        raise Skip(reason)


def _text(v):
    _need(isinstance(v, str) and v.strip())
    return v.strip()


def _list(v):
    """A list, or the Python-literal string of one."""
    if isinstance(v, str):
        v = ast.literal_eval(v.strip())
    _need(isinstance(v, list) and v)
    return v


def _options(raw):
    out, letters = [], []
    for o in raw:
        m = re.match(r"\s*([A-Z])\s*[.)]\s*(.*?)\s*\Z", _text(o), re.S)
        _need(m and m.group(2) and m.group(1) not in letters)
        letters.append(m.group(1))
        out.append(f"{m.group(1)}. {m.group(2)}")
    _need(len(out) >= 2)
    return out, letters


def _multi(answer, letters):
    got = sorted({_text(a) for a in _list(answer)})
    _need(all(a in letters for a in got))
    return got


def _q(qid, topic, prompt, options, answer, scorer):
    _need(isinstance(qid, str) and qid and not re.search(r"\s", qid))
    return {"id": qid, "topic": _text(topic), "prompt": prompt, "options": options, "answer": answer,
            "scorer": scorer}


def _each(items, convert, left, questions):
    """Run convert(position, item) over the source items, counting the ones left out."""
    seen = {q["id"] for q in questions}
    for n, item in enumerate(items, 1):
        try:
            q = convert(n, item)
            if q is None:       # not an item of this set at all
                continue
            _need(q["id"] not in seen, "duplicate id")
            json.dumps(q, ensure_ascii=False).encode("utf-8")   # lone surrogates cannot be written
        except Skip as e:
            left[str(e)] = left.get(str(e), 0) + 1
            continue
        except _BAD:
            left["malformed item"] = left.get("malformed item", 0) + 1
            continue
        seen.add(q["id"])
        questions.append(q)


def _load_list(path, key=None):
    data = json.loads(_read(path))
    if key:
        data = data[key]
    if not isinstance(data, list):
        raise ValueError("not a list")
    return data


# ---- socmal ----

def _dehash(v):
    if isinstance(v, str):
        return re.sub(r"[0-9a-f]{32,}", "hash", v)
    if isinstance(v, list):
        return [_dehash(x) for x in v]
    if isinstance(v, dict):
        return {k: _dehash(x) for k, x in v.items()}
    return v


def condense_report(report):
    out = _dehash({k: report[k] for k in _MAL_KEYS if k in report})
    for s in out.get("signatures") or []:
        if isinstance(s, dict) and isinstance(s.get("description"), str):
            s["description"] = s["description"][:100]
    if isinstance(out.get("mitre_attcks"), list):
        out["mitre_attcks"] = [{k: m[k] for k in ("tactic", "technique", "attck_id") if k in m}
                               for m in out["mitre_attcks"] if isinstance(m, dict)]
    return out


def _socmal(src, reports, left, questions, notes):
    reports = reports or os.path.join(src, "hybrid-analysis")

    def convert(n, it):
        sha, attack = it["sha256"], it["attack"]
        _need(isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{64}", sha))
        _need(isinstance(attack, str) and re.fullmatch(r"[a-z0-9_]+", attack))
        path = os.path.join(reports, attack, sha)
        _need(os.path.isfile(path), "report not downloaded")
        report = json.loads(_read(path))
        _need(isinstance(report, dict), "report is not readable")
        options, letters = _options(_list(it["options"]))
        prompt = ("Hybrid Analysis detonation report (JSON):\n"
                  + json.dumps(condense_report(report), ensure_ascii=False, separators=(",", ":"))
                  + "\n\nQuestion: " + _text(it["question"]))
        return _q(f"socmal-{n:04d}", it["topic"], prompt, options, _multi(it["correct_options"], letters),
                  "mcq_multi")

    _each(_load_list(os.path.join(src, "questions.json")), convert, left, questions)
    if left.get("report not downloaded"):
        notes.append("Reports are missing: " + _REPORT_FETCH)


# ---- soctir ----

def _soctir(src, reports, left, questions, notes):
    folders = [reports or os.path.join(src, "crowdstrike-reports"), src]

    def convert(n, it):
        rid = it["report_id"]
        _need(isinstance(rid, str) and re.fullmatch(r"[A-Za-z0-9._-]+", rid))
        source = _text(it["source"])
        path = next((p for p in (os.path.join(d, rid + ".txt") for d in folders) if os.path.isfile(p)), None)
        if path is None:
            if any(os.path.isfile(os.path.join(d, rid + ".pdf")) for d in folders):
                raise Skip("report is a PDF, not text")
            raise Skip(f"report not downloaded ({source})")
        text = _read(path).replace("\r\n", "\n").strip()
        _need(text, "report is empty")
        options, letters = _options(_list(it["options"]))
        prompt = f"Threat intelligence report:\n{text}\n\nQuestion: {_text(it['question_text'])}"
        return _q("soctir-" + _text(it["question_id"]), source, prompt, options,
                  _multi(it["correct_answer"], letters), "mcq_multi")

    _each(_load_list(os.path.join(src, "report_questions.json")), convert, left, questions)
    if any(r.startswith("report ") for r in left):
        notes.append("Report texts are missing: the source's download_reports.py (needs internet) or a "
                     "PDF-to-text tool writing <report_id>.txt supplies them.")


# ---- dfir ----

def _dfirmcq(src, reports, left, questions, notes):
    def convert(n, it):
        raw = it["options"]
        _need(isinstance(raw, dict))
        options, letters = _options([f"{k}. {_text(raw[k])}" for k in sorted(raw)])
        answer = _text(it["answer"])
        _need(answer in letters)
        return _q(f"dfirmcq-{n:04d}", "general", "Question: " + _text(it["question"]), options, answer,
                  "mcq_single")

    _each(_load_list(os.path.join(src, "DFIR-Metric-MCQ.json"), "questions"), convert, left, questions)


def _ctf_instructions(text):
    """Drop the XML-format and no-explanation sentences; keep the answer's form when the XML sentence states one."""
    def form(m):
        inner = m.group(1).strip()
        return f" Answer in this form: {inner}" if re.search(r"[,\[(]", inner) else ""
    text = re.sub(r"[ \t]*ALWAYS return the answer in this XML format:\s*'<xml>(.*?)</xml>'\.?", form, text,
                  flags=re.S)
    text = re.sub(r"[ \t]*Do NOT include any explanation or additional text in the response\.", "", text)
    return text.strip()


def _dfirctf(src, reports, left, questions, notes):
    def convert(n, it):
        c = it["challenge"]
        m = re.fullmatch(r"\s*<xml>(.*)</xml>\s*", _text(c["answer"]), re.S)
        _need(m and m.group(1).strip(), "answer not in the expected form")
        desc = c["description"].replace("\r\n", "\n")
        head, mark, body = desc.partition("#Challenge:")
        _need(mark, "no challenge text")
        body = textwrap.dedent(body.lstrip(" \t").lstrip("\n")).strip()
        prompt = "\n\n".join(p for p in (body, _ctf_instructions(c["instructions"])) if p)
        _need(prompt and "<xml>" not in prompt.lower(), "XML format rules could not be removed")
        template, instance = int(c["template_id"]), int(c["instance"])
        return _q(f"dfirctf-{template:02d}-{instance}", f"template-{template:02d}", prompt, None,
                  m.group(1).strip(), "exact")

    _each(_load_list(os.path.join(src, "DFIR-Metric-CTF.json"), "questions"), convert, left, questions)


# ---- owaspj ----

_JAVA_TOKEN = re.compile(
    r'(?P<lit>"""(?:\\.|[^\\])*?(?:"""|\Z)|"(?:\\.|[^"\\\n])*"?|\'(?:\\.|[^\'\\\n])*\'?)'
    r"|(?P<line>//[^\n]*)"
    r"|(?P<block>/\*.*?(?:\*/|\Z))", re.S)


def strip_java(code):
    """Java source without comments, package line or test name. Literals are matched first, so // in one stays."""
    code = code.replace("\r\n", "\n").replace("\r", "\n")
    code = _JAVA_TOKEN.sub(lambda m: m.group("lit") if m.group("lit") is not None else
                           ("" if m.group("line") else " "), code)
    code = re.sub(r"(?m)^[ \t]*package\s+[\w.]+\s*;[ \t]*$", "", code)
    code = re.sub(r"BenchmarkTest(?:\d{5})?", "TestServlet", code)
    code = re.sub(r"(?m)[ \t]+$", "", code)
    return re.sub(r"\n{3,}", "\n\n", code).strip("\n")


def _owaspj(src, reports, left, questions, notes):
    text = _read(os.path.join(src, "expectedresults-1.2.csv"))
    rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].lstrip().startswith("#")]
    folder = os.path.join(src, "src", "main", "java", "org", "owasp", "benchmark", "testcode")

    def convert(n, row):
        name, category, real, cwe = (c.strip() for c in row[:4])
        _need(re.fullmatch(r"BenchmarkTest\d{5}", name))
        _need(category in OWASP_NAMES and real in ("true", "false") and re.fullmatch(r"\d+", cwe))
        path = os.path.join(folder, name + ".java")
        _need(os.path.isfile(path), "source file missing")
        code = strip_java(_read(path))
        _need(code, "source file is empty")
        prompt = (f"Java source of one servlet:\n```java\n{code}\n```\nDoes this code contain a real, exploitable "
                  f'vulnerability of the category "{OWASP_NAMES[category]}" (CWE-{cwe})?')
        return _q("owaspj-" + name[-5:], category, prompt, None, real == "true", "bool")

    _each(rows, convert, left, questions)


# ---- seven ----

def _seven(src, reports, left, questions, notes):
    cjk = re.compile("[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff]")

    def convert(n, line):
        it = json.loads(line)
        ins = it["instruction"]
        if not isinstance(ins, dict) or "choice" not in ins:
            return None
        choice = ins["choice"]
        _need(isinstance(choice, dict))
        question = _text(ins["question"])
        texts = [_text(choice[k]) for k in sorted(choice)]
        if cjk.search(question + "".join(texts)):
            raise Skip("not English")
        options, letters = _options([f"{k}. {t}" for k, t in zip(sorted(choice), texts)])
        answer = _text(it["output"])
        _need(answer in letters)
        prompt = f"Text:\n{_text(it['input'])}\n\nQuestion: {question}"
        return _q(f"seven-{_text(str(it['id']))}", it["category"], prompt, options, answer, "mcq_single")

    # split on "\n" only: str.splitlines would also break a line on U+2028 inside a string
    lines = [s for s in _read(os.path.join(src, "test.jsonl")).split("\n") if s.strip()]
    _each(lines, convert, left, questions)


_IMPORTERS = {
    "socmal": (_socmal, "questions.json", "git clone https://github.com/meta-llama/PurpleLlama (and " +
               _REPORT_FETCH.rstrip(".") + ")"),
    "soctir": (_soctir, "report_questions.json and the <report_id>.txt report texts",
               "git clone https://github.com/meta-llama/PurpleLlama, then its download_reports.py"),
    "dfirmcq": (_dfirmcq, "DFIR-Metric-MCQ.json", "git clone https://github.com/DFIR-Metric/DFIR-Metric"),
    "dfirctf": (_dfirctf, "DFIR-Metric-CTF.json", "git clone https://github.com/DFIR-Metric/DFIR-Metric"),
    "owaspj": (_owaspj, "expectedresults-1.2.csv and the testcode folder",
               "git clone https://github.com/OWASP-Benchmark/BenchmarkJava"),
    "seven": (_seven, "test.jsonl",
              "git clone https://huggingface.co/datasets/Multilingual-Multimodal-NLP/SEVENLLM-Dataset"),
}


# ---- version, sample, meta ----

def _git_commit(start):
    folder = os.path.abspath(start)
    while True:
        git = os.path.join(folder, ".git")
        if os.path.exists(git):
            break
        parent = os.path.dirname(folder)
        if parent == folder:
            return None
        folder = parent
    try:
        if os.path.isfile(git):     # worktree or submodule: "gitdir: <path>"
            git = os.path.normpath(os.path.join(folder, _read(git).split(":", 1)[1].strip()))
        head = _read(os.path.join(git, "HEAD")).strip()
        if head.startswith("ref:"):
            ref = head[4:].strip()
            common = os.path.join(git, "commondir")
            if os.path.isfile(common):
                git = os.path.normpath(os.path.join(git, _read(common).strip()))
            loose = os.path.join(git, *ref.split("/"))
            if os.path.isfile(loose):
                head = _read(loose).strip()
            else:
                head = next((s.split()[0] for s in _read(os.path.join(git, "packed-refs")).splitlines()
                             if s.endswith(" " + ref)), "")
        return head if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head) else None
    except (OSError, ValueError, IndexError):
        return None


def _version(name, src):
    commit = _git_commit(src)
    if commit:
        return commit
    if name == "owaspj":
        try:
            m = re.search(r"Benchmark version:\s*([\w.]+)", _read(os.path.join(src, "expectedresults-1.2.csv")))
        except (OSError, ValueError):
            m = None
        if m:
            return m.group(1)
    return "unknown"


def _allocate(sizes, places):
    """{topic: how many}: largest remainder, at least 1 each while there are no more topics than places."""
    total = sum(sizes.values())
    if total <= places:
        return dict(sizes)
    topics = sorted(sizes)
    got = {t: places * sizes[t] // total for t in topics}
    for t in sorted(topics, key=lambda t: (-(places * sizes[t] % total), t))[:places - sum(got.values())]:
        got[t] += 1
    if len(topics) <= places:
        for t in topics:
            if not got[t]:
                biggest = max(topics, key=lambda u: got[u])
                got[biggest] -= 1
                got[t] = 1
    return got


def _mark_sample(name, questions):
    for q in questions:
        q["sample"] = len(questions) <= SAMPLE_N
    if len(questions) <= SAMPLE_N:
        return
    rng = random.Random(f"{SEED}:{name}")
    if name == "owaspj":
        groups = [([q for q in questions if q["answer"] is v], SAMPLE_N // 2) for v in (False, True)]
    else:
        groups = [(questions, SAMPLE_N)]
    for group, places in groups:
        by_topic = {}
        for q in group:
            by_topic.setdefault(q["topic"], []).append(q)
        take = _allocate({t: len(v) for t, v in by_topic.items()}, places)
        for t in sorted(by_topic):
            for q in rng.sample(by_topic[t], take[t]):
                q["sample"] = True


def import_set(name, src, reports=None):
    convert, needs, fetch = _IMPORTERS[name]
    questions, left, notes = [], {}, []
    try:
        convert(src, reports, left, questions, notes)
    except _BAD as e:
        notes.append(f"The source could not be read ({type(e).__name__}).")
    _mark_sample(name, questions)
    if not questions:
        notes.append(f"Nothing to import: {needs} missing or unusable under --src. To fetch: {fetch}")
    by_topic = {}
    for q in questions:
        by_topic[q["topic"]] = by_topic.get(q["topic"], 0) + 1
    (project, url), licence = SOURCES[name]
    meta = {"set": name, "source": {"name": project, "url": url}, "version": _version(name, src),
            "licence": licence, "questions": len(questions), "sample_n": sum(q["sample"] for q in questions),
            "by_topic": by_topic, "left_out": left, "seed": SEED}
    meta["sha256"] = hashlib.sha256(_jsonl(questions)).hexdigest()
    return questions, meta, notes


def _jsonl(questions):
    return "".join(json.dumps(q, ensure_ascii=False, sort_keys=True) + "\n" for q in questions).encode("utf-8")


def _replace(path, data):
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def write_set(name, questions, meta, out):
    os.makedirs(out, exist_ok=True)
    jsonl_path = os.path.join(out, name + ".jsonl")
    meta_path = os.path.join(out, name + ".meta.json")
    _replace(jsonl_path, _jsonl(questions))
    _replace(meta_path, (json.dumps(meta, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8"))
    return jsonl_path, meta_path


def main(argv=None):
    ap = argparse.ArgumentParser(description="Import a downloaded security question set.")
    ap.add_argument("set", choices=sorted(_IMPORTERS))
    ap.add_argument("--src", required=True, help="the source folder of the set")
    ap.add_argument("--reports", help="report folder (socmal, soctir)")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                  "qsets"))
    args = ap.parse_args(argv)
    questions, meta, notes = import_set(args.set, args.src, args.reports)
    for reason, n in sorted(meta["left_out"].items()):
        print(f"left out {n}: {reason}")
    for note in notes:
        print(note)
    if not questions:
        return 1
    write_set(args.set, questions, meta, args.out)
    print(f"{args.set}: {meta['questions']} questions, {meta['sample_n']} in the sample, written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
