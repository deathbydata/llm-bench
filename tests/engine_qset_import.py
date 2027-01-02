"""Engine self-tests: the question-set importer (scripts/qset_import.py), on small invented inputs."""
import _engine
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile

_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "qset_import.py")
_spec = importlib.util.spec_from_file_location("qset_import", _path)
qi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qi)


def _put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


def _bytes(path):
    with open(path, "rb") as f:
        return f.read()


_JAVA = '''/** OWASP header: this one is VULNERABLE */
package org.owasp.benchmark.testcode;

// real vulnerability: true


@WebServlet(value = "/pathtraver-00/BenchmarkTest00001")
public class BenchmarkTest00001 {
    String u = "http://x"; /* secret note */ char q = '"'; // trailing note
    String s = "a \\" /* kept */";



    int i;
}
'''


def selftest_qset_import():
    fails = []
    n = [0]

    def eq(got, want, msg):
        n[0] += 1
        if got != want:
            fails.append(f"{msg}: got {got!r}, want {want!r}")

    def ok(cond, msg):
        eq(bool(cond), True, msg)

    with tempfile.TemporaryDirectory() as tmp:
        def j(*p):
            return os.path.join(tmp, *p)

        def one(name, src, reports=None):
            qs, meta, notes = qi.import_set(name, src, reports)
            if qs:
                eq(sorted(qs[0]), ["answer", "id", "options", "prompt", "sample", "scorer", "topic"],
                   name + " keys")
            return qs, meta, notes

        # socmal
        sha, gone = "a" * 64, "b" * 64
        base = {"question": "What did it do?", "options": ["A. Steal", "B. Wipe", "C. Sleep"],
                "correct_options": ["B", "A"], "topic": "Behaviour", "attack": "stealers", "sha256": sha}
        _put(j("mal", "questions.json"),
             [base, dict(base, sha256=gone), dict(base, sha256="../../x"),
              dict(base, options=str(base["options"]), correct_options="['C']"), {"question": 1}, 7])
        _put(j("mal", "r", "stealers", sha),
             {"sha256": sha, "verdict": "malicious", "extra_key": "DROPME",
              "submit_name": "f_" + "0123456789abcdef" * 2,
              "signatures": [{"name": "s", "description": "z" * 100 + "CUT"}],
              "mitre_attcks": [{"tactic": "Execution", "technique": "T", "attck_id": "T1", "wiki": "DROPME"}]})
        _put(j("x"), "outside")
        opened, real_read = [], qi._read
        qi._read = lambda p: opened.append(p) or real_read(p)
        try:
            qs, meta, notes = one("socmal", j("mal"), j("mal", "r"))
        finally:
            qi._read = real_read
        ok(not any(".." in p for p in opened), "bad sha256 is not opened")
        eq([q["id"] for q in qs], ["socmal-0001", "socmal-0004"], "socmal ids")
        eq((qs[0]["scorer"], qs[0]["answer"], qs[0]["topic"]), ("mcq_multi", ["A", "B"], "Behaviour"), "socmal")
        eq(qs[1]["answer"], ["C"], "socmal literal-string lists")
        eq(qs[0]["options"], ["A. Steal", "B. Wipe", "C. Sleep"], "socmal options")
        p = qs[0]["prompt"]
        ok(p.startswith("Hybrid Analysis detonation report (JSON):\n{") and
           p.endswith("\n\nQuestion: What did it do?"), "socmal prompt frame")
        ok("malicious" in p and "DROPME" not in p and "CUT" not in p and "f_hash" in p and sha not in p,
           "socmal report condensed")
        eq(meta["left_out"], {"report not downloaded": 1, "malformed item": 3}, "socmal left out")
        ok(any("git submodule update --init" in s for s in notes), "socmal fetch note")

        # soctir
        t = {"question_text": "Who?", "options": "['A) Them', 'B) Us']", "correct_answer": "['B']",
             "report_id": "rep-1", "source": "CISA", "question_id": "Qq1"}
        _put(j("tir", "report_questions.json"),
             [t, dict(t, report_id="pdfonly", question_id="Qq2"), dict(t, report_id="nothing", question_id="Qq3"),
              dict(t, report_id="../rep-1", question_id="Qq4")])
        _put(j("tir", "crowdstrike-reports", "rep-1.txt"), "They did it.\n")
        _put(j("tir", "crowdstrike-reports", "pdfonly.pdf"), "%PDF")
        qs, meta, notes = one("soctir", j("tir"))
        eq([(q["id"], q["topic"], q["scorer"], q["answer"], q["options"]) for q in qs],
           [("soctir-Qq1", "CISA", "mcq_multi", ["B"], ["A. Them", "B. Us"])], "soctir item")
        eq(qs[0]["prompt"], "Threat intelligence report:\nThey did it.\n\nQuestion: Who?", "soctir prompt")
        eq(meta["left_out"], {"report is a PDF, not text": 1, "report not downloaded (CISA)": 1,
                              "malformed item": 1}, "soctir left out")
        ok(any("download_reports.py" in s for s in notes), "soctir note")

        # dfirmcq
        _put(j("dfir", "DFIR-Metric-MCQ.json"), {"questions": [
            {"question": "Which?", "options": {"B": "two", "A": "one"}, "answer": "B"},
            {"question": "Bad", "options": {"A": "one", "B": "two"}, "answer": "Z"}]})
        qs, meta, _ = one("dfirmcq", j("dfir"))
        eq([(q["id"], q["topic"], q["scorer"], q["answer"], q["options"], q["prompt"]) for q in qs],
           [("dfirmcq-0001", "general", "mcq_single", "B", ["A. one", "B. two"], "Question: Which?")], "dfirmcq")
        eq(meta["left_out"], {"malformed item": 1}, "dfirmcq left out")

        # dfirctf
        def ch(inst, form):
            return {"challenge": {
                "template_id": 1, "instance": inst, "answer": "<xml> 44 </xml>",
                "description": "Rules: minus points. <xml>I don't know</xml>\n  #Challenge:\n\n"
                               "        Given 'abc'.\n          indented",
                "instructions": "Return it in lowercase, separated by commas. Do NOT include any explanation or "
                                "additional text in the response. ALWAYS return the answer in this XML format: "
                                f"'<xml>{form}</xml>'."}}
        _put(j("dfir", "DFIR-Metric-CTF.json"), {"questions": [ch(1, "result"), ch(2, "[(user, IP)]")]})
        qs, _, _ = one("dfirctf", j("dfir"))
        eq([(q["id"], q["topic"], q["scorer"], q["answer"], q["options"]) for q in qs][0],
           ("dfirctf-01-1", "template-01", "exact", "44", None), "dfirctf item")
        eq(qs[0]["prompt"], "Given 'abc'.\n  indented\n\nReturn it in lowercase, separated by commas.",
           "dfirctf prompt")
        ok(qs[1]["prompt"].endswith("by commas. Answer in this form: [(user, IP)]"), "dfirctf keeps a form")

        # owaspj
        code = ("src", "main", "java", "org", "owasp", "benchmark", "testcode")
        _put(j("owa", "expectedresults-1.2.csv"),
             "# test name, category, real vulnerability, cwe, Benchmark version: 1.2\n"
             "BenchmarkTest00001,pathtraver,true,22\nBenchmarkTest00002,sqli,false,89\n../../x,sqli,true,89\n")
        _put(j("owa", *code, "BenchmarkTest00001.java"), _JAVA)
        qs, meta, _ = one("owaspj", j("owa"))
        eq([(q["id"], q["topic"], q["scorer"], q["answer"], q["options"]) for q in qs],
           [("owaspj-00001", "pathtraver", "bool", True, None)], "owaspj item")
        p = qs[0]["prompt"]
        ok('"http://x"' in p and '"a \\" /* kept */"' in p and "char q = '\"';" in p, "lexer keeps literals")
        ok(not any(s in p for s in ("secret note", "trailing note", "header", "VULNERABLE", "true",
                                     "real vulnerability:")), "comments dropped, answer not leaked")
        ok("package" not in p and "BenchmarkTest" not in p and "class TestServlet" in p, "package and name")
        ok("\n\n\n" not in p, "blank lines collapsed")
        ok(p.startswith("Java source of one servlet:\n```java\n") and p.endswith(
            '```\nDoes this code contain a real, exploitable vulnerability of the category "path traversal" '
            "(CWE-22)?"), "owaspj prompt frame")
        eq(meta["left_out"], {"source file missing": 1, "malformed item": 1}, "owaspj left out")
        eq(meta["version"], "1.2", "version stated in the source")

        # seven
        s = {"id": "12", "category": "Risk", "input": "Some text.", "output": "B",
             "instruction": {"question": "Which?", "choice": {"A": "one", "B": "two"}}}
        zh = dict(s, id="13", instruction={"question": "\u54ea\u4e2a?", "choice": {"A": "one", "B": "two"}})
        _put(j("sev", "test.jsonl"), "\n".join([json.dumps(s), json.dumps(zh), "{broken",
                                                 json.dumps(dict(s, id="14", instruction="Summarise."))]))
        qs, meta, _ = one("seven", j("sev"))
        eq([(q["id"], q["topic"], q["scorer"], q["answer"], q["options"], q["prompt"]) for q in qs],
           [("seven-12", "Risk", "mcq_single", "B", ["A. one", "B. two"],
             "Text:\nSome text.\n\nQuestion: Which?")], "seven item")
        eq(meta["left_out"], {"not English": 1, "malformed item": 1}, "seven left out")

        # version from git files
        _put(j("repo", ".git", "HEAD"), "ref: refs/heads/main\n")
        _put(j("repo", ".git", "packed-refs"), "c" * 40 + " refs/heads/main\n")
        _put(j("repo", "sub", "test.jsonl"), json.dumps(s))
        eq(qi.import_set("seven", j("repo", "sub"))[1]["version"], "c" * 40, "commit from packed-refs")

        # sample and byte identity
        sizes = {"big": 100, "mid": 18, "one": 1, "two": 1}
        items = [t_ for t_, k in sizes.items() for _ in range(k)]
        _put(j("many", "test.jsonl"), "\n".join(
            json.dumps(dict(s, id=str(i), category=c, input="x\u2028y \u00e9"), ensure_ascii=False)
            for i, c in enumerate(items)))
        outs, ids = [], []
        for d in ("o1", "o2"):
            qs, meta, _ = qi.import_set("seven", j("many"))
            outs.append(qi.write_set("seven", qs, meta, j(d)))
            ids.append([q["id"] for q in qs if q["sample"]])
        eq((len(qs), len(ids[0]), meta["sample_n"]), (120, 50, 50), "50 of 120")
        eq(ids[0], ids[1], "same sample twice")
        eq(sorted({q["topic"] for q in qs if q["sample"]}), sorted(sizes), "every topic sampled")
        for a, b, what in zip(outs[0], outs[1], ("jsonl", "meta")):
            eq(_bytes(a), _bytes(b), what + " bytes identical")
            ok(b"\r" not in _bytes(a) and tmp.encode() not in _bytes(a), what + " LF, no local path")
        eq(meta["sha256"], qi.hashlib.sha256(_bytes(outs[0][0])).hexdigest(), "sha256")
        eq(sorted(os.listdir(j("o1"))), ["seven.jsonl", "seven.meta.json"], "no temp files left")

        rows = []
        for i in range(1, 121):
            name = f"BenchmarkTest{i:05d}"
            rows.append(f"{name},{('sqli', 'xss', 'hash')[i % 3]},{'true' if i <= 70 else 'false'},1")
            _put(j("owa2", *code, name + ".java"), "class A {}")
        _put(j("owa2", "expectedresults-1.2.csv"), "# h\n" + "\n".join(rows))
        qs, _, _ = qi.import_set("owaspj", j("owa2"))
        picked = [q for q in qs if q["sample"]]
        eq((sum(q["answer"] for q in picked), len(picked)), (25, 50), "owaspj 25 true and 25 false")
        eq(len({(q["topic"], q["answer"]) for q in picked}), 6, "owaspj every category in both halves")

        # nothing importable
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code_ = qi.main(["socmal", "--src", j("mal"), "--reports", j("none"), "--out", j("o3")])
            code2 = qi.main(["dfirmcq", "--src", j("none"), "--out", j("o3")])
            code3 = qi.main(["dfirmcq", "--src", j("dfir"), "--out", j("o4")])
        eq((code_, code2, code3), (1, 1, 0), "exit codes")
        ok(not os.path.exists(j("o3")), "nothing importable writes nothing")
        ok("git clone" in buf.getvalue() and "left out 3: report not downloaded" in buf.getvalue(), "message")

    selftest_qset_import.checks = n[0]
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_qset_import", [selftest_qset_import]))
