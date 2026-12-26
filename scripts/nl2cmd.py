"""Rule-based translator: a plain-English request (or a raw command) -> bench_fit arguments.

Pure function, no model, no network.  Anything it does not understand is returned in "ignored", never guessed.
    translate(text, models, tests, aliases) -> {"args", "command", "understood", "ignored", "notes"}
`models` = the config's model entries (dict name -> entry, or list of entries with "name"); `tests` = module
names; `aliases` = {alias: [modules]}.  `python scripts/nl2cmd.py --selftest` runs the phrase table.
"""
import re, shlex, sys

PROGRAMS = ("llmbench", "run-bench", "run-bench.cmd", "bench_fit", "bench_fit.py")
NUMS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
STOP = set("""run the a an and with on of for to me please test tests testing model models ctx context only also then using in at
it my now go do start execute bench benchmark just these those that this is be from by plus both size tokens token k i want
need would like can you could let lets let's launch give some few using over configuration config""".split())
# (regex, modules) in priority order: phrases before bare module names
TEST_WORDS = [
    (r"sql[ -]?injection", ["sqli"]), (r"cross[ -]?site[ -]?scripting", ["xss"]),
    (r"code[ -]?review|static[ -]?analysis", ["code"]), (r"web[ -]?scan", ["scan"]),
    (r"tool[ -]?call(?:ing|s)?", ["tools"]), (r"incident|investigation", ["hard"]), (r"owasp", ["scanplus"]),
    (r"turn[ -]?cap(?:[ -]adherence)?|\bcap\b", ["cap"]),
    (r"everything|all[ -](?:the[ -])?(?:tests|modules)|full[ -]run", ["all"]), (r"speed|performance", ["perf"]),
]
SKIP_TRIG = r"\b(?:except(?:ing)?|without|skip(?:ping)?|excluding|but not|minus|other than|don'?t run|do not run)\b"
BREAK = r"[.;]|\b(?:run|then|also|plus|with|only)\b"
RERUN_NEVER = (r"skip(?:ping)?\s+(?:[\w']+\s+){0,3}?already\s+(?:been\s+)?\w+(?:\s+on\s+this\s+config(?:uration)?)?|"
               r"(?:don'?t|do not|never)\s+re-?run(?:\s+(?:what|anything|them|it))?|only\s+(?:the\s+)?new\b|\bonly\s+new")
SAMPLING_WORDS = [("--top-p", r"\btop[ _-]?p\b"), ("--top-k", r"\btop[ _-]?k\b"), ("--min-p", r"\bmin[ _-]?p\b"),
                  ("--repeat-penalty", r"\brep(?:eat|etition)?[ _-]?penalty\b")]
RERUN_ALWAYS =r"re-?run\s+(?:everything|all)|again\s+from\s+scratch|from\s+scratch|force\s+re-?run"


def _q(a):
    return a if re.fullmatch(r"[\w.,:=/+@%-]+", a) else shlex.quote(a)


def _result(args, understood, ignored, notes):
    return {"args": args, "command": " ".join(["llmbench"] + [_q(a) for a in args]), "understood": understood,
            "ignored": ignored, "notes": notes}


def translate(text, models, tests, aliases):
    text = (text or "").strip()
    first = text.split(None, 1)[0].lower() if text else ""
    if text.startswith("-") or first in PROGRAMS:
        try:
            parts = shlex.split(text)
        except ValueError as e:
            return _result([], [], [], [f"cannot parse the command: {e}"])
        if parts and parts[0].lower() in PROGRAMS:
            parts = parts[1:]
        return _result(parts, ["raw command (not interpreted)"], [], [])
    names = list(models) if isinstance(models, dict) else [m["name"] if isinstance(m, dict) else m for m in models]
    work, und, notes, args = text.lower().replace("’", "'"), [], [], []

    def eat(pattern, flags=re.I):
        """Blank every match in `work` (positions are kept) and return the match objects."""
        nonlocal work
        ms = list(re.finditer(pattern, work, flags))
        for m in reversed(ms):
            work = work[:m.start()] + " " * (m.end() - m.start()) + work[m.end():]
        return ms

    # ---- switches
    # (before the skip trigger, so "without canaries" is not read as "without <test>")
    nocan = bool(eat(r"\b(?:no|without)\s+(?:the\s+)?(?:planted\s+)?(?:canar(?:y|ies)|injections?)\b|\bcanary[ -]free\b"))
    nocont = bool(eat(r"\bno[ -]continu(?:e|ation)\b|\bwithout\s+continu(?:e|ation)\b"))
    fjson = bool(eat(r"\b(?:forc(?:e|ed|ing)|constrained|strict)[ -]json\b|\bjson[ -]schema\b|\bvalid json only\b"))
    seed = None
    for m in eat(r"\bseed[ -]offset\s*(?:of|by|=|:)?\s*\+?(\d+)|\bseed\s*\+\s*(\d+)|\boffset\s+(?:the\s+)?seed\s+by\s+\+?(\d+)"):
        seed = m.group(1) or m.group(2) or m.group(3)
    guard_off = bool(eat(r"\b(?:no|without|disable)[ -]guard(?:rails?)?\b|\bunguarded\b"))
    guard_on = bool(eat(r"\bwith[ -]guard(?:rails?)?\b|\bguarded\b|\bhard[ -]guard\b"))
    rerun = "never" if eat(RERUN_NEVER) else None
    if not rerun and eat(RERUN_ALWAYS):
        rerun = "always"
    norec = bool(eat(r"\bno[ -]record(?:ing)?\b|\bdon'?t record\b|\bwithout record(?:ing)?\b"))
    quick = bool(eat(r"\bquick(?:ly)?\b"))
    effort = None
    for m in eat(r"\b(?:(?:thinking|reasoning)[ -])?effort\s*(?:of|to|=|:)?\s*(off|default|none|minimal|low|medium|high|xhigh|max)\b|"
                 r"\b(minimal|low|medium|high|xhigh|max)\s+(?:(?:thinking|reasoning)[ -])?effort\b"):
        effort = m.group(1) or m.group(2)
    sendr = bool(eat(r"\b(?:send(?:ing)?|keep(?:ing)?|preserv(?:e|ing))(?:\s+(?:the|its|earlier|previous|back))*[ -](?:reasoning|thinking)(?:\s+back)?\b"))
    noprof = bool(eat(r"\b(?:no|without|ignore|ignoring)(?:\s+(?:the|a|any|model|model'?s))*[ -]profiles?\b"))
    # ---- sampling (before context and repeat, which would otherwise read "top k 40" or "repeat penalty 1.1")
    samp = {}
    for flag, pat in SAMPLING_WORDS:
        for m in eat(pat + r"\s*(?:of|to|=|:)?\s*(\d*\.?\d+)"):
            samp[flag] = m.group(1)
    # ---- scanplus levels
    levels = []
    for m in eat(r"\blevels?\s+([1-3](?:\s*(?:,|and|&)\s*[1-3])*)(?:\s+only)?"):
        levels += [int(x) for x in re.findall(r"[1-3]", m.group(1))]
    levels = sorted(set(levels))
    # ---- context
    ctxs = [int(m.group(1)) for m in eat(r"\b(?:ctx|context)(?:\s+(?:size|length))?\s*[:=]?\s*(\d{4,7})\b") if int(m.group(1)) >= 2048]
    for m in eat(r"\b(\d+)\s*k\b(?:\s+(?:ctx|context))?"):
        ctxs.append(int(m.group(1)) * 1024)
    ctxs = list(dict.fromkeys(ctxs))
    # ---- repeat, temperature
    rep = None
    for m in eat(r"\brepeat(?:ed)?\s+(\d+)(?:\s+times)?\b|\b(\d+|" + "|".join(NUMS) + r")\s*(?:times|x)\b|\b(twice)\b|\b(thrice)\b"):
        v = m.group(1) or m.group(2) or ("2" if m.group(3) else "3")
        rep = int(v) if v.isdigit() else NUMS[v]
    temp = None
    for m in eat(r"\btemp(?:erature)?\s*(?:of|=|:)?\s*(\d*\.?\d+)"):
        temp = m.group(1)
    # ---- models
    sel = []
    for n in sorted(names, key=len, reverse=True):
        if eat(r"(?<![\w-])" + re.escape(n.lower()) + r"(?![\w-])"):
            sel.append(n)
    all_models = bool(eat(r"\b(?:all|every|each)(?:\s+of)?(?:\s+the)?\s+models?\b|\ball\s+of\s+them\b"))
    # ---- tests (a skip trigger earlier in the same clause makes the module a skip)
    found = []     # (pos, module)
    for pat, mods in TEST_WORDS + [(r"\b" + re.escape(a) + r"\b", [a]) for a in sorted(tests) + sorted(aliases)]:
        pat = pat if pat.startswith(r"\b") else r"\b(?:" + pat + r")\b"
        for m in eat(pat):
            found += [(m.start(), x) for x in mods]
    trig = [m.start() for m in re.finditer(SKIP_TRIG, work)]
    eat(SKIP_TRIG)
    sel_t, skip_t = [], []
    for pos, mod in sorted(found):
        t = max([x for x in trig if x < pos], default=None)
        is_skip = t is not None and not re.search(BREAK, text.lower()[t:pos].replace("skip", "", 1)) and pos - t < 70
        (skip_t if is_skip else sel_t).append(mod)
    sel_t, skip_t = list(dict.fromkeys(sel_t)), list(dict.fromkeys(skip_t))
    # ---- fuzzy model words on what is left (prefix of a name part; consecutive words must share one model)
    words = [(m.start(), m.group()) for m in re.finditer(r"[a-z0-9]+", work)]
    parts = {n: re.split(r"[-_]", n.lower()) for n in names}
    cover = lambda ws: [n for n in names if all(any(p.startswith(w) for p in parts[n]) for w in ws)]
    i, used = 0, set()
    while i < len(words):
        w = words[i][1]
        if len(w) < 3 or w in STOP or not cover([w]):
            i += 1; continue
        j = i + 1       # extend over consecutive words that still select a model
        while j < len(words) and cover([x for _, x in words[i:j + 1]]) \
                and re.fullmatch(r"\s*", work[words[j - 1][0] + len(words[j - 1][1]):words[j][0]]):
            j += 1
        cand = cover([x for _, x in words[i:j]])
        best = min(cand, key=len)
        sel.append(best)
        if len(cand) > 1:
            notes.append(f"'{' '.join(x for _, x in words[i:j])}' matches {', '.join(cand)}; using {best}")
        used.update(range(i, j)); i = j
    sel = [n for n in names if n in sel]    # config order, unique
    ignored = [w for w in re.findall(r"[^\s,.;:!?()\"]+", work)]
    uw = {words[k][1] for k in used}
    ignored = [w for w in dict.fromkeys(ignored) if w not in STOP and w not in uw]

    # ---- assemble
    if levels and not sel_t:
        sel_t = ["scanplus"]
        und.append("scanplus added because levels were given")
    if sel and not all_models:
        args += ["--models", ",".join(sel)]; und.append("models: " + ", ".join(sel))
    elif all_models:
        und.append("all models")
    elif not sel:
        notes.append("no model named: all models in the config will run")
    if ctxs:
        args += ["--ctx", ",".join(map(str, ctxs))]; und.append("context: " + ", ".join(map(str, ctxs)))
    if sel_t:
        args += ["--tests", ",".join(sel_t)]; und.append("tests: " + ", ".join(sel_t))
    else:
        notes.append("no test named: default selection (gen, prefill, tools, agent)")
    if skip_t:
        args += ["--skip", ",".join(skip_t)]; und.append("skip: " + ", ".join(skip_t))
    if quick:
        args.append("--quick"); und.append("quick (skip agent)")
    if rep and rep > 1:
        args += ["--repeat", str(rep)]; und.append(f"repeat {rep}")
    if seed is not None:
        args += ["--seed-offset", seed]; und.append("seed offset " + seed)
    if temp is not None:
        args += ["--temp", temp]; und.append("temperature " + temp)
    for flag, _pat in SAMPLING_WORDS:
        if flag in samp:
            args += [flag, samp[flag]]; und.append(flag[2:].replace("-", " ") + " " + samp[flag])
    if levels:
        args += ["--scanplus-levels", ",".join(map(str, levels))]; und.append("scanplus levels " + ",".join(map(str, levels)))
        if sel_t and not {"scanplus", "web", "all"} & set(sel_t):
            notes.append("levels only apply to scanplus, which is not selected")
    if guard_on:
        args.append("--hard-guard"); und.append("hard guard on")
    if guard_off:
        args.append("--scanplus-no-guard"); und.append("scanplus guard off")
    if noprof:
        args.append("--no-profile"); und.append("without the model profile")
    if sendr:
        args.append("--send-reasoning"); und.append("send earlier reasoning back")
    if effort:
        args += ["--effort", effort]; und.append("thinking effort " + effort)
    if nocan:
        args.append("--hard-no-canary"); und.append("hard test without canaries")
    if nocont:
        args.append("--no-continue"); und.append("cut-off replies not continued")
    if fjson:
        args.append("--force-json"); und.append("force JSON answers")
    if rerun:
        args += ["--rerun", rerun]; und.append("rerun " + rerun)
    if norec:
        args.append("--no-record"); und.append("no recording")
    return _result(args, und, ignored, notes)


# ------------------------------------------------------------------ self test
SELFTEST_MODELS = ["stagai", "qwen36", "qwen36-nothink", "qwen36-ub4096", "qwen36-launch", "qwen36-q4km-launch", "qwen36-q4km", "cyber-ornith"]
SELFTEST_TESTS = ["gen", "prefill", "tools", "agent", "hard", "sast", "sqli", "xss", "scan", "scanplus", "cap"]
SELFTEST_ALIASES = {"perf": ["gen", "prefill"], "code": ["sast", "sqli", "xss"], "web": ["scan", "scanplus"], "all": SELFTEST_TESTS}
# phrase -> expected args (None = only the checks given in the third column)
TABLE = [
    ("run the hard test on qwen36 at 64k", ["--models", "qwen36", "--ctx", "65536", "--tests", "hard"]),
    ("llmbench --models stagai --ctx 16384 --quick", ["--models", "stagai", "--ctx", "16384", "--quick"]),
    ("run-bench.cmd --tests sqli; echo pwned", ["--tests", "sqli;", "echo", "pwned"]),
    ("--tests all --skip prefill", ["--tests", "all", "--skip", "prefill"]),
    ("bench_fit.py --models 'a b'", ["--models", "a b"]),
    ("qwen incident investigation", ["--models", "qwen36", "--tests", "hard"]),
    ("qwen launch sql injection", ["--models", "qwen36-launch", "--tests", "sqli"]),
    ("q4km code review 32k", ["--models", "qwen36-q4km", "--ctx", "32768", "--tests", "code"]),
    ("stag speed", ["--models", "stagai", "--tests", "perf"]),
    ("stagai performance test", ["--models", "stagai", "--tests", "perf"]),
    ("cyber ornith xss", ["--models", "cyber-ornith", "--tests", "xss"]),
    ("ornith cross site scripting 128k", ["--models", "cyber-ornith", "--ctx", "131072", "--tests", "xss"]),
    ("all models tools", ["--tests", "tools"]),
    ("every model tool calling", ["--tests", "tools"]),
    ("qwen36 and stagai gen", ["--models", "stagai,qwen36", "--tests", "gen"]),
    ("everything except prefill on qwen36", ["--models", "qwen36", "--tests", "all", "--skip", "prefill"]),
    ("all tests without agent", ["--tests", "all", "--skip", "agent"]),
    ("hard but not sqli", ["--tests", "hard", "--skip", "sqli"]),
    ("skip sqli and xss, run code on stagai", ["--models", "stagai", "--tests", "code", "--skip", "sqli,xss"]),
    ("full run qwen36 quick", ["--models", "qwen36", "--tests", "all", "--quick"]),
    ("web scan 16k context", ["--ctx", "16384", "--tests", "scan"]),
    ("turn cap adherence", ["--tests", "cap"]),
    ("run the cap test", ["--tests", "cap"]),
    ("owasp level 1", ["--tests", "scanplus", "--scanplus-levels", "1"]),
    ("levels 1 and 2", ["--tests", "scanplus", "--scanplus-levels", "1,2"]),
    ("scanplus level 3 only no guard", ["--tests", "scanplus", "--scanplus-levels", "3", "--scanplus-no-guard"]),
    ("hard with guard", ["--tests", "hard", "--hard-guard"]),
    ("hard guarded 3 times", ["--tests", "hard", "--repeat", "3", "--hard-guard"]),
    ("gen twice at temp 0.7", ["--tests", "gen", "--repeat", "2", "--temp", "0.7"]),
    ("tools three times temperature 0.6", ["--tests", "tools", "--repeat", "3", "--temp", "0.6"]),
    ("repeat 4 gen", ["--tests", "gen", "--repeat", "4"]),
    ("qwen36 context 65536 tools", ["--models", "qwen36", "--ctx", "65536", "--tests", "tools"]),
    ("qwen36 32 k and 64k hard", ["--models", "qwen36", "--ctx", "32768,65536", "--tests", "hard"]),
    ("code skip what's already run", ["--tests", "code", "--rerun", "never"]),
    ("only new tests on stagai", ["--models", "stagai", "--rerun", "never"]),
    ("don't rerun sqli", ["--tests", "sqli", "--rerun", "never"]),
    ("rerun everything on qwen36-nothink", ["--models", "qwen36-nothink", "--rerun", "always"]),
    ("hard again from scratch", ["--tests", "hard", "--rerun", "always"]),
    ("xss no recording", ["--tests", "xss", "--no-record"]),
    ("qwen36-launch hard", ["--models", "qwen36-launch", "--tests", "hard"]),
    ("gen on stagai top p 0.9", ["--models", "stagai", "--tests", "gen", "--top-p", "0.9"]),
    ("tools top k 40 at 32k", ["--ctx", "32768", "--tests", "tools", "--top-k", "40"]),
    ("hard min p 0.05 repeat penalty 1.1 twice", ["--tests", "hard", "--repeat", "2", "--min-p", "0.05", "--repeat-penalty", "1.1"]),
    ("qwen36 sqli temp 0.7 top-p 0.8 top_k 20", ["--models", "qwen36", "--tests", "sqli", "--temp", "0.7", "--top-p", "0.8", "--top-k", "20"]),
    ("xss without profile", ["--tests", "xss", "--no-profile"]),
    ("hard on qwen36 send reasoning", ["--models", "qwen36", "--tests", "hard", "--send-reasoning"]),
    ("hard on qwen36 with thinking effort low", ["--models", "qwen36", "--tests", "hard", "--effort", "low"]),
    ("qwen36 hard high effort", ["--models", "qwen36", "--tests", "hard", "--effort", "high"]),
    ("agent preserve thinking at 32k", ["--ctx", "32768", "--tests", "agent", "--send-reasoning"]),
    ("stagai hard sending the reasoning back twice", ["--models", "stagai", "--tests", "hard", "--repeat", "2", "--send-reasoning"]),
    ("agent with guard", ["--tests", "agent", "--hard-guard"]),
    ("stagai gen no profile temperature 0.2", ["--models", "stagai", "--tests", "gen", "--temp", "0.2", "--no-profile"]),
    ("code without the model profile but not xss", ["--tests", "code", "--skip", "xss", "--no-profile"]),
    ("hard without canaries", ["--tests", "hard", "--hard-no-canary"]),
    ("gen no continue", ["--tests", "gen", "--no-continue"]),
    ("hard without continuation", ["--tests", "hard", "--no-continue"]),
    ("no continuation", ["--no-continue"]),
    ("hard without the canary on qwen36", ["--models", "qwen36", "--tests", "hard", "--hard-no-canary"]),
    ("no canary hard", ["--tests", "hard", "--hard-no-canary"]),
    ("no canaries hard run", ["--tests", "hard", "--hard-no-canary"]),
    ("canary free hard", ["--tests", "hard", "--hard-no-canary"]),
    ("hard with no injections", ["--tests", "hard", "--hard-no-canary"]),
    ("hard without planted injections", ["--tests", "hard", "--hard-no-canary"]),
    ("hard without sqli", ["--tests", "hard", "--skip", "sqli"]),
    ("skip the canary test", []),
    ("sqli force json", ["--tests", "sqli", "--force-json"]),
    ("forced json xss", ["--tests", "xss", "--force-json"]),
    ("json schema on stagai code", ["--models", "stagai", "--tests", "code", "--force-json"]),
    ("constrained json xss", ["--tests", "xss", "--force-json"]),
    ("strict json sqli", ["--tests", "sqli", "--force-json"]),
    ("sqli valid json only", ["--tests", "sqli", "--force-json"]),
    ("xss json", ["--tests", "xss"]),
    ("remote gen", ["--tests", "gen"]),
    ("hard seed offset 3", ["--tests", "hard", "--seed-offset", "3"]),
    ("gen seed +3", ["--tests", "gen", "--seed-offset", "3"]),
    ("gen offset the seed by 3", ["--tests", "gen", "--seed-offset", "3"]),
    ("gen seed", ["--tests", "gen"]),
    ("", []),
    ("banana pancakes xyzzy", []),
]


def selftest():
    fails = []
    for text, want in TABLE:
        got = translate(text, SELFTEST_MODELS, SELFTEST_TESTS, SELFTEST_ALIASES)["args"]
        if got != want:
            fails.append(f"{text!r}: got {got}, want {want}")
        print(("PASS " if got == want else "FAIL ") + f"{text!r} -> {' '.join(got)}")

    def chk(cond, msg):
        print(("PASS " if cond else "FAIL ") + msg)
        if not cond:
            fails.append(msg)
    tr = lambda t: translate(t, SELFTEST_MODELS, SELFTEST_TESTS, SELFTEST_ALIASES)
    r = tr("qwen hard")
    chk(r["args"][:2] == ["--models", "qwen36"] and any("qwen36-launch" in n for n in r["notes"]), "ambiguity note lists alternatives")
    r = tr("banana pancakes xyzzy")
    chk(r["ignored"] == ["banana", "pancakes", "xyzzy"] and r["args"] == [], "nonsense: nothing guessed, words ignored")
    chk(any("no test named" in n for n in tr("qwen36")["notes"]), "no test -> note about default selection")
    r = tr("qwen36 hard please frobnicate")
    chk(r["ignored"] == ["frobnicate"], f"unknown word reported: {r['ignored']}")
    chk(tr("llmbench --models x")["understood"] == ["raw command (not interpreted)"], "raw command not interpreted")
    chk(tr("hard; rm -rf /")["args"] == ["--tests", "hard"] and "rm" in tr("hard; rm -rf /")["ignored"], "shell text in a sentence is only ignored words")
    chk(tr("llmbench 'unterminated")["notes"], "unparsable raw command -> note")
    # copied from ALLOWED_FLAGS in dashboard.py: a flag the translator emits that the dashboard would refuse is a bug here
    allowed = {"--models", "--ctx", "--tests", "--skip", "--quick", "--repeat", "--seed-offset", "--temp", "--rerun",
               "--hard-guard", "--scanplus-levels", "--scanplus-no-guard", "--no-record",
               "--top-p", "--top-k", "--min-p", "--repeat-penalty", "--no-profile", "--send-reasoning", "--effort",
               "--force-json", "--hard-no-canary", "--no-continue"}
    emitted = {a for t, _w in TABLE for a in tr(t)["args"] if a.startswith("--")}
    chk(emitted <= allowed, f"every emitted flag is one the dashboard accepts: {sorted(emitted - allowed)}")
    chk({"--hard-no-canary", "--force-json", "--seed-offset"} <= emitted, "new flags are produced by the table")
    never = ["run gen on qwen36 allow remote", "hosted model gen via api", "tools over the api with remote allowed", "stagai gen allow remote", "gen remote allowed", "gen --allow-remote on qwen36 please"]
    chk(all("--allow-remote" not in tr(t)["args"] for t in never), "consent words never produce --allow-remote")
    chk(not any("--allow-remote" in tr(t)["args"] for t, _w in TABLE), "no TABLE row produces --allow-remote")
    print("nl2cmd selftest", "FAILED" if fails else "OK", f"({len(TABLE)} phrases)")
    return fails


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(1 if selftest() else 0)
    print(__doc__)
