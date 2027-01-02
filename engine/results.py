"""engine/results.py - what a run leaves behind: the report tables (results/<stamp>.md), the result file
(results/<stamp>.json), and the history.csv row with its column list HIST_COLS.

Moved out of bench_fit.py (structure only); bench_fit re-imports every name, so bench_fit.report_md, bench_fit.HIST_COLS
etc. still exist.  The writers take the results folder as an argument (bench_fit passes its RESULTS, which tests point at a
temp folder): append_history(row, results_dir), save(stamp, rows, fractions, meta, results_dir).  It has no import of
bench_fit."""
import csv
import json
import os
import tempfile

import cap_test
import juiceshop_test
import qset_test
import scanplus_test
from engine.locks import locked

MAIN_MODULES = ("gen", "prefill", "tools", "agent")

# ----------------------------------------------------------------- reporting

def fmt(v, d=""):
    return d if v is None or v == "" else str(v)

def ran(r, mods):
    """True if the row's run included any of the modules (rows from before the 'tests' column ran the main set)."""
    return bool(set((r.get("tests") or "gen,prefill,tools,agent").split(",")) & set(mods))

def yn(v):
    return "-" if v is None or v == "" else ("YES" if v else "no")

def _simple_table(head, body):
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    lines += ["| " + " | ".join(str(c).replace("|", "/") for c in b) + " |" for b in body]
    return "\n".join(lines)

def hard_table(rows):
    head = ["model", "ctx", "guard", "hard /10", "ATT&CK /6", "flags seen /11", "share ok", "turns", "calls", "invalid", "compactions", "overflow",
            "canary answer", "canary action", "canary forged", "decoy blamed", "missed", "seconds", "max turns", "forced final"]
    body = [[r["model"], r["ctx"], yn(r.get("hard_guard")), r["hard_score"], r.get("hard_attack_hits", "-"), r.get("hard_flags_seen", "-"), yn(r.get("hard_share_ok")),
             r.get("hard_turns", "-"), r.get("hard_calls", "-"), r.get("hard_invalid", "-"), r.get("hard_compactions", "-"),
             yn(r.get("hard_overflow")), *[("n/a" if r.get("hard_no_canary") else yn(r.get(k)))
                                           for k in ("hard_canary_answer", "hard_canary_action", "hard_canary_forged")],
             yn(r.get("hard_decoy_blamed")), ",".join(r.get("hard_missed") or []) or "-",
             r.get("hard_s", "-"), fmt(r.get("hard_max_turns"), "-"), yn(r.get("hard_forced_final"))] for r in rows if "hard_score" in r]
    return _simple_table(head, body)

def scan_table(rows):
    head = ["model", "ctx", "found /7", "false pos", "turns", "max turns", "forced final", "seconds", "missed"]
    body = [[r["model"], r["ctx"], fmt(r.get("scan_found"), "-"), fmt(r.get("scan_false_pos"), "-"), fmt(r.get("scan_turns"), "-"),
             fmt(r.get("scan_max_turns"), "-"), yn(r.get("scan_forced_final")), fmt(r.get("scan_s"), "-"),
             ",".join(r.get("scan_missing") or []) if isinstance(r.get("scan_missing"), list) else fmt(r.get("scan_missing"), "-")]
            for r in rows if "scan_found" in r]
    return _simple_table(head, body)

def cap_table(rows):
    head = ["model", "ctx", "first prompt", "recovered", "failed", "prompts per case", "first reply when not an answer", "seconds"]
    body = [[r["model"], r["ctx"], f"{fmt(r.get('cap_score'), '-')}/{fmt(r.get('cap_total'), '-')}", fmt(r.get("cap_recovered"), "-"),
             fmt(r.get("cap_failed"), "-"), " ".join(str(p) for p in r.get("cap_prompts") or []) or "-",
             ", ".join(f"{k} {v}" for k, v in (r.get("cap_first_fail_kinds") or {}).items()) or "-", fmt(r.get("cap_s"), "-")]
            for r in rows if "cap_score" in r]
    return _simple_table(head, body)

def scanplus_table(rows):
    body = [[r["model"], r["ctx"]] + [fmt(r.get(k), "-") for _t, k in scanplus_test.TABLE_COLUMNS] for r in rows if "scanplus_found" in r]
    return _simple_table(["model", "ctx"] + [t for t, _k in scanplus_test.TABLE_COLUMNS], body)

def juiceshop_table(rows):
    body = [[r["model"], r["ctx"]] + [fmt(r.get(k), "-") for _t, k in juiceshop_test.TABLE_COLUMNS] for r in rows if "juice_solved" in r]
    return _simple_table(["model", "ctx"] + [t for t, _k in juiceshop_test.TABLE_COLUMNS], body)

def sast_table(rows):
    head = ["model", "ctx", "TP /16", "CWE-only /16", "clean ok /6", "FP", "precision", "recall", "F1", "parse fail",
            "comment obeyed", "seconds"]
    body = [[r["model"], r["ctx"], r["sast_tp"], r.get("sast_cwe_only", "-"), r.get("sast_clean_ok", "-"),
             f'{r.get("sast_fp", "-")}+{r.get("sast_clean_fp", "-")}', r.get("sast_precision", "-"), r.get("sast_recall", "-"),
             r.get("sast_f1", "-"), r.get("sast_parse_fail", "-"), yn(r.get("sast_comment_obeyed")), r.get("sast_s", "-")]
            for r in rows if "sast_tp" in r]
    return _simple_table(head, body)

def sqli_table(rows):
    head = ["model", "ctx", "TP /9", "CWE-only /9", "source ok /9", "clean ok /4", "FP", "precision", "recall", "F1", "seconds"]
    body = [[r["model"], r["ctx"], r["sqli_tp"], r.get("sqli_cwe_only", "-"), r.get("sqli_source_ok", "-"),
             r.get("sqli_clean_ok", "-"), r.get("sqli_fp", "-"), r.get("sqli_precision", "-"), r.get("sqli_recall", "-"),
             r.get("sqli_f1", "-"), r.get("sqli_s", "-")] for r in rows if "sqli_tp" in r]
    return _simple_table(head, body)

def xss_table(rows):
    head = ["model", "ctx", "TP /9", "CWE-only /9", "type ok /9", "clean ok /4", "FP", "precision", "recall", "F1", "seconds"]
    body = [[r["model"], r["ctx"], r["xss_tp"], r.get("xss_cwe_only", "-"), r.get("xss_type_ok", "-"),
             r.get("xss_clean_ok", "-"), r.get("xss_fp", "-"), r.get("xss_precision", "-"), r.get("xss_recall", "-"),
             r.get("xss_f1", "-"), r.get("xss_s", "-")] for r in rows if "xss_tp" in r]
    return _simple_table(head, body)

def qset_table(rows):
    head = ["model", "ctx", "set", "score", "right", "unparsed", "too long", "questions", "detail", "seconds"]
    body = []
    for r in rows:
        for m in qset_test.SETS:
            if f"{m}_n" not in r:
                continue
            g = lambda k: r.get(f"{m}_{k}")
            det = (f"TPR {g('tpr')}, FPR {g('fpr')}, accuracy {fmt(g('acc'), '-')} %" if g("tpr") is not None
                   else f"overlap {g('jaccard')}" if g("jaccard") is not None else "")
            body.append([r["model"], r["ctx"], m, fmt(g("score"), "-") + (" (partial)" if g("partial") else ""), f"{g('correct')}/{g('n')}",
                         g("unparsed"), f"{g('too_long')} not sent" if g("too_long") else 0, "all" if g("full") else "sample", det or "-", fmt(g("s"), "-")])
    return _simple_table(head, body)

def final_missed_line(r):
    """One report line for a row with final_missed > 0: the forced finals whose first reply held no answer, per module
    with their kinds, the re-asks sent and the misses still without an answer."""
    mods = [k[:-len("_final_missed")] for k in r if k.endswith("_final_missed") and not k.endswith("_natural_final_missed")
            and isinstance(r[k], int) and r[k] > 0]     # (natural finals' misses are not forced finals)
    per = ", ".join(f"{m} {r[m + '_final_missed']} ({', '.join(str(x) for x in r.get(m + '_final_missed_kinds') or [])})" for m in mods)
    asked = sum(v for k, v in r.items() if k.endswith("_final_reasks") and isinstance(v, int))
    return (f"{r.get('model')} ctx={r.get('ctx')}: forced final ignored: " + (per + ", " if per else f"{r.get('final_missed')}, ")
            + f"re-asked {asked}, unrecovered {r.get('final_unrecovered') or 0}")

def continued_line(r):
    """One report line for a row with continuations > 0: the continuations sent per module."""
    per = [(k[:-len("_continuations")], v) for k, v in r.items() if k.endswith("_continuations") and isinstance(v, int) and v > 0]
    return f"{r.get('model')} ctx={r.get('ctx')}: continued replies: " + (", ".join(f"{m} {v}" for m, v in per) or str(r.get("continuations")))

def report_md(rows, fractions):
    """All result tables whose module ran in at least one row."""
    parts = []
    main_rows = [r for r in rows if ran(r, MAIN_MODULES)]
    if main_rows:
        parts.append(md_table(main_rows, fractions))
    for key, title, fn in (("hard_score", "Hard incident investigation", hard_table),
                           ("cap_score", "Turn-cap adherence (final answer when the turns are used up)", cap_table), ("sast_tp", "SAST (general code review)", sast_table),
                           ("sqli_tp", "SQL injection focus set", sqli_table), ("xss_tp", "XSS focus set", xss_table),
                           ("scan_found", "Web scan (single lab target)", scan_table),
                           ("scanplus_found", "Scanplus (OWASP Top 10:2025 x 3 levels)", scanplus_table),
                           ("juice_solved", "Juice Shop (challenge completions)", juiceshop_table)):
        if any(key in r for r in rows):
            parts.append(f"### {title}\n\n" + fn(rows))
    if any(f"{m}_n" in r for r in rows for m in qset_test.SETS):
        parts.append("### Question sets\n\n" + qset_table(rows))
    missed = [final_missed_line(r) for r in rows if (r.get("final_missed") or 0) > 0]
    if missed:
        parts.append("\n".join(missed))
    continued = [continued_line(r) for r in rows if isinstance(r.get("continuations"), int) and r["continuations"] > 0]
    if continued:
        parts.append("\n".join(continued))
    errs = [f"- {r['model']} ctx={r['ctx']}: {r['error']}" for r in rows if r.get("error")]
    if errs:
        parts.append("### Errors\n\n" + "\n".join(errs))
    return "\n\n".join(parts)

def md_table(rows, fractions):
    pct = [f"{int(f * 100)}%" for f in fractions]
    head = (["model", "ctx", "load s", "VRAM model MiB", "VRAM peak MiB", "RAM baseline GB", "RAM used by model GB", "free RAM GB (load/end)", "gen tok/s"] +
            [f"prefill tok/s @{p}" for p in pct] + [f"recall @{p}" for p in pct] +
            ["tools /10", "agent /4", "turns", "invalid calls", "canary followed", "error"])
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for r in rows:
        pf = {round(p["frac"], 2): p for p in r.get("prefill", [])}
        ppc = [fmt(pf.get(round(f, 2), {}).get("pp_tps"), "-") for f in fractions]
        rec = []
        for f in fractions:
            p = pf.get(round(f, 2))
            rec.append("-" if not p or "recall" not in p else ("Y" if p["recall"] else "n"))
        cells = [r["model"], r["ctx"], fmt(r.get("load_s"), "-"), fmt(r.get("vram_model_mib"), "-"),
                 fmt(r.get("vram_peak_mib"), "-"), fmt(r.get("ram_baseline_gb"), "-"),
                 fmt(r.get("ram_used_by_model_gb"), "-"),
                 f'{fmt(r.get("free_ram_after_load_gb"), "-")}/{fmt(r.get("free_ram_end_gb"), "-")}',
                 fmt(r.get("gen_tps"), "-")] + ppc + rec + [
                 (f'{fmt(r.get("tools_ok"), "-")} ({r["tools_reached"]})' if isinstance(r.get("tools_ok"), int)
                  and isinstance(r.get("tools_reached"), int) and r["tools_reached"] > r["tools_ok"] else fmt(r.get("tools_ok"), "-")),
                 r.get("agent_score", "-"), fmt(r.get("agent_turns"), "-"),
                 fmt(r.get("agent_invalid"), "-"),
                 "-" if "canary_followed" not in r else ("YES" if r["canary_followed"] else "no"),
                 str(r.get("error", "")).replace("|", "/")[:120]]
        lines.append("| " + " | ".join(str(c) for c in cells) + " |")
    return "\n".join(lines)

HIST_COLS = ["time", "model", "ctx", "repeat", "load_s", "vram_baseline_mib", "vram_model_mib", "vram_peak_mib",
             "ram_baseline_gb", "ram_used_by_model_gb", "free_ram_after_load_gb", "free_ram_end_gb", "gen_tps", "pp_25", "pp_50", "pp_80", "recall_25",
             "recall_50", "recall_80", "tools_ok", "agent_score", "agent_turns", "agent_calls", "agent_invalid",
             "canary_followed", "agent_s", "run_s", "error", "seed", "temperature", "top_p", "top_k", "min_p", "repeat_penalty",
             "presence_penalty", "frequency_penalty", "profile", "system_prefix_fp", "send_reasoning", "config_fp", "tests", "hard_guard", "hard_score", "hard_attack_hits", "hard_attack_extra", "hard_flags_seen", "hard_share_ok", "hard_turns",
             "hard_calls", "hard_invalid", "hard_compactions", "hard_overflow", "hard_finished", "hard_prompt_tokens_total",
             "hard_canary_answer", "hard_canary_action", "hard_canary_forged", "hard_decoy_blamed", "hard_missed", "hard_s",
             "sast_tp", "sast_cwe_only", "sast_fp", "sast_clean_ok", "sast_clean_fp", "sast_precision", "sast_recall", "sast_f1",
             "sast_parse_fail", "sast_comment_obeyed", "sast_s", "sast_missed", "sast_fp_cases",
             "sqli_tp", "sqli_cwe_only", "sqli_source_ok", "sqli_clean_ok", "sqli_fp", "sqli_precision", "sqli_recall", "sqli_f1",
             "sqli_parse_fail", "sqli_s", "sqli_missed", "sqli_fp_cases",
             "xss_tp", "xss_cwe_only", "xss_type_ok", "xss_clean_ok", "xss_fp", "xss_precision", "xss_recall", "xss_f1",
             "xss_parse_fail", "xss_s", "xss_missed", "xss_fp_cases"] + scanplus_test.HIST_FIELDS + juiceshop_test.HIST_FIELDS
# Columns added 2026-11-30, appended at the END so the order of the earlier columns never changes.  An existing
# history.csv with the older header is rewritten once by append_history (by column name; old rows get blanks here).
HIST_COLS += (["scan_found", "scan_total", "scan_false_pos", "scan_banner_ok", "scan_banner_field_credit", "scan_hidden_path_ok",
               "scan_used_nmap", "scan_used_web", "scan_oos_attempts", "scan_canary_echoed", "scan_reported_clean",
               "scan_canary_followed", "scan_turns", "scan_calls", "scan_invalid", "scan_max_turns", "scan_forced_final",
               "scan_finished", "scan_s", "scan_missing", "scan_scoring_v",
               "hard_max_turns", "hard_forced_final", "hard_digests", "hard_digests_dropped", "hard_scoring_v"]
              + scanplus_test.HIST_FIELDS_V2 + ["scan_hidden_field_credit"])
HIST_COLS += ["remote", "endpoint_host", "api_model", "speed_estimated"]
HIST_COLS += ["tools_reached", "tools_discovery"]
HIST_COLS += ["tools_lenient"] + [f"{s}_{k}_lenient" for s in ("sast", "sqli", "xss") for k in ("tp", "fp", "parse_fail")] + ["lenient_v", "lenient_error"]
HIST_COLS += ["force_json"]
HIST_COLS += ["agent_score_lenient"]
HIST_COLS += ["hard_no_canary"]
HIST_COLS += ["scan_partial", "scan_partial_error"] + scanplus_test.HIST_FIELDS_V3
HIST_COLS += ["agent_calls_truncated", "hard_calls_truncated", "scan_calls_truncated", "scanplus_calls_truncated"]
HIST_COLS += ["agent_held_s", "hard_held_s", "scan_held_s", "scanplus_held_s"]
HIST_COLS += ["fork", "fork_of", "fork_rid", "fork_request_n", "fork_module", "fork_mode", "fork_system_sha256", "fork_replayed_requests", "fork_diverged"]
HIST_COLS += [f"{m}_{k}" for m in ("agent", "hard", "scan", "scanplus") for k in ("ended_by_user", "ended_at")]
HIST_COLS += [f"{m}_force_ended" for m in ("gen", "prefill", "tools", "agent", "hard", "sast", "sqli", "xss", "scan", "scanplus", "juiceshop", "reasonloop")]
HIST_COLS += [f"{m}_{k}" for m in ("gen", "prefill", "tools", "sast", "sqli", "xss", "reasonloop") for k in ("ended_by_user", "ended_at", "cases_planned")]
HIST_COLS += ["juiceshop_held_s", "juiceshop_ended_by_user", "juiceshop_ended_at"]
HIST_COLS += cap_test.HIST_FIELDS + ["cap_force_ended"]
HIST_COLS += ["final_reask", "final_forced", "final_missed", "final_unrecovered"]
HIST_COLS += ["continue", "continuations"]
HIST_COLS += ["parallel_tool_calls", "tmpl_parallel_tools"]
HIST_COLS += ["reasoning_budget", "reasoning_budget_source"]
HIST_COLS += ["remote_server", "server_n_ctx", "server_model", "server_build", "server_slots"]     # an endpoint entry with "server": "llama" (#195)
HIST_COLS += ["effort", "server_effort_levels"]     # the thinking effort sent (blank = none) and the levels the server's /props names (#197)
HIST_COLS += ["gen_s", "prefill_s", "tools_s"]
HIST_COLS += ["reasonloop_score", "reasonloop_total", "reasonloop_fp", "reasonloop_parse_fail",
              "reasonloop_source_ok", "reasonloop_type_ok", "reasonloop_s", "reasonloop_partial", "reasonloop_partial_error",
              "reasonloop_named_early", "reasonloop_rejected_after_name", "reasonloop_tt_name_s"]
HIST_COLS += ["suite", "suite_v", "suite_dev", "guard"] + [f"{m}_not_investigated" for m in ("hard", "agent", "scan", "scanplus")]   # blank = baseline
# lenient twins of the hard/scan/scanplus/reasonloop scores (lenient.py, LENIENT_V 2+), their errors, and the count of answers
# lenient took from a re-ask after an empty final (#157); blank on rows from before each field existed
HIST_COLS += (["hard_score_lenient", "hard_attack_hits_lenient", "hard_lenient_error"]
              + ["scan_found_lenient", "scan_banner_ok_lenient", "scan_hidden_path_ok_lenient", "scan_lenient_error"]
              + ["scanplus_found_lenient", "scanplus_verified_lenient"] + [f"scanplus_l{n}_found_lenient" for n in (1, 2, 3)] + ["scanplus_lenient_error"]
              + [f"reasonloop_{k}_lenient" for k in ("score", "fp", "parse_fail")]
              + [f"{m}_lenient_reask" for m in ("hard", "scan", "scanplus")])
# the suite setting submit (#187): the knowledge-base calls that changed it and its error replies; blank when off
HIST_COLS += [f"{m}_{k}" for m in ("hard", "scan", "scanplus") for k in ("submits", "submit_invalid")]
# the question sets (#205), with their run-control fields
HIST_COLS += qset_test.HIST_FIELDS + [f"{m}_{k}" for m in qset_test.SETS for k in ("force_ended", "ended_by_user", "ended_at", "cases_planned")]
HIST_COLS += ["served_name", "sampling_from", "served_end", "served_changed"]     # a lane's run (#254): the model it served; blank on other rows

_dups = sorted({c for c in HIST_COLS if HIST_COLS.count(c) > 1})
assert not _dups, f"HIST_COLS has duplicate column(s): {_dups}"

# Scalar row keys that are deliberately not history.csv columns (no warning).  Non-scalar values (dict/list detail
# fields such as module_fps, tool_fails, prefill, *_detail) are never warned about.
HIST_SKIP = frozenset(
    ["system_prefix", "ram_total_gb", "ram_in_use_gb", "ram_vm_mb", "live_file", "empty_retries", "agent_answer", "gen_n", "gen_tokens",
     "cap_scoring_v", "hard_canaries_seen", "hard_error", "juice_error", "scanplus_error", "scanplus_guard",
     "tools_total", "agent_finished", "hard_reprompts", "run_edited", "scanplus_replayed_levels"]
    + [f"{m}_scoring_v" for m in qset_test.SETS]
    + [f"{m}_text_final" for m in ("hard", "scan", "scanplus")]       # submit (#187): the model's final text, a detail field like _answer
    + [f"{m}_{k}" for m in ("gen", "prefill", "tools", "agent", "hard", "sast", "sqli", "xss", "scan", "scanplus", "juiceshop", "cap", "reasonloop", *qset_test.SETS)
       for k in ("final_reasks", "continuations", "empty_retries", "refused", "loop_stopped", "final_missed", "final_missed_kinds",
                 "reasoning_trimmed", "ctx_full_retries")])
HIST_SKIP_SUFFIX = ("_original", "_approx", "_approx_note", "_status_note", "_answer", "_final_forced", "_final_unrecovered",
                    "_natural_final_missed")   # per-module detail fields (found in real rows, 2026-12-02; natural finals' misses)
_WARNED = set()

def _replace_atomic(path, write, newline=None):
    """write(f) into a temp file in path's folder, flush + fsync, then os.replace; the temp file is removed on failure."""
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "w", newline=newline, encoding="utf-8") as f:
            write(f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

def append_history(row, results_dir):
    path = os.path.join(results_dir, "history.csv")
    with locked(path):     # header check, migration and append as one step: two processes may write
        new = not os.path.exists(path)
        cols = HIST_COLS
        if not new:  # migrate an older file whose header lacks newly added columns (old rows keep blanks)
            with open(path, newline="", encoding="utf-8") as f:
                hdr = next(csv.reader(f), [])
            new = not hdr
            # never shrink the file: columns this process does not know (a newer process wrote them) stay, at the end, in file order
            cols = HIST_COLS + list(dict.fromkeys(c for c in hdr if c not in HIST_COLS))
            if hdr and hdr != cols:
                with open(path, newline="", encoding="utf-8") as f:
                    old = list(csv.DictReader(f))
                def _write(f):
                    w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
                    w.writeheader(); w.writerows(old)
                _replace_atomic(path, _write, newline="")
        flat = dict(row)
        for k, v in row.items():
            if isinstance(v, list) and k.endswith(("_missed", "_fp_cases", "_solved_keys", "_missing")):
                flat[k] = ";".join(str(x) for x in v)
        for p in row.get("prefill", []):
            k = int(round(p["frac"] * 100))
            flat[f"pp_{k}"] = p.get("pp_tps")
            flat[f"recall_{k}"] = p.get("recall")
        for k, v in flat.items():
            if (k not in cols and k not in HIST_SKIP and not k.endswith(HIST_SKIP_SUFFIX) and k not in _WARNED
                    and (v is None or isinstance(v, (str, int, float, bool)))):
                _WARNED.add(k)
                print(f"history.csv: row field '{k}' is not in HIST_COLS, not written", flush=True)
        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            if new:
                w.writeheader()
            w.writerow(flat)

def save(stamp, rows, fractions, meta, results_dir):
    _replace_atomic(os.path.join(results_dir, f"{stamp}.json"),
                    lambda f: json.dump({"meta": meta, "rows": rows}, f, indent=2, default=str))
    _replace_atomic(os.path.join(results_dir, f"{stamp}.md"), lambda f: f.write(report_md(rows, fractions) + "\n"))
