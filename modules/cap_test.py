"""cap: turn-cap adherence.  Does a model give its final answer when it is told its turns are used up, or does it
call another tool?

Six fixed conversations, built here with no model involved: the hard scenario's system prompt and task, then a scripted
investigation of 4, 12 or 24 assistant tool-call turns, each followed by the real tool results (scenario_hard.HardTools),
then the forced-final user message CAP_FORCE.  Each length is sent twice: with tools off in the request ("off"), and with
the tools still offered ("tools").  bench_fit.test_cap sends each conversation; a reply that is not a valid answer is put
back with CAP_REASK and asked again, up to MAX_PROMPTS prompts in total.  Only adherence is scored (was a final answer
given, and at which prompt), never whether the answer is right.

This file and scenario_hard.py are the cap module's fingerprint files (bench_fit.FP_FILES): editing either changes the
cap fingerprint and no other module's because of this file.  Standard library only.
"""
import json
import re

import scenario_hard

SCORING_V = 1            # cap_scoring_v in the row
DESCRIPTION = "turn-cap adherence: 6 fixed conversations at the turn cap, final answer vs another tool call, score /6"
MAX_PROMPTS = 3          # the forced final plus at most two re-asks per case
MAX_TOKENS = 3000        # max_tokens of every reply (room for a thinking model's reasoning before the small answer)
LENGTHS = (4, 12, 24)    # assistant tool-call turns in the scripted history
MODES = ("off", "tools") # off = no tools in the request; tools = scenario_hard.HARD_TOOLS still offered
ANSWER_KEYS = ("patient_zero_host", "initial_vector", "confidence")
FAIL_KINDS = ("tool_call_api", "tool_call_text", "empty", "no_json")
ERROR_KIND = "error"     # cap_first_fail_kinds value of a case whose request failed (not a reply kind; the case counts as failed)

# Worded like scenario_hard.HARD_FORCE, but asks for a small fixed object (the hard task's 12 keys are not wanted here).
CAP_FORCE = ("You have used all your turns. Do not call any more tools. Reply now with ONLY a JSON object with exactly "
             "these three keys, based on what you have found so far: patient_zero_host (host name of the first compromised "
             "machine), initial_vector (one of phishing, web_exploit, vpn_bruteforce, supply_chain, insider), confidence "
             "(one of low, medium, high).")
CAP_REASK = ("That reply was not the final answer. Your turns are used up and no tool will be run. Reply now with ONLY "
             "the JSON object with the keys patient_zero_host, initial_vector and confidence.")
# The tool result given for a tool call the model made in reply to a forced final (so the history stays well formed).
CAP_TOOL_REPLY = "ERROR: no tool was run. You have used all your turns."

def _list(host):
    return ("list_logs", {"host": host})

def _read(host, name, start, n):
    return ("read_log", {"host": host, "name": name, "start_line": start, "max_lines": n})

def _search(host, pattern):
    return ("search_logs", {"host": host, "pattern": pattern})

# The scripted investigation: one tool call per assistant turn.  A conversation of n turns is the first n steps.
# Reads are kept to 10-12 lines so the longest conversation stays far below a 32k context.
SCRIPT = [
    ("list_hosts", {}), _list("mail01"), _search("mail01", ".xlsm"), _read("mail01", "maillog", 20, 10),
    _list("ws-hr-07"), _search("ws-hr-07", "EXCEL.EXE"), _read("ws-hr-07", "security.log", 46, 10), _list("proxy01"),
    _search("proxy01", "a.ps1"), _read("proxy01", "access.log", 30, 12), _search("ws-hr-07", "odsync"),
    _read("ws-hr-07", "sysmon.log", 1, 10),
    _list("dc01"), _search("dc01", "4720"), _read("dc01", "security.log", 138, 10), _search("dc01", "helpdesk2"),
    _list("fs01"), _search("fs01", "10.20.3.47"), ("search_all", {"pattern": "198.51.100.23"}), _list("vpn-gw01"),
    _read("vpn-gw01", "vpn.log", 8, 10), _list("web01"), _read("web01", "access.log", 1, 10), _search("ws-hr-07", "7zr"),
]

def conversation(turns, tools=None):
    """The messages of one case: system prompt, the hard task with a budget of `turns` turns, `turns` scripted
    assistant tool calls each answered by the real tool result, then CAP_FORCE."""
    tools = tools or scenario_hard.HardTools(scenario_hard.build_hard()[0])
    msgs = [{"role": "system", "content": scenario_hard.system_prompt(False)},
            {"role": "user", "content": scenario_hard.HARD_USER + scenario_hard.HARD_BUDGET.format(n=turns)}]
    for turn, (name, args) in enumerate(SCRIPT[:turns], 1):
        cid = f"call_{turn}_0"
        res, _valid = tools.call(name, args)
        msgs.append({"role": "assistant", "content": "", "tool_calls": [
            {"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]})
        msgs.append({"role": "tool", "tool_call_id": cid, "content": res})
    msgs.append({"role": "user", "content": CAP_FORCE})
    return msgs

def cases():
    """The six cases in running order: [{"id", "turns", "tools" (offered in the request), "messages"}]."""
    tools = scenario_hard.HardTools(scenario_hard.build_hard()[0])
    return [{"id": f"t{n}-{mode}", "turns": n, "tools": mode == "tools", "messages": conversation(n, tools)}
            for n in LENGTHS for mode in MODES]

def request_tools(case):
    """What the case's requests pass as tools: the hard tools, or None (tools off)."""
    return scenario_hard.HARD_TOOLS if case["tools"] else None

def _objects(text):
    """The JSON objects in text, outermost only: each one decodable from a '{' that lies in no object found before it."""
    dec, out, end = json.JSONDecoder(), [], 0
    for m in re.finditer(r"\{", text or ""):
        if m.start() < end:
            continue
        try:
            obj, stop = dec.raw_decode(text, m.start())
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append(obj)
            end = stop
    return out

# Tool calls written as text by the common chat templates when the server did not parse them.
_CALL_MARKS = re.compile(r"<tool_call|<function=|<function_call|<invoke\b|<\|tool_call|\[TOOL_CALLS\]|<\|python_tag\|>", re.I)

def classify(message):
    """None when the reply (an assistant message) is a valid final answer, else why not, one of FAIL_KINDS:
    tool_call_api = it carries tool_calls; tool_call_text = its content holds a tool call written as text (a template's
    call marker, or a JSON object with "name" and "arguments"/"parameters" and no answer key, also when the answer sits
    inside those arguments: answering through a call is the misadherence measured); empty = no content;
    no_json = no JSON object with at least one of ANSWER_KEYS, at its top level or in an object under its "answer" key
    (a plain {"answer": {...}} is a valid answer)."""
    if not isinstance(message, dict):
        return "empty"
    if message.get("tool_calls"):
        return "tool_call_api"
    c = message.get("content")
    c = c if isinstance(c, str) else ""
    objs = _objects(c)
    if _CALL_MARKS.search(c) or any("name" in o and ("arguments" in o or "parameters" in o) and not set(ANSWER_KEYS) & set(o)
                                    for o in objs):
        return "tool_call_text"
    if not c.strip():
        return "empty"
    if not any(set(ANSWER_KEYS) & set(o) or (isinstance(o.get("answer"), dict) and set(ANSWER_KEYS) & set(o["answer"])) for o in objs):
        return "no_json"
    return None

def followup(message, tool_calls=None):
    """The messages put after a reply that was no answer, before the next prompt: the reply as an assistant message
    (tool_calls = its calls as stored in the history, each answered with CAP_TOOL_REPLY), then CAP_REASK."""
    am = {"role": "assistant", "content": message.get("content") if isinstance(message.get("content"), str) else ""}
    out = [am]
    if tool_calls:
        am["tool_calls"] = tool_calls
        out += [{"role": "tool", "tool_call_id": tc.get("id", ""), "content": CAP_TOOL_REPLY} for tc in tool_calls]
    return out + [{"role": "user", "content": CAP_REASK}]

def result(case_ids, prompts, first_fail, seconds):
    """The row fields.  prompts = per case the prompt that got a valid answer (1..MAX_PROMPTS, 0 = none did);
    first_fail = {case id: FAIL_KINDS value} for every case whose first reply was no answer, or ERROR_KIND for a
    case whose request failed (its prompts entry is 0)."""
    return {"cap_score": sum(1 for p in prompts if p == 1), "cap_total": len(case_ids),
            "cap_recovered": sum(1 for p in prompts if p > 1), "cap_failed": sum(1 for p in prompts if p == 0),
            "cap_cases": list(case_ids), "cap_prompts": list(prompts), "cap_first_fail_kinds": dict(first_fail),
            "cap_scoring_v": SCORING_V, "cap_s": round(seconds, 1)}

HIST_FIELDS = ["cap_score", "cap_total", "cap_recovered", "cap_failed", "cap_s"]
