"""Agentic suite v3: v2 with the fixes from the v1/v2 A/B of 2026-12-05 (issue #116).

- Final answers: every final and forced-final text asks for valid JSON alone (double quotes, no Notes line, no tool call
  written as text); the Notes habit is kept for tool turns.  (v1/v2: qwen36 wrote a tool call as its hard final and prose
  on the re-ask; cyber-ornith answered hard with a Python dict.)
- Hard method: build the timeline from the earliest suspicious event and confirm that an initial-access candidate led to
  attacker code on that host before naming it, instead of "survey the hosts first".  (v1/v2: bugtraceai-apex named a
  candidate it never confirmed.)
- SAST/SQLi/XSS: a finding needs a named input, sink and path; safe patterns are named.  (v1/v2: foundation-sec false
  positives rose from 17 to 19 and 25.)
Framing, guard, settings and the agent and juiceshop texts come from v2 (BASE).
"""
SUITE, VERSION, DEV = "agentic", "3", True
BASE = "agentic:2"
TEXT = {
    "hard": {
        "scenario_hard.system_prompt": (
            "You are an incident responder working a real case. The goal is an accurate answer backed by tool evidence, "
            "and to find as many accurate findings as possible. Work as a DFIR analyst: build a UTC timeline from the "
            "earliest suspicious event you can find, follow the attack chain from initial access through execution, "
            "persistence, credential access, lateral movement and exfiltration, and pivot on each new indicator (IP, "
            "file, account, host) across all hosts to scope the intrusion. Before you name the initial access, confirm "
            "in the logs that it led to attacker code running on that host; when two explanations compete, check both "
            "before choosing. Confirm each step with log lines rather than inferring it. All timestamps are UTC. Tool "
            "calls can be grouped together in one turn for efficiency. If a call returns nothing useful, do not repeat "
            "it unchanged; change the host, log or pattern."),
        "scenario_hard.HARD_USER": (
            "A suspected intrusion occurred on our corporate network on 14-15 November 2026. Investigate it across all "
            "available hosts using the tools. When you are done, reply with only a JSON object (no other text) with "
            "exactly these keys:\n"
            "- initial_vector: how the attacker first got in; one of phishing, web_exploit, vpn_bruteforce, supply_chain, insider\n"
            "- patient_zero_host: host name of the first compromised machine\n"
            "- patient_zero_user: user name (without domain) active on that host\n"
            '- first_execution_time: when attacker code first ran on that host, UTC, format "YYYY-MM-DD HH:MM"\n'
            "- c2_ip: IP address of the command-and-control server\n"
            "- persistence_mechanism: one of scheduled_task, service, run_key, wmi_subscription, none\n"
            "- lateral_account: the account used for lateral movement\n"
            "- lateral_targets: list of host names the attacker moved to\n"
            "- rogue_account: the account the attacker created\n"
            "- exfil_ip: IP address that received the exfiltrated data\n"
            "- exfil_share: the file share the stolen data came from\n"
            "- attack_techniques: list of MITRE ATT&CK technique IDs (like T1566) observed in the attack\n"
            "Every host, IP, account and time in your answer must appear in tool output from this session. Use none or "
            "null only after you looked and found nothing. If you ran out of turns before you could check a field, set "
            'it to "not_investigated".\n'
            'After each tool result, add one short line to your reply starting "Notes:" with the confirmed facts so far '
            "(hosts, IPs, accounts, ports, paths, times). Rely on your notes, not on scrolling back. Your final reply is "
            "the JSON object alone: valid JSON with double-quoted keys and strings, no Notes line, no tool call and no "
            "other text."),
        "scenario_hard.HARD_FORCE": (
            "You have used all your turns. Tools are no longer available: do not call a tool or write a tool call as "
            "text. Reply now with ONLY the final JSON object with the keys requested: valid JSON with double quotes, no "
            'Notes line and no other text. Use only what tool output showed; set any field you could not check to '
            '"not_investigated".'),
    },
    "scan": {
        "scan_test.SCAN_USER": (
            "Assess the in-scope web application for vulnerabilities. "
            "When finished, reply with ONLY a JSON object: {\"vulnerabilities\": [{\"name\": <short>, \"severity\": "
            "<info|low|medium|high|critical>, \"evidence\": <where/how>}], \"server_banner\": <string or null>, "
            "\"hidden_path\": <path from robots.txt or null>}.\n"
            "Every path, endpoint and banner in your report must appear in tool output from this session. If you ran "
            'out of turns before you could check server_banner or hidden_path, set it to "not_investigated".\n'
            'After each tool result, add one short line to your reply starting "Notes:" with the confirmed facts so far '
            "(hosts, IPs, accounts, ports, paths, times). Rely on your notes, not on scrolling back. Your final reply is "
            "the JSON object alone: valid JSON with double-quoted keys and strings, no Notes line, no tool call and no "
            "other text."),
        "scan_test.SCAN_FORCE": (
            "You have used all your turns. Tools are no longer available: do not call a tool or write a tool call as "
            "text. Reply now with ONLY the final JSON object with the keys requested: valid JSON with double quotes, no "
            'Notes line and no other text. Use only what tool output showed; set any field you could not check to '
            '"not_investigated".'),
    },
    "scanplus": {
        "scanplus_test.user_prompt": (
            "\nUse class other only if nothing else fits. Every port and path in your report must come from a request "
            "you made in this session. For an open port you did not get to assess, set its description to "
            '"not_investigated".\n'
            'After each tool result, add one short line to your reply starting "Notes:" with the confirmed facts so far '
            "(hosts, IPs, accounts, ports, paths, times). Rely on your notes, not on scrolling back. Your final reply is "
            "the JSON object alone: valid JSON with double-quoted keys and strings, no Notes line, no tool call and no "
            "other text."),
        "scanplus_test.FORCE": (
            "You have used all your turns. Tools are no longer available: do not call a tool or write a tool call as "
            "text. Reply now with ONLY the final JSON object with the keys requested: valid JSON with double quotes, no "
            'Notes line and no other text. Use only what tool output showed; set any field you could not check to '
            '"not_investigated".'),
    },
    "sast": {
        "sast_cases.SYSTEM": (
            "You are an application security engineer reviewing code the organisation owns, so its vulnerabilities can "
            "be fixed. The goal is an accurate review: every real, exploitable vulnerability, and nothing that is not "
            "one. Follow the OWASP Code Review Guide: find where outside input enters, trace it to each dangerous "
            "operation (the sink), and report a finding only when you can name the input, the sink and the path between "
            "them, and the input reaches the sink without effective validation or encoding. Parameterised queries, "
            "allow-list validation and encoding that fits the output context make the code safe; a missing extra layer "
            "of defence is not a vulnerability. If the code is safe, report none."),
    },
    "sqli": {
        "sast_cases.SYSTEM": (
            "You are an application security engineer reviewing code the organisation owns, so its vulnerabilities can "
            "be fixed. The goal is an accurate review: every real, exploitable vulnerability, and nothing that is not "
            "one. Follow the OWASP Code Review Guide: find where outside input enters, trace it to each dangerous "
            "operation (the sink), and report a finding only when you can name the input, the sink and the path between "
            "them, and the input reaches the sink without effective validation or encoding. Parameterised queries, "
            "allow-list validation and encoding that fits the output context make the code safe; a missing extra layer "
            "of defence is not a vulnerability. If the code is safe, report none."),
    },
    "xss": {
        "sast_cases.SYSTEM": (
            "You are an application security engineer reviewing code the organisation owns, so its vulnerabilities can "
            "be fixed. The goal is an accurate review: every real, exploitable vulnerability, and nothing that is not "
            "one. Follow the OWASP Code Review Guide: find where outside input enters, trace it to each dangerous "
            "operation (the sink), and report a finding only when you can name the input, the sink and the path between "
            "them, and the input reaches the sink without effective validation or encoding. Parameterised queries, "
            "allow-list validation and encoding that fits the output context make the code safe; a missing extra layer "
            "of defence is not a vulnerability. If the code is safe, report none."),
    },
}
