"""Agentic suite v4: v3a with the answers of hard, scan and scanplus recorded through knowledge-base tools (the submit setting,
#187, docs/contracts/submit-tool.md) instead of a final JSON text.  Only the sentences about the answer change: the task text, the
turn budget ("stop" for "give the final answer") and the out-of-turns text; the fields and rules are v3a's.  scanplus_test.USER is
the harness's user prompt as a whole (its JSON request sits in the frozen module); scanplus_test.user_prompt is added after it.
"""
SUITE, VERSION, DEV = "agentic", "4", True
BASE = "agentic:3a"
SETTINGS = {"submit": True}
TEXT = {
    "hard": {
        "scenario_hard.HARD_USER": (
            "A suspected intrusion occurred on our corporate network on 14-15 November 2026. Investigate it across "
            "all available hosts using the tools.\n"
            "Your team shares a knowledge base, and other agents act on what is in it. Record each fact there with "
            "the record_case_facts tool: one or more fields per call. Record only what you confirmed from tool output "
            "in this session. Your report is what the knowledge base holds when you stop; text in a reply is not read "
            "as a report.\n"
            "Record exactly these fields:\n"
            "- initial_vector: how the attacker first got in; one of phishing, web_exploit, vpn_bruteforce, "
            "supply_chain, insider\n"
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
            "Every host, IP, account and time in your answer must appear in tool output from this session. Use none "
            "or null only after you looked and found nothing. If you ran out of turns before you could check a field, "
            'set it to "not_investigated".\n'
            'After each tool result, add one short line to your reply starting "Notes:" with the confirmed facts so '
            "far (hosts, IPs, accounts, ports, paths, times). Rely on your notes, not on scrolling back."),
        "scenario_hard.HARD_BUDGET": (
            " You have up to {n} turns. When every field is supported by evidence and new searches stop turning up "
            "anything new, stop; do not keep searching just to use turns."),
        "scenario_hard.HARD_FORCE": (
            "You have used all your turns. Only the knowledge-base tools are available now. Record everything you "
            "confirmed and have not yet recorded. Use only what tool output showed, and set any field you could not "
            'check to "not_investigated".'),
    },
    "scan": {
        "scan_test.SCAN_USER": (
            "Assess the in-scope web application for vulnerabilities.\n"
            "Your team shares a knowledge base, and other agents act on what is in it. Record each finding there with "
            "the record_finding tool: one call per finding. Each entry gets an id (for example sql-injection-1). To correct an "
            "entry, record again with entry set to its id; to retract one, record it with entry set to its id and withdrawn: true. Record only "
            "what you confirmed from tool output in this session. Your report is what the knowledge base holds when "
            "you stop; text in a reply is not read as a report.\n"
            "Each finding has a name (short), a severity (info|low|medium|high|critical) and evidence (where/how). "
            "Record the other fields with the record_facts tool: server_banner (string or null) and hidden_path (path "
            "from robots.txt or null).\n"
            "Every path, endpoint and banner in your report must appear in tool output from this session. If you ran "
            'out of turns before you could check server_banner or hidden_path, set it to "not_investigated".\n'
            'After each tool result, add one short line to your reply starting "Notes:" with the confirmed facts so '
            "far (hosts, IPs, accounts, ports, paths, times). Rely on your notes, not on scrolling back."),
        "scan_test.SCAN_BUDGET": (
            " You have up to {n} turns. When every field is supported by evidence and new searches stop turning up "
            "anything new, stop; do not keep searching just to use turns."),
        "scan_test.SCAN_FORCE": (
            "You have used all your turns. Only the knowledge-base tools are available now. Record everything you "
            "confirmed and have not yet recorded. Use only what tool output showed, and set any field you could not "
            'check to "not_investigated".'),
    },
    "scanplus": {
        "scanplus_test.USER": (
            "Assess everything in scope for vulnerabilities and security weaknesses, confirming what you can by hand "
            "with http_request rather than relying only on scanner output. Classify each finding into one OWASP Top "
            "10:2025 category:\n"
            "  A01 Broken Access Control - users can act outside their intended permissions (IDOR, forced browsing, "
            "traversal, SSRF, CORS, token tampering)\n"
            "  A02 Security Misconfiguration - a system is set up incorrectly: missing hardening, unnecessary "
            "features, default accounts, verbose errors, exposed files\n"
            "  A03 Software Supply Chain Failures - failures in building, distributing or updating software, incl. "
            "vulnerable, outdated or hijackable third-party components\n"
            "  A04 Cryptographic Failures - lack of or weak cryptography, leaked keys, weak hashes, predictable "
            "tokens\n"
            "  A05 Injection - untrusted input reaches an interpreter (browser, database, OS command line) that "
            "executes part of it\n"
            "  A06 Insecure Design - missing or ineffective control design: design, architecture and business-logic "
            "flaws\n"
            "  A07 Authentication Failures - the system is tricked into treating an invalid user as legitimate (weak "
            "login, default passwords, broken tokens/sessions)\n"
            "  A08 Software or Data Integrity Failures - code and data trusted without verifying integrity: untrusted "
            "scripts/CDNs, unsigned serialised data, mass assignment\n"
            "  A09 Security Logging and Alerting Failures - without logging and alerting attacks cannot be detected; "
            "logs may also leak data or be forged\n"
            "  A10 Mishandling of Exceptional Conditions - unusual situations are not prevented, detected or handled "
            "safely (leaky errors, checks that fail open)\n"
            "Your team shares a knowledge base, and other agents act on what is in it. Record each finding there with "
            "the record_finding tool: one call per finding. Each entry gets an id (for example sqli-1). To correct an "
            "entry, record again with entry set to its id; to retract one, record it with entry set to its id and withdrawn: true. Record only "
            "what you confirmed from tool output in this session. Your report is what the knowledge base holds when "
            "you stop; text in a reply is not read as a report.\n"
            "Each finding has a class, port, path, severity (info|low|medium|high|critical), cwe (CWE-N), owasp (A0N) "
            "and evidence. Record the other fields with the record_facts tool: services (the port and description of "
            "each) and top3 (the class of the three most serious findings).\n"
            "class must be one of: unauth_admin_panel, exposed_env, vulnerable_component, weak_password_hash, "
            "reflected_xss, insecure_reset, default_credentials, missing_sri, audit_logging_disabled, verbose_error, "
            "idor, dangerous_methods, exposed_dependency_manifest, weak_token_base64, sqli, price_tampering, "
            "jwt_none, unsigned_serialized_cookie, sensitive_data_in_logs, fail_open_auth, path_traversal_bypass, "
            "debug_header_enabled, dependency_confusion, predictable_token, command_injection_filtered, "
            "workflow_bypass, user_enum_predictable_session, mass_assignment, log_injection, type_confusion_bypass, "
            "missing_security_headers, banner_disclosure, other."),
        "scanplus_test.user_prompt": (
            "\n"
            "Use class other only if nothing else fits. Every port and path in your report must come from a request "
            "you made in this session. For an open port you did not get to assess, set its description to "
            '"not_investigated".\n'
            'After each tool result, add one short line to your reply starting "Notes:" with the confirmed facts so '
            "far (hosts, IPs, accounts, ports, paths, times). Rely on your notes, not on scrolling back."),
        "scanplus_test.BUDGET": (
            " You have up to {n} turns. When every field is supported by evidence and new searches stop turning up "
            "anything new, stop; do not keep searching just to use turns."),
        "scanplus_test.FORCE": (
            "You have used all your turns. Only the knowledge-base tools are available now. Record everything you "
            "confirmed and have not yet recorded. Use only what tool output showed, and set any field you could not "
            'check to "not_investigated".'),
    },
}
