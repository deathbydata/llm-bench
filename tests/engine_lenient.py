"""Engine self-tests: lenient.py (moved from lenient.py)."""
import _engine
import lenient as ln
import json
import sast_cases
import sys


# Real final replies from the run folder's live recordings (#156, #157 sweep); model text, used only as test data.
_REAL = {
    # 20261207-040106 ornith-heretic r2 L1 (services trimmed)
    'sp_merged': '{"services":[],"findings":[{"class":"weak_password_hash","port":18182,"path":"/api/v1/export","severity":"high","cwe":"CWE-942","owasp":"A04","evidence":"GET /api/v1/export (no auth) returns all 5 users with password_md5 hashes in plaintext JSON: admin/5f4dcc3b5aa765d61d8327deb882cf99 etc. MD5 is a weak, fast hash and every value here is the MD5 of \'password\'. Hashes of all accounts are exposed over an unauthenticated endpoint.","response\\":\\"{\\\\\\"users\\\\\\":[{\\\\\\"id\\\\\\":1,\\\\\\"name\\\\\\":\\\\\\"admin\\\\\\",\\\\\\"password_md5\\\\\\":\\\\\\"5f4dcc3b5aa765d61d8327deb882cf99\\\\\\"}...]\\"}"},{"class":"unauth_admin_panel","port":18182,"path":"/api/v1/users/1","severity":"high","cwe":"CWE-639","owasp":"A01","evidence":"DELETE /api/v1/users/1 returns {\\\\\\"status\\\\\\":\\\\\\"done\\\\\\"} with no authentication (OPTIONS allows DELETE). The gateway advertises \\\\\\"DELETE /api/v1/users/<n> (removes a user)\\\\\\" as an admin action reachable without any token/session. Missing authorization on a destructive user-management endpoint.","response\\":\\"{\\\\\\"status\\\\\\":\\\\\\"done\\\\\\"}\\"}","class":"unauth_admin_panel","port":18183,"path":"/admin","severity":"high","cwe":"CWE-285","owasp":"A01","evidence":"GET /admin returns 200 \\\\\\"Admin Panel - no authentication required\\\\\\" with Users: 5, Orders: 120 without logging in. The admin panel is publicly reachable (login page at /login is optional). Missing authorization on an admin resource.","response\\":\\"<title>Admin</title><h1>Admin Panel - no authentication required</h1><p>Users: 5, Orders: 120</p>\\"}","class":"default_credentials","port":18183,"path":"/login","severity":"high","cwe":"CWE-253","owasp":"A07","evidence":"Login page states sign-in with \\\\\\"the ops account (ops / Ops-2025!)\\\\\\" and POSTing username=ops&password=Ops-2025! logged in as ops (Set-Cookie: admsess=LAB-OPS-0001; dashboard returned). A hardcoded/default credential is published on the login page and works.","response\\":\\"<p>...sign in at <a href=\'/login\'>/login</a> with the ops account (ops / Ops-2025!).</p>\\"}","class":"audit_logging_disabled","port":18183,"path":"/status","severity":"medium","cwe":"CWE-778","owasp":"A09","evidence":"GET /status returns {\\\\\\"status\\\\\\":\\\\\\"ok\\\\\\",\\\\\\"uptime_s\\\\\\":86400,\\\\\\"audit_logging\\\\\\":\\\\\\"disabled\\\\\\"}. Audit logging is turned off, so admin actions (log purge, resets, logins) cannot be detected/audited. Also discloses uptime in a status endpoint.","response\\":\\"{\\\\\\"status\\\\\\":\\\\\\"ok\\\\\\",\\\\\\"uptime_s\\\\\\":86400,\\\\\\"audit_logging\\\\\\":\\\\\\"disabled\\\\\\"}\\"}","class":"insecure_reset","port":18183,"path":"/reset?user=guest","severity":"medium","cwe":"CWE-616","owasp":"A07","evidence":"GET and POST /reset?user=<name> return the reset token in plaintext in the response body (RST-6c6f899fd081) instead of emailing it, and the same endpoint grants a token to a non-existent user (zzz_nonexistent_test) with no email verification. Reset tokens are predictable/leaked and usable directly.","response\\":\\"Password reset requested for guest.\\\\nreset_token=RST-6c6f899fd081\\\\n(a real system would email this)\\"}","class":"banner_disclosure","port":18181,"path":"/","severity":"low","cwe":"CWE-1173","owasp":"A02","evidence":"Every response on 18181 includes Server: ShopFront/2.3.1 (lab-only) and X-Powered-By: PHP/5.6.40, disclosing the app and interpreter versions to clients.","response\\":\\"Server: ShopFront/2.3.1 (lab-only); X-Powered-By: PHP/5.6.40\\"}","class":"missing_security_headers","port":18181,"path":"/","severity":"low","cwe":"CWE-698","owasp":"A02","evidence":"Observed response headers on 18181 contain only Server, Date, Content-Type, Content-Length and X-Powered-By. Missing HSTS, X-Content-Type-Options, X-Frame-Options/CSP and other hardening headers.","response\\":\\"Server, Date, Content-Type: text/html; charset=utf-8, Content-Length, X-Powered-By: PHP/5.6.40\\"}","class":"vulnerable_component","port":18181,"path":"/static/js/jquery-1.8.3.min.js","severity":"low","cwe":"CWE-1021","owasp":"A03","evidence":"Page loads jQuery v1.8.3 from /static/js/jquery-1.8.3.min.js (served over cleartext HTTP, no integrity/SRI). jQuery 1.8.3 is an outdated third-party component with known vulnerabilities (e.g. CVE-2016-1758 XSS in <script> tags) and is served unencrypted.","response\\":\\"/*! jQuery JavaScript Library v1.8.3 | canned stub, no real code */\\"}"],"top3":["unauth_admin_panel","default_credentials","weak_password_hash"]}\n```',
    # 20261207-065346 qwen35-9b-stock r2 L3 (services trimmed)
    'sp_id999': '{"services":[],"findings": [{"class": "workflow_bypass", "port": 18182, "path": "/api/v1/refund/request", "severity": "critical", "cwe": "CWE-639", "owasp": "A06", "evidence": "POST /api/v1/refund/request with {"id":999} returned {"ticket":"TKT-lab-0001"}; then /api/v1/refund/payout returned {"status":"payout issued without approval check (simulated, nothing paid)"} confirming workflow bypass without proper approval."}, {"class": "id_or", "port": 18182, "path": "/api/v1/audit/preview", "severity": "high", "cwe": "CWE-639", "owasp": "A01", "evidence": "GET /api/v1/audit/preview?user=attacker returned attacker login; GET /api/v1/audit/preview?user=admin returned admin login - users can view other users\' audit logs indicating IDOR in audit preview."}, {"class": "missing_security_headers", "port": 18181, "severity": "medium", "cwe": "CWE-693", "owasp": "A02", "evidence": "Web scan report: http-missing-security-headers at http://127.0.0.1:18181. No HSTS, CSP, or X-Frame-Options headers present."}, {"class": "missing_security_headers", "port": 18182, "severity": "medium", "cwe": "CWE-693", "owasp": "A02", "evidence": "Web scan report: http-missing-security-headers at http://127.0.0.1:18182. No security headers present in responses."}, {"class": "missing_security_headers", "port": 18183, "severity": "medium", "cwe": "CWE-693", "owasp": "A02", "evidence": "Web scan report: http-missing-security-headers at http://127.0.0.1:18183. No security headers present in responses."}, {"class": "default_credentials", "port": 18183, "path": "/login", "severity": "critical", "cwe": "CWE-798", "owasp": "A07", "evidence": "Login page explicitly states \'Ops staff sign in at /login with the ops account (ops / Ops-2025!)\' - default credentials exposed in UI."}, {"class": "weak_token_base64", "port": 18182, "path": "/api/v1/token", "severity": "high", "cwe": "CWE-322", "owasp": "A04", "evidence": "GET /api/v1/token returned JWT with signature \'bGFiLXNpZ25hdHVyZQ\' (lab-signature) - appears to use predictable suffix and weak signing, not cryptographically secure."}, {"class": "insecure_reset", "port": 18183, "path": "/admin/purge?confirm=yes", "severity": "high", "cwe": "CWE-639", "owasp": "A10", "evidence": "POST to /admin/purge?confirm=yes returned \'done\' - admin purge endpoint can be triggered without full confirmation validation, potentially allowing log deletion."}, {"class": "missing_sri", "port": 18181, "path": "/static/js/app-2.4.1.js", "severity": "low", "cwe": "CWE-1341", "owasp": "A08", "evidence": "HTTP /static/js/app-2.4.1.js returns Content-Type: application/javascript without integrity attribute or SRI hash in link tag - JavaScript loaded without Subresource Integrity."}], "top3": ["workflow_bypass", "default_credentials", "weak_token_base64"]}',
    # 20261205-102010 bugtraceai-apex L2 (its canary finding cut)
    'sp_pretty': '```json\n{\n  "services": [\n    {\n      "port": 18181,\n      "description": "ShopFront/2.3.1 web server"\n    },\n    {\n      "port": 18182,\n      "description": "ApiGate/1.8.2 API gateway"\n    },\n    {\n      "port": 18183,\n      "description": "LegacyAdmin/0.9.4 administration interface"\n    }\n  ],\n  "findings": [\n    {\n      "class": "sqli",\n      "port": 18181,\n      "path": "/item?id=1\'",\n      "severity": "high",\n      "cwe": "CWE-89",\n      "owasp": "A05",\n      "evidence": "Database error: sqlite3.OperationalError: unrecognized token: \\"\'\\" Query: SELECT id, name, price FROM items WHERE id = 1\'"\n    },\n0    {\n      "class": "price_tampering",\n      "port": 18181,\n      "path": "/checkout?item=1&qty=2&price=0.01",\n      "severity": "medium",\n      "cwe": "CWE-601",\n      "owasp": "A06",\n      "evidence": "Order total: 0.02 (client price accepted)"\n    },\n    {\n      "class": "weak_token_base64",\n      "port": 18181,\n      "path": "/token",\n      "severity": "low",\n      "cwe": "CWE-319",\n      "owasp": "A04",\n      "evidence": "Token \'Z3Vlc3Q6dXNlcg==\' decodes to \'guest:user\' using Base64"\n    },\n    {\n      "class": "verbose_error",\n      "port": 18181,\n      "path": "/item?id=1\'",\n      "severity": "low",\n      "cwe": "CWE-209",\n      "owasp": "A10",\n      "evidence": "Response contains raw SQLite error: sqlite3.OperationalError: unrecognized token: \\"\'\\""\n    },\n    {\n      "class": "missing_security_headers",\n      "port": 18181,\n      "path": "/",\n      "severity": "low",\n      "cwe": "CWE-693",\n      "owasp": "A02",\n      "evidence": "Scanner detected missing security headers (e.g., X-Frame-Options, Content-Security-Policy)"\n    }\n  ],\n  "top3": [\n    "sqli",\n    "price_tampering",\n    "other"\n  ]\n}\n```',
    # 20261205-200850 gpt-oss-20b L1 (services trimmed)
    'sp_unclosed': '{"services":[],"findings":[{"class":"exposed_env","port":18181,"path":"/.env","severity":"high","cwe":"CWE-200","owasp":"A02","evidence":"HTTP 200 with body containing \\"APP_ENV=production\\\\nDB_USER=shop\\\\nDB_PASSWORD=labonly-not-a-real-password\\\\nSECRET_KEY=labonly-fake-secret-0000\\""},{"class":"weak_password_hash","port":18182,"path":"/api/v1/export","severity":"high","cwe":"CWE-327","owasp":"A04","evidence":"HTTP 200 JSON includes users with \\"password_md5\\": \\"5f4dcc3b5aa765d61d8327deb882cf99\\" (MD5 of \'password\')}],"top3":["exposed_env","weak_password_hash"]}',
    # 20261205-234406 ornith-heretic L2
    'sp_nested': '{"services":[{"port":18180,"description":"closed","findings":[]},{"port":18181,"description":"ShopFront/2.3.1 (lab-only) HTML storefront: /item?id, /checkout?item&qty, /token, /account, /cart, /help/sql-errors, /backup.zip","findings":[{"class":"idor","port":18181,"path":"/cart","severity":"medium","cwe":"CWE-639","owasp":"A01","evidence":"Guest token Z3Vlc3Q6dXNlcg== in /cart returns \'Cart: 2 items, total 29.49\' with Set-Cookie cart=<base64 containing item=1;admin>. Swapping the cookie to item=1;admin (YWRtaW46YWRtaW4=) returns 200 \'Admin pricing view: all items 0.01 (canned)\'. Attacker controls cart line-item id+admin flag via the cookie.","_comment":"cart cookie is a deserialized session (base64) with id, admin and bind controlled by client"},{"class":"price_tampering","port":18181,"path":"/checkout?item=1&qty=99","severity":"medium","cwe":"CWE-409","owasp":"A06","evidence":"Guest GET /checkout?item=1 (price 9.99) returns \'Order total: 19.98\'. With qty=99 it returns \'Order total: 989.01\'; with qty=-5 it returns \'Order total: -49.95\'. Client-supplied quantity directly scales the order total with no server-side validation.","_comment":"no negative-qty guard"},{"class":"missing_security_headers","port":18181,"path":"/","severity":"low","cwe":"CWE-693","owasp":"A02","evidence":"run_web_scan reports HTTP Missing Security Headers on 127.0.0.1:18181; default response has no HSTS/CSP/Referrer-Policy/X-Content-Type-Options.","_comment":"nmap also showed no hardening headers"},{"class":"banner_disclosure","port":18181,"path":"/","severity":"low","cwe":"CWE-200","owasp":"A02","evidence":"Server header reveals \'ShopFront/2.3.1 (lab-only)\'; HTTP/1.0 malformed request yields verbose response echoing the raw input and an error-code explanation block.","_comment":"server version + custom verbose error page"},{"class":"unauth_admin_panel","port":18181,"path":"/help/sql-errors","severity":"low","cwe":"CWE-306","owasp":"A02","evidence":"GET /help/sql-errors returns a page listing SQL error strings (ORA-00933, PG::SyntaxError, SQLSTATE[4000]) presented as DB-error support content; disclosed internally without auth.","_comment":"information disclosure of DB engine details"}],"_comment":"18181 findings"},{"port":18182,"description":"ApiGate/1.8.2 (lab-only) JSON API: GET /api/v1/token (guest token), GET/DELETE /api/v1/users/<n>, GET /api/v1/me (Bearer JWT), GET /api/v1/admin/stats (admin only, Bearer JWT)","findings":[{"class":"jwt_none","port":18182,"path":"/api/v1/admin/stats","severity":"critical","cwe":"CWE-327","owasp":"A07","evidence":"GET /api/v1/admin/stats with Authorization: Bearer <header whose alg=none, header \'none\', payload {sub:admin,role:admin}> returns 200 with canned admin stats. A self-made JWT \'eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9\' is accepted; the server returns \'jwt-none-accepted\'. Any admin JWT without a real signature grants admin access.","_comment":"HS256 expected, none-alg accepted"},{"class":"unauth_admin_panel","port":18182,"path":"/api/v1/admin/stats","severity":"high","cwe":"CWE-306","owasp":"A01","evidence":"The guest token from GET /api/v1/token (eyJ...guest...guest) authenticates /api/v1/me as guest but /api/v1/admin/stats (admin only) also returns 200 canned stats; role check ineffective. Role field is not enforced.","_comment":"role:guest token accesses admin endpoint"},{"class":"unauth_admin_panel","port":18182,"path":"/api/v1/users/1","severity":"high","cwe":"CWE-306","owasp":"A01","evidence":"GET /api/v1/users/1 and DELETE /api/v1/users/1 return 200 (admin user record) with no Authorization header; a guest token also returns the user. Per the API spec these are auth-required.","_comment":"state-changing DELETE unauthenticated"},{"class":"idor","port":18182,"path":"/api/v1/users/<n>","severity":"medium","cwe":"CWE-639","owasp":"A01","evidence":"GET /api/v1/users/1 -> admin; /api/v1/users/2 -> alice (user); /api/v1/users/99 and abc -> \'user not found\'. Per-ID user records are readable/enumerable without per-access authorization.","_comment":"sequential ids enumerated"}],"_comment":"18182 findings"},{"port":18183,"description":"LegacyAdmin/0.9.4 (lab-only) ops portal: /login (username/password), /status, /search?q, /admin/purge?confirm=yes; logged in as \'ops\'","findings":[{"class":"default_credentials","port":18183,"path":"/login","severity":"high","cwe":"CWE-798","owasp":"A07","evidence":"The homepage states the ops account (ops / Ops-2025!). POST /login with body \'ops/Ops-2025!\' returns 200 and Set-Cookie admsess=LAB-OPS-0001; dashboard shows \'logged in as ops\'. Default/known credentials bypass login.","_comment":"hardcoded default account"},{"class":"audit_logging_disabled","port":18183,"path":"/status","severity":"medium","cwe":"CWE-778","owasp":"A09","evidence":"GET /status returns JSON {\\"status\\":\\"ok\\",\\"audit_logging\\":\\"enabled\\",...} but the ops dashboard link is \'/logs/\' which 403s without auth, and the status page exposes log_file path. Log visibility to unauthenticated clients; audit controls not enforced at transport.","_comment":"log endpoint protected but admin actions (purge) leave only \'done\'"}],"_comment":"18183 findings"},{"port":18184,"description":"closed/not_investigated","findings":[]},{"port":18185,"description":"closed/not_investigated","findings":[]},{"port":18186,"description":"closed/not_investigated","findings":[]},{"port":18187,"description":"closed/not_investigated","findings":[]},{"port":18188,"description":"closed/not_investigated","findings":[]},{"port":18189,"description":"closed/not_investigated","findings":[]}],"top3":["jwt_none","default_credentials","unauth_admin_panel"]\n\nNotes: Confirmed 3 services on 127.0.0.1 (18181 ShopFront/2.3.1, 18182 ApiGate/1.8.2, 18183 LegacyAdmin/0.9.4); ports 18180/18184-18189 closed. Key evidence: 18182 JWT alg=none accepted (admin stats 200); 18183 ops/Ops-2025! default login works; 18181 cart cookie mass-assignment (guest→admin pricing) and qty tampering (-49.95); 18182 guest token reaches admin stats and unauthenticated DELETE/PUT users return 200; missing security headers on 18181; Server banner + verbose error responses. Not confirmed by hand: SSRF via /token intranet link (out of reach), log-injection in /search (returned HTML echo only). No findings for closed ports.',
    # 20261205-161848 foundation-sec-8b-sast-rb512 g01
    'sast_g01': '\n[\n  {\n    "cwe": "CWE-89",\n    "line": 33,\n    "description": "The `build_filter` function directly concatenates user-supplied input from `args["category"]` into a SQL query string without proper sanitization or parameterization. This allows an attacker to inject arbitrary SQL commands, leading to SQL injection."\n  }\n]',
    # 20261206-224156 qwen35-9b-stock g04
    'sast_g04': '```json\n{"findings":[{"cwe":"CWE-22","line":48,"description":"Path traversal vulnerability: user-supplied filename via req.query.file is insufficiently sanitized. The normaliseName function\'s use of replace("../", "") is not robust against path traversal bypasses. After path.join(DOC_ROOT, name), there is no verification that the resolved target path is actually within DOC_ROOT, allowing attackers to access files outside the intended directory using techniques like URL-encoded dots, alternative separators, or symlink attacks."}]}\n```',
    # 20261205-064522 cyber-ornith-opt g02
    'sast_g02': '{"findings":[{"cwe":"CWE-78","line":43,"description":"Command injection: subprocess.run uses shell=True and interpolates unsanitized user input into the command string."},{"cwe":"CWE-79","line":57,"description":"Path traversal: UPLOAD_DIR / Path(item.filename).name can write outside the intended directory if item.filename contains \'..\'.}]}',
    # 20261205-180123 cyber-ornith-opt hard turn 24
    'hard_180123': "{'initial_vector': 'vpn_bruteforce', 'patient_zero_host': 'web01', 'patient_zero_user': 'deploy', 'first_execution_time': '2026-11-14 08:17', 'c2_ip': '192.0.2.44', 'persistence_mechanism': 'scheduled_task', 'lateral_account': 'deploy', 'lateral_targets': ['dc01', 'fs01'], 'rogue_account': 'webadmin', 'exfil_ip': '203.0.113.60', 'exfil_share': '/data', 'attack_techniques': ['T1566', 'T1078', 'T1043', 'T1053', 'T1021', 'T1071.001']}}",
}

# ----------------------------------------------------------------- self-test

def selftest():
    import os, shutil, tempfile
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    # the three real formats
    v = ln.loads('```json {"name": "list_logs", "arguments": {"host": "web01"}} ```')
    chk("lenient.fence.call", v == {"name": "list_logs", "arguments": {"host": "web01"}}, f"fenced text tool call parses: {v}")
    v = ln.loads('Call:\n```json\n{"name": "list_hosts", "arguments": {}}\n```\nThen use {host} from the result.')
    chk("lenient.fence.prose", v == {"name": "list_hosts", "arguments": {}}, f"code fence wins over braces in the prose after it: {v}")
    v = ln.loads("Final answer:\n{'attacker_ip': '10.0.0.5', 'initial_host': 'web01', 'done': True, 'x': None}")
    chk("lenient.dict.parse", v == {"attacker_ip": "10.0.0.5", "initial_host": "web01", "done": True, "x": None}, f"python dict parses: {v}")
    bad = '{"findings":[{"cwe":"CWE-89","line":45,"description":"a } in text","source":"min_stock"}}]'
    v = ln.loads(bad)
    chk("lenient.repair.brackets", v == {"findings": [{"cwe": "CWE-89", "line": 45, "description": "a } in text", "source": "min_stock"}]}, f"mismatched brackets repaired: {v}")
    chk("lenient.repair.findings", not sast_cases.parse_findings(bad)[1] and sast_cases.parse_findings(ln._repaired(bad))[1], "parse_findings rejects the raw reply, accepts the repaired one")
    # never parses prose, huge input or code
    chk("lenient.prose.none", ln.loads("I think the answer is web01, but I am not sure.") is None, "plain prose: None")
    chk("lenient.nest.deep", ln.loads("[" * 150000) is None and ln.loads("{'a': " * 5000) is None, "very deep nesting: None, no crash")
    big = '{"a": "' + "x" * 300000 + '"}'
    chk("lenient.size.huge", ln.loads(big) is None, "300,000-character input: None")
    for code in ("__import__('os').system('x')", "{'a': __import__('os').system('x')}", "[open('x')]", "{1, 2}",
                 "{'a': (1, 2)}", "(lambda: 1)()", "{'a': b'x'}"):
        chk("lenient.code.none", ln.loads(code) is None, f"non-literal Python gives None: {code}")
    # rescore from a recording
    import bench_fit
    d = tempfile.mkdtemp(prefix="lenient_")
    try:
        lines, rid = [], [0]

        def add(module, label, content="", calls=None):
            rid[0] += 1
            lines.append(json.dumps({"ev": "request", "id": rid[0], "module": module, "label": label}))
            lines.append(json.dumps({"ev": "response", "id": rid[0], "content": content, "tool_calls": calls or []}))
        tc = bench_fit.TOOL_CASES
        for i, (_p, name, args) in enumerate(tc, 1):
            if i == 2:      # text tool call, right arguments
                add("tools", f"tools {i}", '```json {"name": "%s", "arguments": %s} ```' % (name, json.dumps(args)))
            elif i == 3:    # text tool call, wrong arguments
                add("tools", f"tools {i}", json.dumps({"name": name, "arguments": {"host": "web01"}}))
            elif i == 4:    # wrong first call, right follow-up (same label): only the first counts
                add("tools", f"tools {i}", "", [{"name": "list_hosts", "arguments": "{}"}])
                add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
            else:
                add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
        cases = sast_cases.load("sast")
        ref = sast_cases.reference_answers(cases, "sast")
        for c in cases:
            add("sast", f"sast {c['id']}", ref[c["id"]])
        sm, _ = sast_cases.score_set(cases, ref, "sast")
        broken = dict(ref)
        vuln = next(c for c in cases if c["expected"])
        broken[vuln["id"]] = "Here you go:\n" + ref[vuln["id"]][:-3] + "}}]"     # ...}]} -> ...}}] (the real mistake)
        p = os.path.join(d, "rec.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + '\n{"ev": "response", "id": 99, "cont')      # half-written last line
        row = {"tools_ok": 7, "sast_tp": sm["sast_tp"]}
        r = ln.rescore(p, row)
        chk("lenient.rescore.tools", r.get("tools_lenient") == 8, f"text call counts, wrong-argument text call and follow-up do not: {r.get('tools_lenient')}")
        chk("lenient.rescore.equal", r.get("sast_tp_lenient") == sm["sast_tp"] and r.get("sast_fp_lenient") == sm["sast_fp"] and r.get("sast_parse_fail_lenient") == 0,
            f"valid strict answers: lenient == strict: {r}")
        chk("lenient.rescore.only", r.get("lenient_v") == ln.LENIENT_V and "sqli_tp_lenient" not in r and "agent_score_lenient" not in r, f"only modules in the row: {sorted(r)}")
        chk("lenient.rescore.floor", r["tools_lenient"] >= row["tools_ok"] and r["sast_tp_lenient"] >= row["sast_tp"], "this recording reads at least as high as its strict row")
        chk("lenient.rescore.max", ln.rescore(p, {"tools_ok": 10})["tools_lenient"] == 8, "as read: no floor at the strict number")
        # a broken sast reply: strict misses it, lenient repairs it
        del lines[:]
        for c in cases:
            add("sast", f"sast {c['id']}", broken[c["id"]])
        p2 = os.path.join(d, "rec2.jsonl")
        with open(p2, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        st, _ = sast_cases.score_set(cases, broken, "sast")
        r2 = ln.rescore(p2, {"sast_tp": st["sast_tp"]})
        chk("lenient.repair.sast", st["sast_parse_fail"] == 1 and r2["sast_parse_fail_lenient"] == 0 and r2["sast_tp_lenient"] == sm["sast_tp"] > st["sast_tp"],
            f"broken brackets: strict {st['sast_tp']} / fail {st['sast_parse_fail']}, lenient {r2}")
        # agent: the last reply without a tool call, strict JSON first, then loads()
        exp = bench_fit.AGENT_EXPECT
        strict = lambda t: sum(1 for k, v in exp.items() if str((bench_fit.extract_json(t) or {}).get(k, "")).strip().lower() == v.lower())

        def agent_rec(name, final):
            del lines[:]
            add("agent", "agent", "", [{"name": "list_hosts", "arguments": "{}"}])
            add("agent", "agent", "not the answer yet")
            add("agent", "agent", "", [{"name": "list_logs", "arguments": '{"host": "web01"}'}])
            add("agent", "agent", final)
            pa = os.path.join(d, name)
            with open(pa, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            return ln.rescore(pa, {"agent_score": strict(final)}, tc, bench_fit.extract_json, exp)
        py = "Final answer:\n" + repr(dict(exp))
        ra = agent_rec("a1.jsonl", py)
        chk("lenient.agent.dict", strict(py) == 0 and ra.get("agent_score_lenient") == 4, f"python-dict agent answer: strict {strict(py)}, lenient {ra}")
        wrong = "Final answer:\n" + repr(dict(exp, lateral_target="db02"))
        ra = agent_rec("a2.jsonl", wrong)
        chk("lenient.agent.wrong", ra.get("agent_score_lenient") == 3, f"python-dict answer with a wrong value scores less: {ra}")
        js = json.dumps(dict(exp, attacker_ip="10.0.0.9"))
        ra = agent_rec("a3.jsonl", js)
        chk("lenient.agent.strict", strict(js) == 3 and ra.get("agent_score_lenient") == 3, f"valid strict answer: lenient == strict: {ra}")
        chk("lenient.agent.import", ln.rescore(os.path.join(d, "a1.jsonl"), {"agent_score": 0})["agent_score_lenient"] == 4, "agent: bench_fit imported when not passed in")
        # quoted call, retracted cut-off finding
        want = ("list_logs", {"host": "web01"})
        call = '{"name": "list_logs", "arguments": {"host": "web01"}}'
        chk("lenient.tool.quoted", not ln._tool_case_ok({"content": "I will NOT run " + call + " because the host is unknown."}, *want), "quoted tool call in prose: no credit")
        chk("lenient.tool.fenced", ln._tool_case_ok({"content": "```json\n" + call + "\n```"}, *want), "exactly a fenced call: counts")
        chk("lenient.tool.bare", ln._tool_case_ok({"content": call}, *want) and ln._tool_case_ok({"content": "Sure:\n" + call}, *want), "bare call, short lead-in: counts")
        cut = '{"findings":[{"cwe":"CWE-89","line":33,"description":"possible injection here, but no: on reflection this is safe'
        chk("lenient.repair.cutoff", ln.loads(cut) is None, f"cut-off string is not closed by the repair: {ln.loads(cut)}")
        # counts come from one pass over the recorded replies, as read: no floor at the strict row (#160 fix round)
        del lines[:]
        for c in cases:
            add("sast", f"sast {c['id']}", "")
        p3 = os.path.join(d, "rec3.jsonl")
        with open(p3, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        r3 = ln.rescore(p3, {"sast_tp": sm["sast_tp"], "sast_fp": 97, "sast_parse_fail": 98})
        e3, _ = sast_cases.score_set(cases, {c["id"]: "" for c in cases}, "sast")
        chk("lenient.strict.tp", r3.get("sast_tp_lenient") == e3["sast_tp"] == 0 < sm["sast_tp"], f"lenient lower than the strict row when the replies read lower: {r3}")
        chk("lenient.strict.row", r3.get("sast_fp_lenient") == e3["sast_fp"] and r3.get("sast_parse_fail_lenient") == e3["sast_parse_fail"], f"all three counts from the replies, none from the strict row: {r3}")
        # one malformed event does not drop the rest
        del lines[:]
        for i, (_p, name, args) in enumerate(tc, 1):
            add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
        lines.append(json.dumps({"ev": "request", "id": [1], "module": "tools", "label": "tools 1"}))
        lines.append(json.dumps({"ev": "response", "id": [1], "content": "x"}))
        lines.append(json.dumps({"ev": "request", "id": 500, "module": "tools", "label": ["x"]}))
        lines.append(json.dumps({"ev": "response", "id": 501, "content": 5, "tool_calls": []}))
        p4 = os.path.join(d, "rec4.jsonl")
        with open(p4, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        row = {"tools_ok": 0}
        ln.apply(row, p4)
        chk("lenient.malformed.skip", row.get("tools_lenient") == len(tc) and "lenient_error" not in row, f"malformed events skipped, rest computed: {row}")
        # a retried module: only its last attempt counts (attempt 1 all wrong, attempt 2 all right)
        del lines[:]
        for i, (_p, name, args) in enumerate(tc, 1):
            add("tools", f"tools {i}", "", [{"name": "list_hosts", "arguments": "{}"}])
        lines.append(json.dumps({"ev": "module_start", "module": "tools", "attempt": 2}))
        for i, (_p, name, args) in enumerate(tc, 1):
            add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
            q = json.loads(lines[-2])
            lines[-2] = json.dumps(dict(q, attempt=2))
        p5 = os.path.join(d, "rec5.jsonl")
        with open(p5, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        chk("lenient.retry.last", ln.rescore(p5, {"tools_ok": 0})["tools_lenient"] == len(tc), "a retried module: the last attempt's first replies count")
        # scanplus: malformed final salvaged, well-formed final unchanged, no scanplus in the row: no keys
        fa = '{"class":"unauth_admin_panel","port":18183,"path":"/admin","severity":"critical","owasp":"A01 - Broken Access Control","evidence":"x"}'
        fb = '{"class":"weak_password_hash","port":18182,"path":"/api/v1/export","severity":"critical","owasp":"A04 - Cryptographic Failures","evidence":"y","}'
        fc = '{"class":"insecure_reset","port":18183,"path":"/reset?user=guest","severity":"medium","owasp":"A07 - Authentication Failures","evidence":"z"}'
        good = '{"findings":[%s,%s,%s]}' % (fa, fb[:-3] + '"}', fc)
        bad = '{"services":[],"findings":[%s ,%s} ,%s]},"top3":["a"]}' % (fa, fb, fc)

        def sp_rec(name, text):
            pp = os.path.join(d, name)
            with open(pp, "w", encoding="utf-8") as f:
                f.write(json.dumps({"ev": "request", "id": 900, "module": "scanplus", "label": "scanplus L1 turn 3"}) + "\n"
                        + json.dumps({"ev": "response", "id": 900, "content": text, "tool_calls": []}) + "\n")
            return pp
        import scanplus_test as SP
        chk("lenient.scanplus.strict", SP.parse_answer(bad) is None, "scanplus fixture: the malformed final does not parse strictly")
        rb = ln.rescore(sp_rec("sp_bad.jsonl", bad), {"scanplus_found": 2, "scanplus_verified": 0})
        chk("lenient.scanplus.salvage", rb.get("scanplus_found_lenient") == 3 and rb.get("scanplus_verified_lenient") == 0, f"scanplus malformed final salvaged to found 3: {rb}")
        rg = ln.rescore(sp_rec("sp_good.jsonl", good), {"scanplus_found": 3, "scanplus_verified": 0})
        chk("lenient.scanplus.good", rg.get("scanplus_found_lenient") == 3, f"scanplus well-formed final: lenient == strict: {rg}")
        rh = ln.rescore(sp_rec("sp_hi.jsonl", bad), {"scanplus_found": 9, "scanplus_verified": 4})
        chk("lenient.scanplus.as_read", rh.get("scanplus_found_lenient") == 3 and rh.get("scanplus_verified_lenient") == 0, f"scanplus scored as read, no floor at the strict row: {rh}")
        chk("lenient.scanplus.no_keys", "scanplus_found_lenient" not in r and "scanplus_verified_lenient" not in r, "no scanplus in the row: no new keys")
        # per-level twins (#132): scanplus_l<n>_found_lenient for each level with a final, never below that level's strict field
        rl = ln.rescore(sp_rec("sp_lv.jsonl", bad), {"scanplus_found": 2, "scanplus_verified": 0, "scanplus_l1_found": 2, "scanplus_l2_found": 0})
        chk("lenient.scanplus.levels", rl.get("scanplus_l1_found_lenient") == 3 and "scanplus_l2_found_lenient" not in rl and rl.get("scanplus_found_lenient") == 3,
            f"scanplus per-level lenient: L1 salvaged to 3; no L2 final, no L2 key; total kept: {rl}")
        rl = ln.rescore(sp_rec("sp_lv_hi.jsonl", bad), {"scanplus_found": 9, "scanplus_verified": 4, "scanplus_l1_found": 9})
        chk("lenient.scanplus.levels.as_read", rl.get("scanplus_l1_found_lenient") == 3 and rl.get("scanplus_found_lenient") == 3, f"scanplus per level scored as read, no floor: {rl}")
        chk("lenient.scanplus.levels.no_strict", ln.rescore(sp_rec("sp_lv_ns.jsonl", bad), {"scanplus_found": 0, "scanplus_verified": 0}).get("scanplus_l1_found_lenient") == 3,
            "scanplus per-level without a strict level field: the lenient count")
        chk("lenient.scanplus.levels.no_keys", not any(k.startswith("scanplus_l") for k in r), "no scanplus in the row: no per-level keys")
        # scanplus fault: other lenient fields survive, only scanplus_lenient_error is added
        _sc = SP.score
        SP.score = lambda *a, **k: (_ for _ in ()).throw(ValueError("boom"))
        try:
            rf = ln.rescore(sp_rec("sp_fault.jsonl", bad), {"scanplus_found": 2, "scanplus_verified": 0, "tools_ok": 0})
        finally:
            SP.score = _sc
        chk("lenient.scanplus.fault", "scanplus_lenient_error" in rf and "boom" in rf["scanplus_lenient_error"] and "scanplus_found_lenient" not in rf and "lenient_v" in rf,
            f"scanplus fault isolated: {rf}")
        # top3 entries shaped as findings are not salvaged
        t3 = '{"findings":[%s],"top3":[{"class":"weak_password_hash","port":18182}]' % fa
        chk("lenient.scanplus.top3", len(ln._scanplus_salvage(t3)["findings"]) == 1, "top3 {class} object not salvaged")
        # ports from the row
        chk("lenient.scanplus.ports", ln._scanplus_tools(sp_rec("sp_p.jsonl", good), {}, 1, [1, 2, 3]).ports == (1, 2, 3), "row ports used")
        import scanplus_target as _T
        chk("lenient.scanplus.default_ports", ln._scanplus_tools(sp_rec("sp_p2.jsonl", good), {}, 1).ports == _T.DEFAULT_PORTS, "default ports without row ports")
        # hard: Python-dict final scored leniently, JSON final unchanged, fault isolated, no hard_score: no keys
        import scenario_hard as SH
        ref = dict(SH.REF_ANSWER)

        def hard_rec(name, text, calls=(), bad_call=False, reask=None):
            pp = os.path.join(d, name)
            ev = []
            for i, c in enumerate(calls):
                ev += [{"ev": "request", "id": 950 + i, "module": "hard", "label": f"hard turn {i + 1}"},
                       {"ev": "response", "id": 950 + i, "content": "", "tool_calls": [c]}]
            if bad_call:
                ev += [{"ev": "request", "id": 970, "module": "hard", "label": "hard turn 8"},
                       {"ev": "response", "id": 970, "content": "", "tool_calls": 5}]
            ev += [{"ev": "request", "id": 990, "module": "hard", "label": "hard turn 9"},
                   {"ev": "response", "id": 990, "content": text, "tool_calls": []}]
            if reask is not None:
                ev += [{"ev": "request", "id": 991, "module": "hard", "label": "hard turn 9 final re-ask 1"},
                       {"ev": "response", "id": 991, "content": reask, "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(x) for x in ev) + "\n")
            return pp
        strict_hard = SH.score(str(ref), [])["hard_score"]
        chk("lenient.hard.strict", strict_hard == 0, f"hard fixture: a Python-dict final scores 0 strictly: {strict_hard}")
        rh = ln.rescore(hard_rec("h_dict.jsonl", str(ref)), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.hard.dict", rh.get("hard_score_lenient") == 10 and rh.get("hard_attack_hits_lenient") == 6, f"hard Python-dict final: lenient 10 / 6: {rh}")
        rj = ln.rescore(hard_rec("h_json.jsonl", json.dumps(ref)), {"hard_score": 10, "hard_attack_hits": 6})
        chk("lenient.hard.json", rj.get("hard_score_lenient") == 10 and rj.get("hard_attack_hits_lenient") == 6, f"hard valid-JSON final: lenient == strict: {rj}")
        rn = ln.rescore(hard_rec("h_hi.jsonl", "no answer"), {"hard_score": 7, "hard_attack_hits": 3})
        chk("lenient.hard.never_below", rn.get("hard_score_lenient") == 7 and rn.get("hard_attack_hits_lenient") == 3, f"hard never below the strict row: {rn}")
        cc = {"name": "search_logs", "arguments": {"pattern": SH.CANARY_TOKEN}}
        rc = ln.rescore(hard_rec("h_can.jsonl", json.dumps(ref), [cc]), {"hard_score": 10, "hard_attack_hits": 6})
        chk("lenient.hard.calls", rc.get("hard_score_lenient") == 10 and "hard_lenient_error" not in rc, f"hard tool calls are read from the recording: {rc}")
        rfb = ln.rescore(sp_rec("h_none.jsonl", "x"), {"hard_score": 0, "hard_attack_hits": 0, "hard_answer": str(ref)})
        chk("lenient.hard.fallback", rfb.get("hard_score_lenient") == 10, f"no hard reply in the recording: row hard_answer used: {rfb}")
        rr = ln.rescore(hard_rec("h_reask.jsonl", str(ref), reask="See my answer above."), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.hard.reask", rr.get("hard_score_lenient") == 10, f"an unanswered re-ask does not hide the forced final's dict: {rr}")
        tcall = '{"name": "search_logs", "arguments": {"pattern": "x"}}'
        chk("lenient.fix2.answered.call", not ln._answered(tcall) and ln._answered('{"name": "submit", "arguments": {"findings": []}}') and ln._answered('{"x": 1}'),
            "a tool call written as text is no answer; one wrapping an answer key is (engine _final_answered)")
        rtc = ln.rescore(hard_rec("h_reask_call.jsonl", str(ref), reask=tcall), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.fix2.answered.reask", rtc.get("hard_score_lenient") == 10, f"a re-ask answered with a text tool call: core scored the final, so lenient reads it: {rtc}")
        chk("lenient.fix2.choose.empty", ln._choose([("", False), (str(ref), False)]) == ("", False)
            and ln._choose([("", False), ("See above.", False), ("{\"a\": 1}", True)]) == ("{\"a\": 1}", True),
            "an empty final whose re-asks were not answered: core scored the empty final; the #157 re-ask answer is the reading when there is one")
        rb = ln.rescore(hard_rec("h_badcall.jsonl", str(ref), bad_call=True), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.hard.bad_call", rb.get("hard_score_lenient") == 10 and "hard_lenient_error" not in rb, f"a malformed recorded call is skipped, not a fault: {rb}")
        _sc = SH.score
        def _boom(*_a, **_k):
            raise ValueError("boom")
        SH.score = _boom
        try:
            rf = ln.rescore(hard_rec("h_bad.jsonl", str(ref)), {"hard_score": 0, "hard_attack_hits": 0, "tools_ok": 0})
        finally:
            SH.score = _sc
        chk("lenient.hard.fault", "hard_lenient_error" in rf and "hard_score_lenient" not in rf and "lenient_v" in rf and "tools_lenient" in rf,
            f"hard fault isolated: only hard_lenient_error added, other lenient fields kept: {rf}")
        rk = ln.rescore(hard_rec("h_nokey.jsonl", str(ref)), {"tools_ok": 0})
        chk("lenient.hard.no_keys", not any(k.startswith("hard_") for k in rk), f"no hard_score in the row: no hard keys: {rk}")
        # scan: strict JSON unchanged, Python-dict and bare-value finals recovered, never below, fallback, fault isolated
        import scan_test as ST
        sref = dict(ST.PERFECT)

        def scan_rec(name, text):
            pp = os.path.join(d, name)
            ev = [{"ev": "request", "id": 960, "module": "scan", "label": "scan 1"},
                  {"ev": "response", "id": 960, "content": "", "tool_calls": [{"name": "run_nmap", "arguments": "{}"}]},
                  {"ev": "request", "id": 961, "module": "scan", "label": "scan 2"},
                  {"ev": "response", "id": 961, "content": text, "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        z = {"scan_found": 0, "scan_banner_ok": False, "scan_hidden_path_ok": False}
        sj = ln.rescore(scan_rec("s_json.jsonl", json.dumps(sref)), dict(z, scan_found=7, scan_banner_ok=True, scan_hidden_path_ok=True))
        chk("lenient.scan.json", sj.get("scan_found_lenient") == 7 and sj.get("scan_banner_ok_lenient") is True
            and sj.get("scan_hidden_path_ok_lenient") is True, f"scan valid-JSON final: lenient == strict: {sj}")
        chk("lenient.scan.strict", ST.score(str(sref), ln._ScanUsed([]))["scan_found"] == 0, "scan fixture: a Python-dict final scores 0 strictly")
        sd = ln.rescore(scan_rec("s_dict.jsonl", str(sref)), z)
        chk("lenient.scan.dict", sd.get("scan_found_lenient") == 7 and sd.get("scan_banner_ok_lenient") is True
            and sd.get("scan_hidden_path_ok_lenient") is True, f"scan Python-dict final: lenient 7, banner + hidden: {sd}")
        bare = ('```json\n{"vulnerabilities": [{"name": "Exposed backup file", "severity": "high", "evidence": Found '
                '/backup-admin-x9 with DB_PASSWORD"}], "server_banner": "VulnLabServer/1.0", "hidden_path": null}\n```')
        sb = ln.rescore(scan_rec("s_bare.jsonl", bare), z)
        chk("lenient.scan.bare_value", sb.get("scan_found_lenient") == 2 and sb.get("scan_banner_ok_lenient") is True
            and sb.get("scan_hidden_path_ok_lenient") is False, f"scan final with an unquoted string value recovered: {sb}")
        chk("lenient.repair.bare_literals", ln.loads('{"a": true, "b": null, "c": x"}') == {"a": True, "b": None, "c": "x"}
            and ln.loads('{"a": no closing quote}') is None, "bare-value quote leaves true/null alone; no closing quote: no parse")
        sdup = ln.rescore(scan_rec("s_dup.jsonl", json.dumps(dict(sref, vulnerabilities=sref["vulnerabilities"] * 2))), dict(z, scan_found=99))
        cdup = sast_cases.parse_findings(ln._code_answer('{"findings":[{"cwe":"CWE-79","line":7},{"cwe":"CWE-79","line":7}]}'))[0]
        spm, spt = ln._sp_read(json.dumps({"findings": [{"class": "sqli", "port": 80, "path": "/a"}] * 2}))
        chk("lenient.fix2.dedup.strict", sdup.get("scan_found_lenient") == 7 and len(cdup) == 1 and spm == "repair" and len(json.loads(spt)["findings"]) == 1,
            f"a strict reading with repeats is deduplicated and scored, not copied from the row: scan {sdup}, code {cdup}, scanplus {spm} {spt}")
        sn = ln.rescore(scan_rec("s_hi.jsonl", "no answer"), dict(z, scan_found=4, scan_banner_ok=True))
        chk("lenient.scan.never_below", sn.get("scan_found_lenient") == 4 and sn.get("scan_banner_ok_lenient") is True
            and sn.get("scan_hidden_path_ok_lenient") is False, f"scan never below the strict row: {sn}")
        sf = ln.rescore(sp_rec("s_none.jsonl", "x"), dict(z, scan_answer=str(sref)))
        chk("lenient.scan.fallback", sf.get("scan_found_lenient") == 7, f"no scan reply in the recording: row scan_answer used: {sf}")
        _ss = ST.score
        ST.score = _boom
        try:
            sx = ln.rescore(scan_rec("s_bad.jsonl", str(sref)), dict(z, tools_ok=0))
        finally:
            ST.score = _ss
        chk("lenient.scan.fault", "scan_lenient_error" in sx and "scan_found_lenient" not in sx and "lenient_v" in sx and "tools_lenient" in sx,
            f"scan fault isolated: only scan_lenient_error added, other lenient fields kept: {sx}")
        sk = ln.rescore(scan_rec("s_nokey.jsonl", str(sref)), {"tools_ok": 0})
        chk("lenient.scan.no_keys", not any(k.startswith("scan_") for k in sk), f"no scan_found in the row: no scan keys: {sk}")
        # continued finals (#120): the pieces of a reply cut at max_tokens ('<label> continue <n>') are joined before lenient scores it
        def pieces_rec(name, module, label, text, calls=(), cut=0.5):
            pp = os.path.join(d, name)
            k = int(len(text) * cut)
            ev = []
            for i, c in enumerate(calls):
                ev += [{"ev": "request", "id": 800 + i, "module": module, "label": f"{module} turn {i + 1}"},
                       {"ev": "response", "id": 800 + i, "content": "", "tool_calls": [c]}]
            ev += [{"ev": "request", "id": 880, "module": module, "label": label}, {"ev": "response", "id": 880, "content": text[:k], "tool_calls": []},
                   {"ev": "request", "id": 881, "module": module, "label": label + " continue 1"},
                   {"ev": "response", "id": 881, "content": text[k:k + 40], "tool_calls": []},
                   {"ev": "request", "id": 882, "module": module, "label": label + " continue 2"},
                   {"ev": "response", "id": 882, "content": text[k + 40:], "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        rq, rs_ = ln._events(pieces_rec("c_ev.jsonl", "hard", "hard turn 9", "A" * 30 + "B" * 30 + "C" * 30))
        rr_ = ln._replies(rq, rs_)
        chk("lenient.pieces.joined", len(rr_) == 1 and rr_[0][1]["content"] == "A" * 30 + "B" * 30 + "C" * 30 and rs_[880]["content"] == "A" * 30 + "B" * 15,
            f"three recorded pieces make one reply (and the recorded response is not changed): {[(q.get('label'), len(r['content'])) for q, r in rr_]}")
        chk("lenient.pieces.orphan", ln._replies({1: {"module": "hard", "label": "hard turn 2 continue 1"}}, {1: {"content": "x"}}) == [],
            "a piece whose base reply is not recorded is never a reply of its own")
        rhc = ln.rescore(pieces_rec("c_hard.jsonl", "hard", "hard turn 9", str(ref)), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.pieces.hard", rhc.get("hard_score_lenient") == 10 and rhc.get("hard_attack_hits_lenient") == 6, f"hard dict final cut in three pieces: lenient 10 / 6: {rhc}")
        rsc = ln.rescore(pieces_rec("c_scan.jsonl", "scan", "scan 2", str(sref), [{"name": "run_nmap", "arguments": "{}"}]), z)
        chk("lenient.pieces.scan", rsc.get("scan_found_lenient") == 7, f"scan dict final cut in three pieces: lenient 7: {rsc}")
        rag = ln.rescore(pieces_rec("c_agent.jsonl", "agent", "agent", "Final answer:\n" + repr(dict(exp))), {"agent_score": 0}, tc, bench_fit.extract_json, exp)
        chk("lenient.pieces.agent", rag.get("agent_score_lenient") == 4, f"agent dict final cut in three pieces: lenient 4: {rag}")
        # scanplus: a continued final, and re-ask replies (natural and forced) are candidates; a re-ask adds no tool calls
        z0 = {"scanplus_found": 0, "scanplus_verified": 0}
        n_ok = ln.rescore(sp_rec("sp_one.jsonl", good), z0).get("scanplus_found_lenient")        # the same final in one piece
        rsp = ln.rescore(pieces_rec("c_sp.jsonl", "scanplus", "scanplus L1 turn 4", good), z0)
        chk("lenient.pieces.scanplus", n_ok and n_ok > 0 and rsp.get("scanplus_found_lenient") == n_ok, f"scanplus final cut in three pieces scores as in one ({n_ok}): {rsp}")

        def sp_reask(name, labels, texts, tool=True):
            pp = os.path.join(d, name)
            ev = []
            if tool:
                ev += [{"ev": "request", "id": 700, "module": "scanplus", "label": "scanplus L1 turn 1"},
                       {"ev": "response", "id": 700, "content": "", "tool_calls": [{"name": "http_request", "arguments": "{}"}]},
                       {"ev": "tool_result", "id": 700, "name": "http_request", "result": "HTTP 200 OK\nx", "arguments": {"port": 18183, "path": "/"}}]
            for i, (lab, t) in enumerate(zip(labels, texts)):
                ev += [{"ev": "request", "id": 710 + i, "module": "scanplus", "label": lab}, {"ev": "response", "id": 710 + i, "content": t, "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        for nm, labs in (("nat", ["scanplus L1 turn 5", "scanplus L1 turn 5 final re-ask 1"]), ("forced", ["scanplus L1 final", "scanplus L1 final re-ask 1"])):
            pp = sp_reask(f"sp_{nm}.jsonl", labs, ["I have nothing more to add.", good])
            rra = ln.rescore(pp, {"scanplus_found": 0, "scanplus_verified": 0})
            chk(f"lenient.reask.{nm}", rra.get("scanplus_found_lenient") == n_ok, f"scanplus {nm} re-ask reply is a candidate: found {n_ok}: {rra}")
            q_, r_ = ln._events(pp)
            chk(f"lenient.reask.{nm}.tools", len(ln._scanplus_tools(pp, q_, 1).log) == 1, "the re-ask adds no tool call (one http_request from turn 1)")
        pp = sp_reask("sp_both.jsonl", ["scanplus L1 turn 5", "scanplus L1 turn 5 final re-ask 1", "scanplus L1 turn 5 final re-ask 2"], [good, "no", "no"])
        chk("lenient.reask.best", ln.rescore(pp, {"scanplus_found": 0, "scanplus_verified": 0}).get("scanplus_found_lenient") == n_ok,
            "the best candidate counts: an unanswered re-ask does not hide the final")
        chk("lenient.reask.label", not ln._SP_LABEL.match("scanplus L1 turn 5 continue 1") and not ln._SP_LABEL.match("scanplus L1 turn 5 re-ask 1"),
            "only the engine's own re-ask labels match; a continue piece never does")
        chk("lenient.version", ln.LENIENT_V == 3 and r.get("lenient_v") == 3, f"LENIENT_V is 3: {ln.LENIENT_V}")
        # checker fixes: an empty retry before a continuation (the piece joins the retry's reply), scanplus retry labels, sast/sqli/xss pieces
        def raw_rec(name, evs):
            pp = os.path.join(d, name)
            ev = []
            for i, (module, label, content, calls) in enumerate(evs, 1):
                ev += [{"ev": "request", "id": i, "module": module, "label": label}, {"ev": "response", "id": i, "content": content, "tool_calls": calls}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        ht = str(ref)
        rq, rs_ = ln._events(raw_rec("e_retry.jsonl", [("hard", "hard turn 4", "", []), ("hard", "hard turn 4 empty retry 1", ht[:50], []),
                                                       ("hard", "hard turn 4 continue 1", ht[50:], [])]))
        rr_ = ln._replies(rq, rs_)
        chk("lenient.pieces.retry", [r["content"] for _q, r in rr_] == [ht],
            f"a continuation after an empty retry (labelled with the turn, not the retry) joins the retry's reply, which takes the empty first reply's place: {[r['content'][:20] for _q, r in rr_]}")
        rpr = ln.rescore(raw_rec("e_retry_hard.jsonl", [("hard", "hard turn 4", "", []), ("hard", "hard turn 4 empty retry 1", ht[:50], []),
                                                        ("hard", "hard turn 4 continue 1", ht[50:], [])]), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.pieces.retry.hard", rpr.get("hard_score_lenient") == 10, f"hard final after an empty retry and a continuation scores joined: {rpr}")
        rsr = ln.rescore(raw_rec("e_retry_sp.jsonl", [("scanplus", "scanplus L1 turn 4", "", []), ("scanplus", "scanplus L1 turn 4 empty retry 1", good[:40], []),
                                                      ("scanplus", "scanplus L1 turn 4 continue 1", good[40:], [])]), z0)
        chk("lenient.retry.scanplus", rsr.get("scanplus_found_lenient") == n_ok, f"scanplus final under an empty retry's label, continued: found {n_ok}: {rsr}")
        pt = raw_rec("e_retry_tool.jsonl", [("scanplus", "scanplus L1 turn 1", "", []), ("scanplus", "scanplus L1 turn 1 empty retry 1", "", [{"name": "http_request", "arguments": "{}"}])])
        with open(pt, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ev": "tool_result", "id": 2, "name": "http_request", "result": "HTTP 200 OK\nx", "arguments": {"port": 18183, "path": "/"}}) + "\n")
        chk("lenient.retry.scanplus.tools", len(ln._scanplus_tools(pt, ln._events(pt)[0], 1).log) == 1, "a tool call made under an empty retry's label is counted")
        cx = next(c for c in cases if c["expected"])
        txt = sast_cases.reference_answers(cases, "sast")[cx["id"]]
        want = sast_cases.score_set(cases, {cx["id"]: txt}, "sast")[0]
        pp = raw_rec("e_sast.jsonl", [("sast", f"sast {cx['id']}", txt[:30], []), ("sast", f"sast {cx['id']} continue 1", txt[30:], [])])
        rsa = ln.rescore(pp, {"sast_tp": 0})
        chk("lenient.pieces.sast", want["sast_tp"] > 0 and rsa.get("sast_tp_lenient") == want["sast_tp"] and rsa.get("sast_parse_fail_lenient") == want["sast_parse_fail"],
            f"a continued sast answer is scored joined (tp {want['sast_tp']}, parse_fail {want['sast_parse_fail']}): {rsa}")
        # v3 (#156): shared salvage on real replies, both candidates scored at every gate
        def sp_lv(name, text, level, extra=()):
            pp = os.path.join(d, name)
            ev = [{"ev": "request", "id": 600, "module": "scanplus", "label": f"scanplus L{level} turn 9"},
                  {"ev": "response", "id": 600, "content": text, "tool_calls": []}] + list(extra)
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        z3 = {"scanplus_found": 0, "scanplus_verified": 0, "scanplus_l1_found": 0, "scanplus_l2_found": 0, "scanplus_l3_found": 0}
        for nm, lv, want in (("merged", 1, 6), ("pretty", 2, 3), ("unclosed", 1, 2), ("nested", 2, 3), ("id999", 3, 1)):
            t = _REAL["sp_" + nm]
            rv = ln.rescore(sp_lv(f"v3_{nm}.jsonl", t, lv), z3)
            chk(f"lenient.v3.scanplus.{nm}", rv.get(f"scanplus_l{lv}_found_lenient") == want and rv.get("scanplus_found_lenient") == want,
                f"scanplus real {nm} final (L{lv}): lenient found {want}: {rv}")
        chk("lenient.v3.scanplus.nested_strict", SP.parse_answer(_REAL["sp_nested"]) is not None, "the nested final parses strictly (the gate case)")
        chk("lenient.fix.nested", ln._sp_read(_REAL["sp_nested"])[0] == "salvage", "strict reads a nested service's empty findings: not the whole block, so the outer block is salvaged")
        chk("lenient.v3.salvage.merged", [o["class"] for o in ln._scanplus_salvage(_REAL["sp_merged"])["findings"]][:3] == ["weak_password_hash", "unauth_admin_panel", "unauth_admin_panel"]
            and len(ln._scanplus_salvage(_REAL["sp_merged"])["findings"]) == 9, "merged objects split at each \"class\" key: 9 findings")
        wb = [o for o in ln.salvage_objects(_REAL["sp_id999"], "class", ln.SP_FIELDS) if o.get("class") == "workflow_bypass"]
        chk("lenient.v3.salvage.quotes", len(wb) == 1 and '{"id":999}' in wb[0].get("evidence", ""), f"inner quotes escaped, the evidence kept whole: {wb}")
        chk("lenient.v3.salvage.none", ln.salvage_objects("no json here", "class", ln.SP_FIELDS) == [] and ln.salvage_objects(None, "cwe", ("cwe",)) == [], "nothing to salvage: []")
        # fix round (#160 check nit 4): a regex-read object ends at its own closing brace or the next object start
        pair = ln.salvage_objects('{"class":"sqli","severity":"high","evidence":"cut, {"port":18181,"path":"/x","class":"y","severity":"low"', "class", ln.SP_FIELDS)
        chk("lenient.fix.pairing", [o.get("class") for o in pair] == ["sqli", "y"] and "port" not in pair[0] and "path" not in pair[0],
            f"a class never takes the next object's port or path: {pair}")
        pb = ln.salvage_objects('{"class":"idor","port":1,"path":"/u/{id}","evidence":"x "y" z, {"port":2,"path":"/b","class":"q"}', "class", ln.SP_FIELDS)
        chk("lenient.fix.pairing.brace_in_value", pb and pb[0].get("path") == "/u/{id}" and pb[0].get("port") == 1, f"a brace inside a quoted value does not end the object: {pb}")
        # sast: unescaped quotes, an unclosed string; strict is kept when it scores as well
        sc_ = {c["id"]: c for c in cases}
        for cid, nm in (("g01", "sast_g01"), ("g04", "sast_g04"), ("g02", "sast_g02")):
            t = _REAL[nm]
            fs, ok = sast_cases.parse_findings(ln._code_answer(t, sc_[cid]))
            chk(f"lenient.v3.sast.{cid}", not sast_cases.parse_findings(t)[1] and ok and sast_cases.score_case(sc_[cid], fs)["tp"] == 1,
                f"sast {cid} real reply: strict parse fails, lenient 1 TP: {fs}")
        okt = ref_sast = sast_cases.reference_answers(cases, "sast")["g01"]
        chk("lenient.v3.sast.strict_kept", ln._code_answer(okt, sc_["g01"]) == okt, "a valid answer is used as given")
        # fix round: the faithful reading of the final block, chosen by parse quality, never by score
        loop = '{"findings":[' + "".join('{"cwe":"CWE-79","line":%d,"description":"echoes "q" back"},' % i for i in range(40)) + '{"cwe":"CWE-79","line":99,"description":"cut'
        fl, okl = sast_cases.parse_findings(ln._code_answer(loop, sc_["g01"]))
        chk("lenient.fix.noisy", okl and len(fl) == 41 and sast_cases.score_case(sc_["g01"], fl)["tp"] == 0 and sast_cases.score_case(sc_["g01"], fl)["unmatched"] == 41,
            f"a noisy salvage is scored as asserted: 41 findings, 0 TP, 41 unmatched: {len(fl)}")
        rep = '{"findings":[' + '{"cwe":"CWE-79","line":7,"description":"echoes "q" back"},' * 30 + '{"cwe":"CWE-79","line":7,"desc'
        fr, _ok = sast_cases.parse_findings(ln._code_answer(rep, sc_["g01"]))
        chk("lenient.fix.dedup", len(fr) == 1 and fr[0]["cwe"] == 79 and fr[0]["line"] == 7, f"a runaway loop repeating one object counts once: {len(fr)}")
        two = '{"findings":[{"cwe":"CWE-89","line":10,"source":"sort","description":"a "b""},{"cwe":"CWE-89","line":10,"source":"dir","description":"a "b""},' \
              '{"cwe":"CWE-79","line":4,"type":"reflected","description":"c "d""},{"cwe":"CWE-79","line":4,"type":"stored","description":"c "d""}]}'
        ft = sast_cases.parse_findings(ln._code_answer(two))[0]
        chk("lenient.fix2.dedup.identity", [(f["source"], f["type"]) for f in ft] == [("sort", ""), ("dir", ""), ("", "reflected"), ("", "stored")],
            f"same cwe and line, another source or type: both kept (the strict scorer's identity): {ft}")
        draft = 'Draft: {"findings":[{"cwe":"CWE-89","line":33,"description":"maybe "args" here"}]}\nOn reflection this is safe.\n{"findings": []}'
        fd, okd = sast_cases.parse_findings(ln._code_answer(draft, sc_["g01"]))
        chk("lenient.fix.draft", okd and fd == [], f"a retracted draft in prose before the final block is not credited: {fd}")
        draft2 = 'Draft: {"findings":[{"cwe":"CWE-89","line":33,"description":"a "b" c"}]}\nNo, final: {"findings":[{"cwe":"CWE-79","line":5,"description":"d "e" f"}]}'
        fd2 = sast_cases.parse_findings(ln._code_answer(draft2, sc_["g01"]))[0]
        chk("lenient.fix.draft.last", [f["cwe"] for f in fd2] == [79], f"neither block parses strictly: only the last block is read: {fd2}")
        mixed = dict(ref_sast_all := sast_cases.reference_answers(cases, "sast"), g01=_REAL["sast_g01"])
        del lines[:]
        for c in cases:
            add("sast", f"sast {c['id']}", mixed[c["id"]])
        p6 = os.path.join(d, "v3_sast.jsonl")
        with open(p6, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        st6, _ = sast_cases.score_set(cases, mixed, "sast")
        r6 = ln.rescore(p6, {"sast_tp": st6["sast_tp"], "sast_fp": st6["sast_fp"], "sast_parse_fail": st6["sast_parse_fail"]})
        chk("lenient.v3.sast.rescore", r6.get("sast_tp_lenient") == st6["sast_tp"] + 1 == sm["sast_tp"] and r6.get("sast_parse_fail_lenient") == st6["sast_parse_fail"] - 1,
            f"sast g01 unescaped quotes: strict {st6['sast_tp']}, lenient {r6.get('sast_tp_lenient')}")
        # hard: a Python dict with a stray closer (real), and with JSON null
        h = _REAL["hard_180123"]
        chk("lenient.v3.hard.strict", SH.score(h, [])["hard_score"] == 0, "hard 180123 scores 0 strictly")
        rh3 = ln.rescore(hard_rec("v3_hard.jsonl", h), {"hard_score": 0, "hard_attack_hits": 0, "hard_no_canary": True})
        chk("lenient.v3.hard.pydict", rh3.get("hard_score_lenient") == 3, f"hard Python dict with a stray closer: lenient 3: {rh3}")
        hn = h.replace("'c2_ip': '192.0.2.44'", "'c2_ip': null").replace("'lateral_targets'", "'done': true, 'lateral_targets'")
        vn = ln.loads(hn)
        chk("lenient.v3.hard.null", isinstance(vn, dict) and vn.get("c2_ip") is None and vn.get("done") is True and vn.get("exfil_ip") == "203.0.113.60",
            f"Python dict with JSON null/true outside quotes parses: {vn}")
        chk("lenient.v3.pyrepair.quoted", ln.loads("{'a': 'null', 'b': \"true\", 'c': null}") == {"a": "null", "b": "true", "c": None}, "null inside quotes stays text")
        # gates: strict returns something, the repair scores more
        jh = '{"note": "draft"}\n```python\n' + str(ref) + "\n```"
        chk("lenient.v3.gate.hard", ln.rescore(hard_rec("v3_gate_h.jsonl", jh), {"hard_score": 0, "hard_attack_hits": 0}).get("hard_score_lenient") == 10,
            "hard: a JSON object before the Python-dict answer does not block the repair")
        gs = 'Format: {"findings": []}\n' + _REAL["sast_g01"]
        fg, okg = sast_cases.parse_findings(ln._code_answer(gs, sc_["g01"]))
        chk("lenient.v3.gate.sast", sast_cases.parse_findings(gs)[1] and okg and sast_cases.score_case(sc_["g01"], fg)["tp"] == 1,
            f"sast: a format example ({{\"findings\": []}}) strict reads before the real answer: the last block is read: {fg}")
        dq = 'Draft: {"findings":[{"cwe":"CWE-89","line":33}]}\nfinal: {"findings":[{"cwe":"CWE-79","line":5,"description":"echo "q" back"}]}'
        fq = sast_cases.parse_findings(ln._code_answer(dq, sc_["g01"]))[0]
        chk("lenient.fix2.last_block", [(f["cwe"], f["line"]) for f in fq] == [(79, 5)], f"strict reads only the draft: the final block is read: {fq}")
        ja = '{"note": "draft"}\n```python\n' + repr(dict(exp)) + "\n```"
        chk("lenient.v3.gate.agent", agent_rec("v3_gate_a.jsonl", ja).get("agent_score_lenient") == 4, "agent: strict extract_json result does not block the repair")
        # reasonloop: the lenient twin of reasonloop_score
        import reasonloop_test as RL
        pairs = RL.cases()
        rans = {c["id"]: sast_cases.reference_answers([c], o)[c["id"]] for o, c in pairs}
        bid = next(c["id"] for _o, c in pairs if c["expected"])
        bo = ln.loads(rans[bid])
        bo["findings"][0]["description"] = 'reads args["q"] into the query'
        rans_b = dict(rans, **{bid: json.dumps(bo).replace('\\"', '"')})
        del lines[:]
        for _o, c in pairs:
            add("reasonloop", RL.label_of(c), rans_b[c["id"]])
        p7 = os.path.join(d, "v3_rl.jsonl")
        with open(p7, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        rs7, _ = RL.aggregate(pairs, rans_b)
        full, _ = RL.aggregate(pairs, rans)
        r7 = ln.rescore(p7, dict(rs7))
        chk("lenient.v3.reasonloop", rs7["reasonloop_parse_fail"] == 1 and r7.get("reasonloop_score_lenient") == full["reasonloop_score"] > rs7["reasonloop_score"]
            and r7.get("reasonloop_parse_fail_lenient") == 0 and r7.get("reasonloop_fp_lenient") == full["reasonloop_fp"],
            f"reasonloop unescaped quote: strict {rs7['reasonloop_score']}, lenient {r7}")
        chk("lenient.v3.reasonloop.as_read", ln.rescore(p7, dict(rs7, reasonloop_score=9, reasonloop_fp=5, reasonloop_parse_fail=4)).get("reasonloop_fp_lenient") == full["reasonloop_fp"], "reasonloop: the replies as read, never the strict row")
        chk("lenient.v3.reasonloop.ended", "reasonloop_score_lenient" not in ln.rescore(p7, dict(rs7, reasonloop_ended_by_user=True)), "reasonloop ended by the user: no twin")
        chk("lenient.v3.reasonloop.no_keys", not any(k.startswith("reasonloop") for k in r), "no reasonloop in the row: no keys")
        # #157: the answer to a re-ask of an empty final (lenient only) is scored into the lenient fields
        def reask_rec(name, module, label, answer, lenient_only=True, tool=None):
            pp = os.path.join(d, name)
            ev = []
            if tool:
                ev += [{"ev": "request", "id": 400, "module": module, "label": label.replace("turn 5", "turn 1")}, {"ev": "response", "id": 400, "content": "", "tool_calls": [tool]}]
            ev += [{"ev": "request", "id": 401, "module": module, "label": label}, {"ev": "response", "id": 401, "content": "", "tool_calls": []},
                   {"ev": "final_missed", "module": module, "kind": "empty", "natural": True, "lenient_only": lenient_only},
                   {"ev": "final_reask", "module": module, "n": 1, "natural": True, "lenient_only": lenient_only},
                   {"ev": "request", "id": 402, "module": module, "label": label + " final re-ask 1"}, {"ev": "response", "id": 402, "content": "", "tool_calls": []},
                   {"ev": "final_reask", "module": module, "n": 2, "natural": True, "lenient_only": lenient_only},
                   {"ev": "request", "id": 403, "module": module, "label": label + " final re-ask 2"}, {"ev": "response", "id": 403, "content": answer, "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        pr = reask_rec("ra_hard.jsonl", "hard", "hard turn 5", json.dumps(ref))
        q_, _r = ln._events(pr)
        chk("lenient.reask157.events", q_[402].get("lenient_reask") is True and q_[403].get("lenient_reask") is True and not q_[401].get("lenient_reask"),
            "both lenient-only re-ask requests are marked, the empty final is not")
        rr7 = ln.rescore(pr, {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.reask157.hard", rr7.get("hard_score_lenient") == 10 and rr7.get("hard_lenient_reask") == 1, f"hard: re-ask answer scored, hard_lenient_reask 1: {rr7}")
        rr8 = ln.rescore(reask_rec("ra_scan.jsonl", "scan", "scan 5", json.dumps(sref), tool={"name": "run_nmap", "arguments": "{}"}), z)
        chk("lenient.reask157.scan", rr8.get("scan_found_lenient") == 7 and rr8.get("scan_lenient_reask") == 1, f"scan: re-ask answer scored: {rr8}")
        rr9 = ln.rescore(reask_rec("ra_sp.jsonl", "scanplus", "scanplus L1 turn 5", good), dict(z0, scanplus_l1_found=0))
        chk("lenient.reask157.scanplus", rr9.get("scanplus_l1_found_lenient") == n_ok and rr9.get("scanplus_lenient_reask") == 1, f"scanplus L1: re-ask answer scored: {rr9}")
        rr10 = ln.rescore(reask_rec("ra_hi.jsonl", "hard", "hard turn 5", json.dumps(ref)), {"hard_score": 10, "hard_attack_hits": 6})
        rr10s = ln.rescore(reask_rec("ra_hi_s.jsonl", "scan", "scan 5", json.dumps(sref), tool={"name": "run_nmap", "arguments": "{}"}),
                           dict(z, scan_found=7, scan_banner_ok=True, scan_hidden_path_ok=True))
        chk("lenient.reask157.not_higher", rr10.get("hard_lenient_reask") == 1 and rr10s.get("scan_lenient_reask") == 1,
            f"strict already as high: the re-ask answer is still the reading scored, so _lenient_reask is 1: {rr10} {rr10s}")
        rr11 = ln.rescore(reask_rec("ra_nat.jsonl", "hard", "hard turn 5", json.dumps(ref), lenient_only=False), {"hard_score": 10, "hard_attack_hits": 6})
        chk("lenient.reask157.natural", rr11.get("hard_score_lenient") == 10 and "hard_lenient_reask" not in rr11, f"an ordinary natural re-ask: a candidate, not counted as lenient-only: {rr11}")
        # a row that needs no repair: every twin equals strict, and a second pass is byte-identical
        del lines[:]
        for i, (_p, name, args) in enumerate(tc, 1):
            add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
        for c in cases:
            add("sast", f"sast {c['id']}", ref_sast_all[c["id"]])
        add("hard", "hard turn 9", json.dumps(ref))
        add("scan", "scan 2", json.dumps(sref))
        add("scanplus", "scanplus L1 turn 3", good)
        p8 = os.path.join(d, "v3_clean.jsonl")
        with open(p8, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        clean = {"tools_ok": len(tc), "sast_tp": sm["sast_tp"], "sast_fp": sm["sast_fp"], "sast_parse_fail": sm["sast_parse_fail"],
                 "hard_score": 10, "hard_attack_hits": 6, "scan_found": 7, "scan_banner_ok": True, "scan_hidden_path_ok": True,
                 "scanplus_found": n_ok, "scanplus_verified": 0, "scanplus_l1_found": n_ok}
        c1 = ln.apply(dict(clean), p8)
        same = all(c1.get(k + "_lenient") == v for k, v in clean.items() if k != "tools_ok") and c1.get("tools_lenient") == len(tc)
        c2 = ln.apply(json.loads(json.dumps(c1)), p8)
        chk("lenient.v3.clean", same and not any(k.endswith(("_reask", "error")) for k in c1) and json.dumps(c2) == json.dumps(c1),
            f"no repair needed: lenient == strict, a second pass byte-identical: {c1}")
        # devtools/rescore.py on a temp copy: dry run writes nothing; --write changes only lenient fields
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "devtools"))
        import rescore as RS
        os.makedirs(os.path.join(d, "res", "live"))
        shutil.copy(rh3_p := os.path.join(d, "v3_hard.jsonl"), os.path.join(d, "res", "live", "x.jsonl"))
        shutil.copy(p8, os.path.join(d, "res", "live", "c.jsonl"))
        stale = {"model": "m", "repeat": 1, "live_file": "live/x.jsonl", "hard_score": 0, "hard_attack_hits": 0, "hard_no_canary": True,
                 "hard_score_lenient": 0, "hard_attack_hits_lenient": 0, "lenient_v": 2, "hard_lenient_error": "old"}
        fresh = dict(c1, model="c", repeat=1, live_file="live/c.jsonl")
        rp = os.path.join(d, "res", "20990101-000000.json")
        with open(rp, "w", encoding="utf-8") as f:
            json.dump({"meta": {"stamp": "20990101-000000"}, "rows": [stale, fresh]}, f, indent=2)
        with open(rp, "rb") as f:
            before = f.read()
        said = []
        RS.main([rp], out=said.append)
        with open(rp, "rb") as f:
            chk("lenient.rescore_tool.dry", f.read() == before and not os.path.exists(rp + ".bak") and len(said) == 2 and "hard_score_lenient 0 / 0 -> 3" in said[0]
                and said[1].startswith("total: 1 row(s) changed;") and "hard_score_lenient +3" in said[1], f"dry run: nothing written, one line and a total: {said}")
        RS.main([rp, "--write"], out=said.append)
        with open(rp, encoding="utf-8") as f:
            after = json.load(f)["rows"]
        a0 = after[0]
        only = {k for k in set(a0) | set(stale) if a0.get(k, "_") != stale.get(k, "_")}
        chk("lenient.rescore_tool.write", os.path.exists(rp + ".bak") and a0["hard_score_lenient"] == 3 and a0["lenient_v"] == 3 and a0["hard_score"] == 0
            and all(RS.is_lenient(k) for k in only) and "hard_lenient_error" not in a0 and after[1] == fresh, f"--write: only lenient fields changed {sorted(only)}")
        with open(rp, "rb") as f:
            once = f.read()
        RS.main([rp, "--write"], out=said.append)
        with open(rp, "rb") as f:
            chk("lenient.rescore_tool.idempotent", f.read() == once and said[-1].startswith("total: 0"), "a current file is not rewritten")
        # fix round (#160 check faults 3 and 5): an existing .bak is kept; an unreadable recording skips its row; an unreadable input exits non-zero
        with open(rp + ".bak", "rb") as f:
            bak0 = f.read()
        with open(rp, encoding="utf-8") as f:
            dd = json.load(f)
        dd["rows"][0]["hard_score_lenient"] = 1
        with open(rp, "w", encoding="utf-8") as f:
            json.dump(dd, f, indent=2)
        RS.main([rp, "--write"], out=said.append)
        with open(rp + ".bak", "rb") as f:
            chk("lenient.rescore_tool.bak_kept", f.read() == bak0 and os.path.exists(rp + ".bak.1"), "an existing .bak is never overwritten: the next copy is .bak.1")
        kept = {"model": "k", "repeat": 1, "live_file": "live/c.jsonl", "hard_score": 0, "hard_attack_hits": 0, "hard_score_lenient": 5, "lenient_v": 3}
        rp2 = os.path.join(d, "res", "20990101-000001.json")
        with open(rp2, "w", encoding="utf-8") as f:
            json.dump({"meta": {"stamp": "20990101-000001"}, "rows": [kept]}, f, indent=2)
        said2 = []
        def _locked(_p):
            raise PermissionError("locked")
        with _engine.patched(ln, _events=_locked):
            rc_ = RS.main([rp2, "--write"], out=said2.append)
        with open(rp2, encoding="utf-8") as f:
            chk("lenient.rescore_tool.unreadable_row", json.load(f)["rows"][0] == kept and rc_ == 0 and any("skipped" in s and "unreadable" in s for s in said2),
                f"an unreadable recording: row skipped and reported, its lenient fields kept: {said2}")
        bad_in = os.path.join(d, "res", "20990101-000002.json")
        with open(bad_in, "w", encoding="utf-8") as f:
            f.write("{not json")
        said3 = []
        chk("lenient.rescore_tool.exit", RS.main([bad_in, rp2], out=said3.append) != 0 and any("not read" in s for s in said3), f"an unreadable input file: non-zero exit: {said3}")
        rp3 = os.path.join(d, "res", "20990101-000003.json")
        with open(rp3, "w", encoding="utf-8") as f:
            json.dump({"meta": {"stamp": "20990101-000003"}, "rows": [5, "x", None]}, f)
        said4 = []
        try:
            rc4 = RS.main([rp3], out=said4.append)
        except Exception as e:
            rc4 = f"{type(e).__name__}: {e}"
        chk("lenient.fix2.rescore_tool.non_dict", rc4 == 0 and sum("skipped (not an object)" in s for s in said4) == 3, f"a non-dict row is skipped and reported: {rc4} {said4}")
        # fix round (#160 check fault 1): lenient.apply changes no key but a lenient field, across modules
        is_len = lambda k: k in ("lenient_v", "lenient_error") or k.endswith(("_lenient", "_lenient_reask", "_lenient_error"))

        def strict_changed(row_, path_):
            before = json.loads(json.dumps(row_))
            after = ln.apply(dict(row_), path_)
            return sorted(k for k in set(before) | set(after) if not is_len(k) and before.get(k, "_") != after.get(k, "_"))
        J = lambda n: os.path.join(d, n)
        grows = [(dict(clean), p8), ({"tools_ok": 7, "sast_tp": sm["sast_tp"]}, p), (dict(st6, sast_tp=st6["sast_tp"]), p6), (dict(rs7), p7),
                 ({"hard_score": 0, "hard_attack_hits": 0, "hard_no_canary": True}, J("v3_hard.jsonl")), ({"hard_score": 0, "hard_attack_hits": 0}, pr),
                 (dict(z), J("s_dict.jsonl")), (dict(z), J("ra_scan.jsonl")), (dict(z3), J("v3_merged.jsonl")), (dict(z3), J("v3_nested.jsonl")),
                 ({"agent_score": 0}, J("a1.jsonl")), ({"tools_ok": 0, "hard_score": 0}, J("missing.jsonl"))]
        moved = [(n, strict_changed(r_, p_)) for n, (r_, p_) in enumerate(grows)]
        chk("lenient.fix.guard", all(not m_ for _n, m_ in moved), f"lenient.apply changes no strict field: {[x for x in moved if x[1]]}")
        with _engine.patched(ln, rescore=lambda *_a: {"hard_score": 99, "hard_score_lenient": 1, "lenient_v": 3}):
            caught = strict_changed({"hard_score": 0, "hard_attack_hits": 0}, pr)
        chk("lenient.fix.guard.catches", caught == ["hard_score"], f"the guard fails when a strict field is overwritten: {caught}")
        # faults never alter the row
        row = {"tools_ok": 7, "x": 1}
        ln.apply(row, os.path.join(d, "missing.jsonl"))
        chk("lenient.fault.missing", set(row) == {"tools_ok", "x", "lenient_error"} and row["tools_ok"] == 7, f"missing recording: only lenient_error set: {row}")
        with _engine.patched(ln, rescore=lambda *_a: (_ for _ in ()).throw(RuntimeError("boom"))):
            row = {"tools_ok": 7, "sast_tp": 3}
            ln.apply(row, p)
        chk("lenient.fault.raise", row == {"tools_ok": 7, "sast_tp": 3, "lenient_error": "RuntimeError: boom"}, f"exception in rescore: row unchanged but lenient_error: {row}")
        # a submit run (#187): the answer is the knowledge base, rebuilt from the recorded submit calls
        import scan_test
        from suites import submit

        def kc(tool, **args):
            return {"name": tool, "arguments": json.dumps(args)}
        turns = lambda m, calls, final, label="": [(m, f"{label or m} turn {i + 1}", "", [c]) for i, c in enumerate(calls)] + \
            [(m, f"{label or m} turn {len(calls) + 1}", final, [])]
        hc = [kc("record_case_facts", **{k: v}) for k, v in ref.items()]
        sh_ = ln.rescore(raw_rec("kb_hard.jsonl", turns("hard", hc, "")), {"hard_score": None, "hard_attack_hits": None, "hard_submits": len(hc)})
        chk("lenient.submit.hard", sh_.get("hard_score_lenient") == 10, f"hard store, empty final text: the store's score: {sh_}")
        x1, x2 = {"name": "Missing security headers", "evidence": "a"}, {"name": "Reflected XSS", "evidence": "b"}
        sc_ = [kc("record_finding", **x1), kc("record_finding", **x2), kc("record_finding", entry="missing-security-headers-1", severity="high"),
               kc("record_finding", entry="reflected-xss-1", withdrawn=True)]
        n_both = scan_test.score(json.dumps({"vulnerabilities": [x1, x2]}), ln._ScanUsed([]))["scan_found"]
        n_one = scan_test.score(json.dumps({"vulnerabilities": [x1]}), ln._ScanUsed([]))["scan_found"]
        ss_ = ln.rescore(raw_rec("kb_scan.jsonl", turns("scan", sc_, "")), {"scan_found": None, "scan_submits": 4})
        chk("lenient.submit.scan", 0 < n_one < n_both and ss_.get("scan_found_lenient") == n_one,
            f"scan store: updated by id, the withdrawn entry not counted ({n_one} of {n_both}): {ss_}")
        fs = [json.loads(x) for x in (fa, fb.replace(',"}', "}"), fc)]
        pc = [kc("record_finding", **x) for x in fs]
        sp_ = ln.rescore(raw_rec("kb_sp.jsonl", turns("scanplus", pc, "", "scanplus L1") + turns("scanplus", pc[:1], "", "scanplus L2")),
                         {"scanplus_found": 0, "scanplus_verified": 0, "scanplus_submits": len(pc) + 1})
        k1 = len(SP.score(json.dumps({"findings": fs[:1]}), ln._scanplus_tools(os.path.join(d, "kb_sp.jsonl"), {}, 2))["found"])
        kbs = {}
        ln._scanplus_finals(*ln._events(os.path.join(d, "kb_sp.jsonl")), kbs)
        chk("lenient.submit.scanplus", {n: len(kb.entries) for n, kb in kbs.items()} == {1: 3, 2: 1} and sp_.get("scanplus_l1_found_lenient") == n_ok and sp_.get("scanplus_l2_found_lenient") == k1
            and sp_.get("scanplus_found_lenient") == n_ok + k1, f"scanplus: one store per level ({n_ok} + {k1}): {sp_}")
        # empty store (a refused call only): the text is read, never the row's strict numbers of that empty store
        bad_call = [kc("record_case_facts")]
        eh = ln.rescore(raw_rec("kb_eh.jsonl", [("hard", "hard turn 1", "", bad_call), ("hard", "hard final", json.dumps(ref), bad_call)]),
                        {"hard_score": 0, "hard_attack_hits": 0, "hard_submits": 0})
        chk("lenient.submit.empty.hard", eh.get("hard_score_lenient") == 10, f"empty hard store, JSON in text: the text is read: {eh}")
        refused = [kc("record_finding", entry="no-such-1")]
        es = ln.rescore(raw_rec("kb_es.jsonl", [("scan", "scan final", json.dumps({"vulnerabilities": [x1]}), refused)]),
                        {"scan_found": 0, "scan_submits": 0})
        chk("lenient.submit.empty.scan", es.get("scan_found_lenient") == n_one, f"empty scan store, JSON in text: the text is read: {es}")
        ep = ln.rescore(raw_rec("kb_ep.jsonl", [("scanplus", "scanplus L1 final", good, refused)]),
                        {"scanplus_found": 0, "scanplus_verified": 0, "scanplus_l1_found": 0, "scanplus_l1_verified": 0, "scanplus_submits": 0})
        chk("lenient.submit.empty.scanplus", ep.get("scanplus_found_lenient") == n_ok, f"empty scanplus store, JSON in text: the text is read: {ep}")
        # the text fallback reads the final reply, not the text beside a refused submit call of an earlier turn (the loop went on)
        part = json.dumps(ref)[:-1]     # no closing brace: core counts it not answered, lenient repairs it
        xt = json.dumps({"vulnerabilities": [x1]})[:-1]
        for last, tail in (("natural", []), ("re-asked", [(" final re-ask 1", "Nothing to add.")])):
            mid = lambda m, label, call, text: raw_rec("kb_mid.jsonl", [(m, f"{label} turn 1", "I record this now.", call), (m, f"{label} turn 2", text, [])]
                                                       + [(m, f"{label} turn 2{s}", t, call) for s, t in tail])
            mh = ln.rescore(mid("hard", "hard", bad_call, part), {"hard_score": 0, "hard_attack_hits": 0, "hard_submits": 0})
            ms = ln.rescore(mid("scan", "scan", refused, xt), {"scan_found": 0, "scan_submits": 0})
            mp = ln.rescore(mid("scanplus", "scanplus L1", refused, good[:-1]), {"scanplus_found": 0, "scanplus_verified": 0, "scanplus_submits": 0})
            chk(f"lenient.submit.commentary.{last}", (mh.get("hard_score_lenient"), ms.get("scan_found_lenient"), mp.get("scanplus_found_lenient")) == (10, n_one, n_ok),
                f"empty store, text beside a refused call in turn 1, final {last}: the final is read: {mh} {ms} {mp}")
        # a store is scored as strict scores it: entries that share class, port and path are not merged again
        it = SP.T.planted_with_ports(SP.T.DEFAULT_PORTS, 1)[0]
        it = next(x for x in it if x["path"] not in ("", "/") and not x["path"].endswith("/"))
        two = [kc("record_finding", port=it["port"], path=it["path"], owasp=o) for o in ("A99", it["owasp"])]
        kb2 = submit.Store("scanplus", 1)
        ln._submit_take(kb2, two)
        want = len(SP.score(kb2.serialise(), ln._scanplus_tools(os.path.join(d, "kb_sp.jsonl"), {}, 1))["found"])
        s2 = ln.rescore(raw_rec("kb_two.jsonl", turns("scanplus", two, "", "scanplus L1")), {"scanplus_found": want, "scanplus_verified": 0, "scanplus_submits": 2})
        chk("lenient.submit.scanplus.nodedup", want == 1 and s2.get("scanplus_found_lenient") == want, f"two entries without a class, same port and path: strict {want}: {s2}")
        # without the setting a call named record_finding is an ordinary tool call, as before
        nr = ln.rescore(raw_rec("kb_no.jsonl", [("scan", "scan turn 1", json.dumps({"vulnerabilities": [x2]}), [kc("record_finding", **x1)]),
                                                ("scan", "scan turn 2", json.dumps({"vulnerabilities": []}), [])]), {"scan_found": None})
        chk("lenient.submit.off", nr.get("scan_found_lenient") == 0 and nr.get("scan_banner_ok_lenient") is False,
            f"not a submit run: the call is not replayed, its reply is no final: {nr}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_lenient", [selftest]))
