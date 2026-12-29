#!/usr/bin/env python3
"""Passkey e2e against the test Keycloak (ADR 0046), driven by scripts/e2e-testenv.sh.

Registers a passkey of the realm user `passkey-user` through Keycloak's login and required-action
pages with `sesa passkey create` (the attestation goes into the seeded vault item), then signs in
with the passwordless browser flow of the client `passkey-test`, once through the MCP server and
once through the CLI picker. Approvals are given by the headless CLI approver. Prints PASS/FAIL
lines, never keys or assertions; the exit code is the number of failures.

Environment: SESA, SESA_AGENT, W (scratch directory with mcp.in / mcp.out), SESA_PROBE_EXE.
"""

import base64
import html
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SESA = os.environ["SESA"]
WORK = os.environ["W"]
ORIGIN = "http://localhost:18081"
REALM = ORIGIN + "/realms/sesa"
CALLBACK = ORIGIN + "/passkey-callback"
RP = "localhost"
USER = "passkey-user"
PASSWORD = "sesa-test-only-passkey-user"
ITEM = "keycloak-passkey (test)"

fails = 0


def check(name, ok, why=""):
    global fails
    print(f"{'PASS' if ok else 'FAIL'}  passkey keycloak: {name}", flush=True)
    if not ok:
        fails += 1
        if why:
            print(f"      {why}", file=sys.stderr, flush=True)
    return ok


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Browser:
    """One Keycloak browser session."""

    def __init__(self):
        # Keycloak marks its cookies `Secure`; like browsers, send them to http://localhost.
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("http", "https"))
        jar = http.cookiejar.CookieJar(policy)
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)

    def request(self, url, data=None):
        """Follows redirects up to the client's callback: (status, final URL, page)."""
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        for _ in range(10):
            try:
                r = self.opener.open(url, body, timeout=30)
                return r.status, url, r.read().decode()
            except urllib.error.HTTPError as e:
                if e.code not in (302, 303):
                    return e.code, url, e.read().decode()
                url, body = urllib.parse.urljoin(url, e.headers["Location"]), None
                if url.startswith(CALLBACK):
                    return e.code, url, ""
        raise RuntimeError("too many redirects")

    def authorize(self, client, **extra):
        query = {"client_id": client, "response_type": "code", "scope": "openid", "redirect_uri": CALLBACK}
        return self.request(f"{REALM}/protocol/openid-connect/auth?{urllib.parse.urlencode(query | extra)}")


def got_code(url):
    return url.startswith(CALLBACK) and "code=" in url


def form_action(page, form_id):
    for tag in re.findall(r"<form\b[^>]*>", page):
        if re.search(rf'\bid="{form_id}"', tag):
            return html.unescape(re.search(r'\baction="([^"]*)"', tag).group(1))
    raise RuntimeError(f"no form {form_id} in the page")


def script_value(page, name):
    m = re.search(rf"\b{name}\s*:\s*[\"']([^\"']*)[\"']", page)
    if not m:
        raise RuntimeError(f"no {name} in the page script")
    return m.group(1)


def pending():
    r = subprocess.run([SESA, "pending", "--json"], capture_output=True, text=True, timeout=30)
    try:
        v = json.loads(r.stdout)
    except ValueError:
        return []
    return v if isinstance(v, list) else v.get("pending", [])


def wait_pending():
    for _ in range(300):
        p = pending()
        if p:
            return p[0]
        time.sleep(0.1)
    raise RuntimeError("no pending approval")


def decide(request, *args):
    r = subprocess.run([SESA, "decide", request["id"], "--approve", *args], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"decide failed: {r.stderr.strip()}")


def start(*args):
    return subprocess.Popen([SESA, "passkey", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish(proc):
    out, err = proc.communicate(timeout=90)
    if proc.returncode != 0:
        raise RuntimeError(f"sesa passkey failed ({proc.returncode}): {err.strip()}")
    return json.loads(out)


def get_args(challenge, origin=ORIGIN, item=ITEM):
    args = ["get", "--rp-id", RP, "--origin", origin, "--challenge", challenge, "--reason", "e2e-passkey"]
    return args + (["--item", item] if item else [])


def register():
    """Returns the credential id of the passkey registered at Keycloak and stored in ITEM."""
    b = Browser()
    _, _, page = b.authorize("passkey-register", kc_action="webauthn-register-passwordless")
    _, _, page = b.request(form_action(page, "kc-form-login"), {"username": USER, "password": PASSWORD})
    challenge = script_value(page, "challenge")
    proc = start(
        "create", "--rp-id", script_value(page, "rpId"), "--origin", ORIGIN, "--challenge", challenge,
        "--user-id", script_value(page, "userid"), "--user-name", script_value(page, "username"),
        "--item", ITEM, "--reason", "e2e-passkey",
    )
    request = wait_pending()
    shown = f"passkey-create {RP} {ORIGIN} {USER}" in json.dumps(request)
    check("registration asks for approval (passkey-create, origin, user)", shown)
    decide(request, "--duration", "once")
    reg = finish(proc)
    _, url, page = b.request(
        form_action(page, "register"),
        {
            "clientDataJSON": reg["client_data_json"],
            "attestationObject": reg["attestation_object"],
            "publicKeyCredentialId": reg["credential_id"],
            "authenticatorLabel": f"sesa e2e {secrets.token_hex(4)}",
            "transports": "internal",
            "authenticatorAttachment": "platform",
            "error": "",
        },
    )
    check("Keycloak accepts the attestation (authorization code)", got_code(url), alert(page))
    return reg["credential_id"]


def alert(page):
    """The error text of a Keycloak page."""
    m = re.search(r'class="[^"]*(?:alert__title|kc-feedback-text)[^"]*"[^>]*>(.*?)<', page, re.S)
    return m.group(1).strip() if m else ""


def login_page():
    """A new passwordless login up to the passkey step: (browser, page, challenge)."""
    b = Browser()
    _, _, page = b.authorize("passkey-test")
    _, _, page = b.request(form_action(page, "kc-form-login"), {"username": USER})
    if script_value(page, "rpId") != RP or 'name="password"' in page:
        raise RuntimeError("the login flow does not ask for a passkey")
    return b, page, script_value(page, "challenge")


def post_assertion(b, page, a, signature=None):
    return b.request(
        form_action(page, "webauth"),
        {
            "clientDataJSON": a["client_data_json"],
            "authenticatorData": a["authenticator_data"],
            "signature": signature or a["signature"],
            "credentialId": a["credential_id"],
            "userHandle": a.get("user_handle") or "",
            "error": "",
        },
    )


def mcp_call(request_id, arguments):
    message = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": "passkey_get", "arguments": arguments}}
    with open(f"{WORK}/mcp.in", "w", encoding="utf-8") as fifo:
        fifo.write(json.dumps(message) + "\n")


def mcp_result(request_id):
    for _ in range(300):
        with open(f"{WORK}/mcp.out", encoding="utf-8") as out:
            for line in out:
                if line.endswith("\n") and f'"id":{request_id}' in line:
                    v = json.loads(line)
                    if v.get("id") == request_id:
                        r = v["result"]
                        if r.get("isError"):
                            raise RuntimeError(f"mcp passkey_get failed: {r['content'][0]['text']}")
                        return r.get("structuredContent") or json.loads(r["content"][0]["text"].split("\n", 1)[1])
        time.sleep(0.1)
    raise RuntimeError("no MCP result")


def login_mcp(credential_id):
    b, page, challenge = login_page()
    mcp_call(40, {"rp_id": RP, "origin": ORIGIN, "challenge": challenge, "item": ITEM, "reason": "e2e-passkey"})
    request = wait_pending()
    check("sign-in asks for approval (passkey-get, origin)", f"passkey-get {RP} {ORIGIN}" in json.dumps(request))
    decide(request, "--duration", "once")
    a = mcp_result(40)
    check("MCP passkey_get signs with the registered credential", a["credential_id"] == credential_id)
    _, url, page = post_assertion(b, page, a)
    check("passwordless login with the sesa assertion succeeds (MCP)", got_code(url), alert(page))


def login_picker_and_tampered():
    b, page, challenge = login_page()
    proc = start(*get_args(challenge, item=None))
    request = wait_pending()
    decide(request, "--duration", "once", "--item", ITEM, "--map", "PASSKEY=passkey")
    a = finish(proc)
    raw = bytearray(base64.urlsafe_b64decode(a["signature"] + "==="))
    raw[-1] ^= 1
    bad = base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    status, url, page = post_assertion(b, page, a, signature=bad)
    check("Keycloak refuses a tampered signature", not got_code(url) and bool(alert(page)), f"status {status}")

    b, page, challenge = login_page()
    proc = start(*get_args(challenge, item=None))
    decide(wait_pending(), "--duration", "once", "--item", ITEM, "--map", "PASSKEY=passkey")
    _, url, page = post_assertion(b, page, finish(proc))
    check("passwordless login succeeds (CLI, item chosen in the picker)", got_code(url), alert(page))


def wrong_origin():
    _, _, challenge = login_page()
    for origin in ("http://localhost.example.org:18081", "https://sso.example.org", "http://127.0.0.1:18081"):
        proc = start(*get_args(challenge, origin=origin))
        out, _ = proc.communicate(timeout=60)
        refused = proc.returncode != 0 and "signature" not in out and not pending()
        check(f"sesa refuses the origin {origin} for rp_id {RP}", refused)


def stored_credential(credential_id):
    """A new SDK session (fresh login and sync from Vaultwarden) reads the stored fido2Credential."""
    env = os.environ | {"SESA_PROBE_ITEM": ITEM, "SESA_PROBE_CRED": credential_id}
    r = subprocess.run(
        [os.environ["SESA_PROBE_EXE"], "--ignored", "--exact", "probe_passkey", "--nocapture"],
        env=env, capture_output=True, text=True, timeout=300,
    )
    why = "\n".join(l[:300] for l in (r.stdout + r.stderr).splitlines() if "panic" in l or "PROBE" in l or "assert" in l)
    check("the item in Vaultwarden holds the passkey in Bitwarden's fido2Credential format", "PROBE-OK" in r.stdout, why)


try:
    cred = register()
    stored_credential(cred)
    login_mcp(cred)
    login_picker_and_tampered()
    wrong_origin()
except Exception as e:  # a broken page or a refused request ends the step
    check("flow completed", False, str(e))
sys.exit(fails)
