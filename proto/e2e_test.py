#!/usr/bin/env python3
"""HTTP-level end-to-end checks for the multi-account login. Pure stdlib.

Simulates browsers (one cookie jar each) following the OIDC authorization code flow against the
prototype environment (docker compose up; Keycloak realm "master", mock Scoutnet fixtures).
The theme renders pages with JavaScript, so pages are read from the `kcContext` the
Keycloak FreeMarker template embeds (pageId, url.loginAction, and the provider's attributes).

Run:  python3 proto/e2e_test.py      (KEYCLOAK_PORT, default 8180, selects Keycloak)
Exit code is non-zero if any check fails. Evidence is printed per check.
"""
import base64, hashlib, http.cookiejar, json, os, re, secrets, sys
import urllib.error, urllib.parse, urllib.request

KC = f"http://localhost:{os.environ.get('KEYCLOAK_PORT', '8180')}"
SCOUTNET = "http://localhost:8091"
REALM = "master"
# Client ids and their redirect URIs. FAM = account chooser flow, LED = self only flow.
FAM, LED = "familjeportalen", "ledarportalen"
REDIRECT = {FAM: "http://localhost:8081/", LED: "http://localhost:8082/", "account-console": f"{KC}/realms/{REALM}/account/"}
CB = REDIRECT[FAM]
# member number, password, display name, mock Scoutnet key
USERS = {"A": ("9100001", "losenA", "Förälder A", "forelder-a"), "B": ("9100002", "losenB", "Förälder B", "forelder-b")}
results = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Page:
    """An HTML page from Keycloak. The theme renders client-side, so we read the embedded kcContext."""

    def __init__(self, status, body):
        self.status, self.body = status, body
        m = re.search(r"const kcContext = (.*?);\nkcContext\.keycloakifyVersion", body, re.S)
        self.kc = {}
        if m:
            js = re.sub(r"^\s*/\*.*\*/\s*$", "", m.group(1), flags=re.M)  # comment lines
            js = re.sub(r'^\s*"\w+": function .*$', "", js, flags=re.M)  # one-line functions
            self.kc = json.loads(re.sub(r",(\s*[}\]])", r"\1", js), strict=False)  # trailing commas
        self.id = (re.search(r'kcContext\.pageId = "([^"]+)"', body) or [None, None])[1]
        self.action = self.kc.get("url", {}).get("loginAction")
        self.accounts = self.kc.get("accounts", [])

    def key_of(self, display_name):
        return next(a["key"] for a in self.accounts if a["displayName"] == display_name)


class LocalhostPolicy(http.cookiejar.DefaultCookiePolicy):
    """Real browsers treat http://localhost as a secure context and accept/send Secure cookies; urllib does not."""
    def return_ok_secure(self, cookie, request):
        return True
    def set_ok_secure(self, cookie, request):
        return True


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar(policy=LocalhostPolicy())
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def cookie(self, name):
        return [c.value for c in self.jar if c.name == name]

    def copy(self, skip=()):
        b = Browser()
        for c in self.jar:
            if c.name not in skip:
                b.jar.set_cookie(c)
        return b

    def set_cookie(self, name, value, path):
        self.jar.set_cookie(http.cookiejar.Cookie(0, name, value, None, False, "localhost", False, False, path, True, False, None, True, None, None, {}))

    def request(self, url, data=None, headers=None):
        req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data is not None else None, headers=headers or {})
        try:
            r = self.op.open(req)
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode("utf-8", "replace")

    def follow(self, url, data=None, stop=CB):
        """Follow redirects until `stop` (returns ('callback', params)) or an HTML page ('page', Page)."""
        for _ in range(20):
            if url.startswith(stop):
                u = urllib.parse.urlparse(url)
                return "callback", {k: v[0] for k, v in urllib.parse.parse_qs(u.query or u.fragment).items()}
            status, headers, body = self.request(url, data)
            data = None
            if status in (301, 302, 303, 307):
                url = urllib.parse.urljoin(url, headers["Location"])
                continue
            return "page", Page(status, body)
        raise RuntimeError("too many redirects")

    def authorize(self, client, prompt=None, login_hint=None):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.verifier, self.redirect = verifier, REDIRECT[client]
        q = dict(client_id=client, redirect_uri=self.redirect, response_type="code", scope="openid", state=secrets.token_hex(4),
                 nonce=secrets.token_hex(4), code_challenge=challenge, code_challenge_method="S256")
        if prompt: q["prompt"] = prompt
        if login_hint: q["login_hint"] = login_hint
        return self.follow(f"{KC}/realms/{REALM}/protocol/openid-connect/auth?" + urllib.parse.urlencode(q), stop=self.redirect)

    def post_form(self, page, extra):
        return self.follow(urllib.parse.urljoin(KC, page.action.replace("&amp;", "&")), data=extra, stop=self.redirect)

    def password_login(self, page, who):
        u, p, _, _ = USERS[who]
        return self.post_form(page, {"username": u, "password": p, "rememberMe": "on"})

    def exchange(self, client, code):
        status, _, body = self.request(f"{KC}/realms/{REALM}/protocol/openid-connect/token", data=dict(
            grant_type="authorization_code", code=code, client_id=client, redirect_uri=self.redirect, code_verifier=self.verifier))
        assert status == 200, (status, body)
        t = json.loads(body)
        t["id"], t["at"] = jwt(t["id_token"]), jwt(t["access_token"])
        return t

    def logout(self, id_token, client):
        q = urllib.parse.urlencode(dict(id_token_hint=id_token, post_logout_redirect_uri=REDIRECT[client], client_id=client))
        res = self.follow(f"{KC}/realms/{REALM}/protocol/openid-connect/logout?{q}", stop=REDIRECT[client])
        if res[0] == "page" and res[1].id == "logout-confirm.ftl":  # another account is the last used one
            kc = res[1].kc
            res = self.follow(urljoin(kc["url"]["logoutConfirmAction"]), data={"session_code": kc["logoutConfirm"]["code"], "confirmLogout": "Yes"}, stop=REDIRECT[client])
        return res


def urljoin(u):
    return urllib.parse.urljoin(KC, u.replace("&amp;", "&"))


def jwt(tok):
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def admin(path, method="GET"):
    data = urllib.parse.urlencode(dict(grant_type="password", client_id="admin-cli", username="admin", password="admin")).encode()
    tok = json.loads(urllib.request.urlopen(urllib.request.Request(f"{KC}/realms/master/protocol/openid-connect/token", data=data)).read())["access_token"]
    r = urllib.request.urlopen(urllib.request.Request(f"{KC}/admin/realms/{REALM}{path}", method=method, headers={"Authorization": "Bearer " + tok})).read()
    return json.loads(r) if r else None


def live_sessions():
    """All live user sessions of the realm as {username: [sessionId,...]}, via the admin API."""
    out = {}
    for c in admin("/clients"):
        for s in admin(f"/clients/{c['id']}/user-sessions"):
            if s["username"].endswith("@scoutnet"):
                out.setdefault(s["username"], set()).add(s["id"])
    return {k: sorted(v) for k, v in out.items()}


def mock(path):
    urllib.request.urlopen(urllib.request.Request(SCOUTNET + path, method="POST", data=b"{}")).read()


def reset():
    """Every scenario starts without sessions and with fresh Scoutnet tokens."""
    admin("/logout-all", "POST")
    mock("/admin/reset")


def check(name, ok, evidence=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (("\n       " + str(evidence).replace("\n", "\n       ")) if evidence != "" else ""))


def kind_of(res):
    """Classify the result of authorize/follow."""
    k, v = res
    if k == "callback":
        return "error:" + v["error"] if "error" in v else "code"
    if v.id == "account-chooser.ftl":
        eligible = [a for a in v.accounts if a["eligible"]]
        return "continue" if v.kc["singleAccount"] and len(eligible) == 1 else "chooser"
    if v.id == "login.ftl":
        return "password"
    return "page:" + str(v.id)


def login(b, who, client=FAM, **kw):
    """Obtain tokens for `who`, adding the account via the password form if needed."""
    res = b.authorize(client, **kw)
    while True:
        k = kind_of(res)
        if k == "code":
            return b.exchange(client, res[1]["code"])
        if k == "password":
            res = b.password_login(res[1], who)
        elif k in ("chooser", "continue"):
            res = b.post_form(res[1], {"action": "add"})
        else:
            raise RuntimeError(f"unexpected {k}: {res}")


def choose(b, page, who):
    return b.post_form(page, {"selectedAccount": page.key_of(USERS[who][2])})


def main():
    A, B = USERS["A"][2], USERS["B"][2]

    # ---------------------------------------------------------------- 1. two concurrent sessions
    print("== 1. Two concurrent user sessions in one browser")
    reset()
    b = Browser()
    ta = login(b, "A", FAM)
    check("A logs in at the chooser client (password form first: no accounts yet)", ta["at"]["preferred_username"].startswith("9100001"), f"username={ta['at']['preferred_username']} sid={ta['id'].get('sid')}")
    ident_after_a = b.cookie("KEYCLOAK_IDENTITY")
    res = b.authorize(LED, prompt="select_account")
    check("select_account at an unbound client shows the chooser with A, badge loggedIn, no 'add child'",
          kind_of(res) == "chooser" and [a["displayName"] for a in res[1].accounts] == [A] and res[1].accounts[0]["badge"] == "loggedIn"
          and res[1].kc["canAddChild"] is False and res[1].kc["mode"] == "self", kind_of(res))
    res = b.post_form(res[1], {"action": "add"})
    check("'Lägg till konto' shows the password form with a way back (addAccountBackUrl)", kind_of(res) == "password" and "/login-actions/restart?client_id=" in res[1].kc.get("addAccountBackUrl", ""),
          res[1].kc.get("addAccountBackUrl") if res[0] == "page" else res)
    back = b.follow(urljoin(res[1].kc["addAccountBackUrl"]), stop=REDIRECT[LED])
    check("  ...following the back link shows the chooser again (the original prompt=select_account is kept) and A stays signed in", kind_of(back) == "chooser" and "9100001@scoutnet" in live_sessions(), kind_of(back))
    res = b.post_form(back[1], {"action": "add"})
    res = b.password_login(res[1], "B")
    check("B logs in without 'different user already authenticated' error", kind_of(res) == "code", kind_of(res) if res[0] == "callback" else res[1].body[:300])
    tb = b.exchange(LED, res[1]["code"])
    sess = live_sessions()
    check("both sessions alive concurrently (admin API)", len(sess.get("9100001@scoutnet", [])) == 1 and len(sess.get("9100002@scoutnet", [])) == 1, json.dumps(sess))
    check("sessions have different ids", ta["id"]["sid"] != tb["id"]["sid"], f"A.sid={ta['id']['sid']} B.sid={tb['id']['sid']}")
    check("KEYCLOAK_IDENTITY now points to B (last used)", b.cookie("KEYCLOAK_IDENTITY") != ident_after_a and jwt(b.cookie("KEYCLOAK_IDENTITY")[-1]).get("sid") == tb["id"]["sid"])
    res = b.authorize(FAM)
    check("FAM (bound to A) is silent although KEYCLOAK_IDENTITY=B", kind_of(res) == "code", kind_of(res))
    t = b.exchange(FAM, res[1]["code"])
    check("  ...and receives A", t["id"]["sub"] == ta["id"]["sub"] and t["id"]["sid"] == ta["id"]["sid"], f"sub={t['id']['sub']}")
    res = b.authorize(LED)
    t2 = b.exchange(LED, res[1]["code"])
    check("LED (bound to B) is silent and receives B", t2["id"]["sub"] == tb["id"]["sub"], f"sub={t2['id']['sub']}")

    # ---------------------------------------------------------------- 2. prompt handling
    print("== 2. prompt / login_hint")
    res = b.authorize(FAM, prompt="select_account")
    check("prompt=select_account at a bound client shows the chooser (Keycloak does not short-circuit)",
          kind_of(res) == "chooser" and sorted(a["displayName"] for a in res[1].accounts) == [A, B] and res[1].kc["mode"] == "chooser", kind_of(res))
    res = choose(b, res[1], "B")
    tt = b.exchange(FAM, res[1]["code"]) if res[0] == "callback" else None
    check("choosing B updates the binding and returns B", tt is not None and tt["id"]["sub"] == tb["id"]["sub"], kind_of(res))
    res = b.authorize(FAM)
    check("  next plain login at FAM is silent B", kind_of(res) == "code" and b.exchange(FAM, res[1]["code"])["id"]["sub"] == tb["id"]["sub"])
    res = b.authorize("account-console", prompt="none")
    check("prompt=none, two accounts, no binding => account_selection_required", kind_of(res) == "error:account_selection_required", res[1] if res[0] == "callback" else kind_of(res))
    res = b.authorize(FAM, prompt="none")
    check("prompt=none with binding => code", kind_of(res) == "code", kind_of(res))
    res = b.authorize("account-console", login_hint="9100002")
    check("login_hint=9100002 selects B silently (no binding)", kind_of(res) == "code" and b.exchange("account-console", res[1]["code"])["id"]["sub"] == tb["id"]["sub"], kind_of(res))
    res = b.authorize("account-console", login_hint="9100001", prompt="none")
    check("prompt=none + login_hint=9100001 beats the binding => A", kind_of(res) == "code" and b.exchange("account-console", res[1]["code"])["id"]["sub"] == ta["id"]["sub"], kind_of(res))
    res = b.authorize(FAM, prompt="login")
    check("prompt=login => password form (existing sessions are not reused)", kind_of(res) == "password", kind_of(res))

    # ---------------------------------------------------------------- 3. security
    print("== 3. KEYCLOAK_IDENTITY is not trusted / cookie integrity")
    res = b.copy(skip=("SCOUTID_DEVICE",)).authorize(FAM)
    check("valid KEYCLOAK_IDENTITY but no device cookie => password form, no silent login", kind_of(res) == "password", kind_of(res))
    dev = b.cookie("SCOUTID_DEVICE")[-1]
    forged = b.copy(skip=("SCOUTID_DEVICE",))
    forged.set_cookie("SCOUTID_DEVICE", dev[:-4] + ("AAAA" if not dev.endswith("AAAA") else "BBBB"), f"/realms/{REALM}/")
    check("tampered device cookie signature => ignored (password form)", kind_of(forged.authorize(FAM)) == "password")
    parts = dev.split(".")
    payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    check("device cookie payload holds only session ids / methods / client ids", set(payload.keys()) == {"v", "a", "b"}, json.dumps(payload))

    # ---------------------------------------------------------------- 4. single account
    print("== 4. Single account, no binding => 'Fortsätt som'")
    reset()
    s = Browser()
    login(s, "A", FAM)
    res = s.authorize(LED)
    check("one eligible account, no binding => continue page", kind_of(res) == "continue" and res[1].accounts[0]["displayName"] == A, kind_of(res))
    res2 = choose(s, res[1], "A")
    check("'Fortsätt som' -> code for A", kind_of(res2) == "code", kind_of(res2))
    res = s.authorize("account-console")
    check("another unbound client => continue page again", kind_of(res) == "continue", kind_of(res))
    res = s.post_form(res[1], {"action": "add"})
    check("'Använd ett annat konto' => password form", kind_of(res) == "password", kind_of(res))
    n = Browser()
    check("no accounts at all => password form (never an empty chooser)", kind_of(n.authorize(FAM)) == "password")
    res = n.authorize(FAM, prompt="none")
    check("prompt=none and no accounts => login_required", kind_of(res) == "error:login_required", res[1] if res[0] == "callback" else kind_of(res))

    # ---------------------------------------------------------------- 5. logout
    print("== 5. Logout")
    reset()
    b = Browser()
    ta = login(b, "A", FAM)
    tb = login(b, "B", LED)
    check("setup: A and B live", len(live_sessions()) == 2, json.dumps(live_sessions()))
    res = b.logout(ta["id_token"], FAM)
    sess = live_sessions()
    check("RP-initiated logout with id_token_hint(A) ends only A (B was last used: Keycloak asks first)", res[0] == "callback" and list(sess) == ["9100002@scoutnet"], json.dumps(sess))
    check("B still silently usable at its client", kind_of(b.authorize(LED)) == "code")
    res = b.authorize(FAM)
    check("FAM (bound to dead A) => chooser (D7), listing only B", kind_of(res) == "chooser" and [a["displayName"] for a in res[1].accounts] == [B], kind_of(res))
    res = b.post_form(res[1], {"action": "logoutAll"})
    check("'Logga ut från alla konton' ends every session and shows the password form", live_sessions() == {} and kind_of(res) == "password", json.dumps(live_sessions()))
    check("  ...then prompt=none => login_required", kind_of(b.authorize(LED, prompt="none")) == "error:login_required")
    reset()
    b = Browser()
    login(b, "A", FAM)
    tb = login(b, "B", LED)
    b.logout(tb["id_token"], LED)
    check("logout of the last used account B leaves A alive and usable", list(live_sessions()) == ["9100001@scoutnet"] and kind_of(b.authorize(FAM)) == "code", json.dumps(live_sessions()))

    # ---------------------------------------------------------------- 6. session status iframe + account console
    print("== 6. Session status iframe and account console")
    reset()
    b = Browser()
    ta = login(b, "A", FAM)
    tb = login(b, "B", LED)
    h = lambda sid: base64.urlsafe_b64encode(hashlib.sha384(sid.encode()).digest()).rstrip(b"=").decode()
    res = b.authorize(FAM)
    ks = b.cookie("KEYCLOAK_SESSION")[-1]
    check("after A's silent login KEYCLOAK_SESSION = hash(A.sid)", ks == h(ta["id"]["sid"]) and res[1].get("session_state") == ta["id"]["sid"])
    b.authorize(LED)
    ks2 = b.cookie("KEYCLOAK_SESSION")[-1]
    check("B's silent login flips it to hash(B.sid): a session status iframe would report 'changed' (demo sites use none)", ks2 == h(tb["id"]["sid"]) and ks2 != ks)
    res = b.authorize("account-console")
    check("account console (no binding, two accounts) shows the chooser instead of silently using KEYCLOAK_IDENTITY (B)", kind_of(res) == "chooser" and res[1].kc["mode"] == "self", kind_of(res))
    res = choose(b, res[1], "A")
    tacc = b.exchange("account-console", res[1]["code"]) if res[0] == "callback" else None
    st, _, body = b.request(f"{KC}/realms/{REALM}/account/", headers={"Authorization": "Bearer " + (tacc or {}).get("access_token", ""), "Accept": "application/json"})
    check("account REST API answers for A although KEYCLOAK_IDENTITY=B", st == 200 and json.loads(body).get("username", "").startswith("9100001"), f"status={st}")

    # ---------------------------------------------------------------- 7. dead Scoutnet token
    print("== 7. Dead Scoutnet token => reconnect")
    reset()
    b = Browser()
    login(b, "A", FAM)
    check("silent login does a fresh profile fetch with the stored token (fetch interval 0)", kind_of(b.authorize(FAM, prompt="none")) == "code")
    mock("/admin/revoke-tokens/forelder-a")
    check("revoked token => silent attach refused (login_required)", kind_of(b.authorize(FAM, prompt="none")) == "error:login_required")
    res = b.authorize(LED)
    check("unbound client: the account is not offered as 'Fortsätt som' but as a chooser card with needsReconnect",
          kind_of(res) == "chooser" and res[1].accounts[0]["needsReconnect"] is True, kind_of(res))
    res = choose(b, res[1], "A")
    check("selecting it leads to that account's password form, username prefilled, way back offered",
          kind_of(res) == "password" and res[1].kc.get("addAccountBackUrl") and res[1].kc["login"]["username"] == "9100001", res[1].kc.get("login") if res[0] == "page" else res)
    res = b.password_login(res[1], "A")
    check("password login renews it and reuses the account's session (still one session)", kind_of(res) == "code" and len(live_sessions().get("9100001@scoutnet", [])) == 1, json.dumps(live_sessions()))
    check("  ...and the account works silently again", kind_of(b.authorize(FAM, prompt="none")) == "code")

    print()
    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
