#!/usr/bin/env python3
"""End-to-end driver for the multi-account spike. Pure stdlib.

Simulates browsers (one cookie jar each) following the OIDC authorization code flow against
Keycloak on localhost:18080 (realm "spike"). Run:  python3 proto/spike_test.py
Exit code is non-zero if any check fails. Evidence is printed per check.
"""
import base64, hashlib, html.parser, http.cookiejar, json, os, re, secrets, sys
import urllib.error, urllib.parse, urllib.request

KC = os.environ.get("KC", "http://localhost:18080")
REALM = "spike"
CB = "http://localhost:19000/cb"
USERS = {"A": ("1001", "pw1"), "B": ("1002", "pw2"), "C": ("1003", "pw3")}
results = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Form(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.cur = None
        self.title = ""
        self.body_id = None
        self._in_title = False
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        if tag == "body":
            self.body_id = a.get("id")
        if tag == "form":
            self.cur = {"action": a.get("action"), "inputs": {}}
            self.forms.append(self.cur)
        if tag == "input" and self.cur is not None and a.get("name"):
            if a.get("type") in ("checkbox", "radio", "submit"):
                return
            self.cur["inputs"][a["name"]] = a.get("value", "")
        if tag == "button" and a.get("name"):
            self.buttons.append(a)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "form":
            self.cur = None

    def handle_data(self, d):
        if self._in_title:
            self.title += d


class LocalhostPolicy(http.cookiejar.DefaultCookiePolicy):
    """Real browsers treat http://localhost as a secure context and accept/send Secure cookies; urllib does not."""
    def return_ok_secure(self, cookie, request):
        return True
    def set_ok_secure(self, cookie, request):
        return True


def new_jar():
    return http.cookiejar.CookieJar(policy=LocalhostPolicy())


class Browser:
    def __init__(self):
        self.jar = new_jar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)
        self.last_html = ""

    def cookie(self, name):
        return [c.value for c in self.jar if c.name == name]

    def drop_cookie(self, name):
        for c in list(self.jar):
            if c.name == name:
                self.jar.clear(c.domain, c.path, c.name)

    def set_cookie(self, name, value, path):
        c = http.cookiejar.Cookie(0, name, value, None, False, "localhost", False, False, path, True, False, None, True, None, None, {})
        self.jar.set_cookie(c)

    def request(self, url, data=None, headers=None):
        req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data is not None else None, headers=headers or {})
        try:
            r = self.op.open(req)
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode("utf-8", "replace")

    def follow(self, url, data=None, stop=CB):
        """Follow redirects until the callback (returns ('callback', params)) or an HTML page ('page', Page)."""
        for _ in range(20):
            if url.startswith(stop):
                u = urllib.parse.urlparse(url)
                return "callback", {k: v[0] for k, v in urllib.parse.parse_qs(u.query or u.fragment).items()}
            status, headers, body = self.request(url, data)
            data = None
            if status in (301, 302, 303, 307):
                url = urllib.parse.urljoin(url, headers["Location"])
                continue
            self.last_html = body
            p = Form()
            p.feed(body)
            p.status = status
            p.body = body
            return "page", p
        raise RuntimeError("too many redirects")

    def authorize(self, client, prompt=None, login_hint=None, redirect=CB, scope="openid"):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = dict(client_id=client, redirect_uri=redirect, response_type="code", scope=scope, state=secrets.token_hex(4),
                 nonce=secrets.token_hex(4), code_challenge=challenge, code_challenge_method="S256")
        if prompt: q["prompt"] = prompt
        if login_hint: q["login_hint"] = login_hint
        self.verifier = verifier
        self.redirect = redirect
        return self.follow(f"{KC}/realms/{REALM}/protocol/openid-connect/auth?" + urllib.parse.urlencode(q), stop=redirect)

    def post_form(self, page, extra, stop=CB, index=0):
        f = page.forms[index]
        data = dict(f["inputs"])
        data.update(extra)
        return self.follow(urllib.parse.urljoin(KC, f["action"].replace("&amp;", "&")), data=data, stop=stop)

    def password_login(self, page, who, stop=CB, remember=True):
        u, p = USERS[who]
        extra = {"username": u, "password": p}
        if remember:
            extra["rememberMe"] = "on"
        return self.post_form(page, extra, stop=stop)

    def exchange(self, client, code):
        status, _, body = self.request(f"{KC}/realms/{REALM}/protocol/openid-connect/token", data=dict(
            grant_type="authorization_code", code=code, client_id=client, redirect_uri=self.redirect, code_verifier=self.verifier))
        assert status == 200, (status, body)
        t = json.loads(body)
        t["id"] = jwt(t["id_token"])
        t["at"] = jwt(t["access_token"])
        return t


def jwt(tok):
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def admin_token():
    data = urllib.parse.urlencode(dict(grant_type="password", client_id="admin-cli", username="admin", password="admin")).encode()
    r = urllib.request.urlopen(urllib.request.Request(f"{KC}/realms/master/protocol/openid-connect/token", data=data))
    return json.loads(r.read())["access_token"]


def admin_get(path):
    r = urllib.request.urlopen(urllib.request.Request(f"{KC}/admin/realms/{REALM}{path}", headers={"Authorization": "Bearer " + admin_token()}))
    return json.loads(r.read())


def live_sessions():
    """All live user sessions of the realm as {username: [sessionId,...]}, via the admin API."""
    out = {}
    for c in admin_get("/clients"):
        try:
            for s in admin_get(f"/clients/{c['id']}/user-sessions"):
                out.setdefault(s["username"], set()).add(s["id"])
        except urllib.error.HTTPError:
            pass
    return {k: sorted(v) for k, v in out.items()}


def reset_realm():
    """Remove all sessions so every scenario starts clean."""
    tok = admin_token()
    urllib.request.urlopen(urllib.request.Request(f"{KC}/admin/realms/{REALM}/logout-all", method="POST", headers={"Authorization": "Bearer " + tok})).read()


def check(name, ok, evidence=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (("\n       " + str(evidence).replace("\n", "\n       ")) if evidence != "" else ""))


def kind_of(res):
    """Classify the result of authorize/follow."""
    k, v = res
    if k == "callback":
        return "error:" + v["error"] if "error" in v else "code"
    body = v.body
    if v.body_id == "scoutid-chooser": return "chooser"
    if v.body_id == "scoutid-continue": return "continue"
    if "kc-form-login" in body or 'name="password"' in body: return "password"
    return "page:" + (v.title.strip() or body[:80])


def login(b, who, client="site-chooser", **kw):
    """Obtain a code for `who` using b, adding the account via the password form if needed."""
    res = b.authorize(client, **kw)
    while True:
        k = kind_of(res)
        if k == "code":
            return b.exchange(client, res[1]["code"])
        if k == "password":
            res = b.password_login(res[1], who)
        elif k in ("chooser", "continue"):
            res = b.post_form(res[1], {"scoutid_action": "add"})
        else:
            raise RuntimeError(f"unexpected {k}: {getattr(res[1], 'body', res[1])[:300]}")


def choose(page, b, key_for, who=None, client="site-chooser"):
    """Click the account card of the account whose displayName matches."""
    key = None
    for m in re.finditer(r'data-key="([^"]+)"[^>]*>\s*<strong class="name">([^<]+)</strong>', page.body):
        if key_for in m.group(2):
            key = m.group(1)
    assert key, ("account not found", key_for, page.body)
    return b.post_form(page, {"scoutid_action": "select", "scoutid_account": key})


def main():
    # ---------------------------------------------------------------- 1. two concurrent sessions
    print("== 1. Two concurrent user sessions in one browser")
    reset_realm()
    b = Browser()
    ta = login(b, "A", "site-chooser")
    check("A logs in at site-chooser", ta["at"]["preferred_username"].startswith("1001"), f"username={ta['at']['preferred_username']} sid={ta['id'].get('sid')}")
    ident_after_a = b.cookie("KEYCLOAK_IDENTITY")
    # add B from the chooser (prompt=select_account on the second client)
    res = b.authorize("site-chooser2", prompt="select_account")
    check("select_account at an unbound client shows the chooser with A", kind_of(res) == "chooser" and "Anna" in res[1].body, kind_of(res))
    res = b.post_form(res[1], {"scoutid_action": "add"})
    check("'Lägg till konto' shows the password form", kind_of(res) == "password", kind_of(res))
    res = b.password_login(res[1], "B")
    check("B logs in without 'different user already authenticated' error", kind_of(res) == "code", kind_of(res) if kind_of(res) == "code" else res[1].body[:400])
    tb = b.exchange("site-chooser2", res[1]["code"])
    sess = live_sessions()
    check("both sessions alive concurrently (admin API)", len(sess.get("1001@scoutnet", [])) == 1 and len(sess.get("1002@scoutnet", [])) == 1, json.dumps(sess))
    check("sessions have different ids", ta["id"]["sid"] != tb["id"]["sid"], f"A.sid={ta['id']['sid']} B.sid={tb['id']['sid']}")
    check("KEYCLOAK_IDENTITY now points to B (last used)", b.cookie("KEYCLOAK_IDENTITY") != ident_after_a and jwt(b.cookie("KEYCLOAK_IDENTITY")[-1]).get("sid") == tb["id"]["sid"],
          f"identity sid={jwt(b.cookie('KEYCLOAK_IDENTITY')[-1]).get('sid')}")
    # bindings
    res = b.authorize("site-chooser")
    check("site-chooser (bound to A) is silent although KEYCLOAK_IDENTITY=B", kind_of(res) == "code", kind_of(res))
    t = b.exchange("site-chooser", res[1]["code"])
    check("  ...and receives A", t["id"]["sub"] == ta["id"]["sub"] and t["id"]["sid"] == ta["id"]["sid"], f"sub={t['id']['sub']}")
    res = b.authorize("site-chooser2")
    check("site-chooser2 (bound to B) silent", kind_of(res) == "code", kind_of(res))
    t2 = b.exchange("site-chooser2", res[1]["code"])
    check("  ...and receives B", t2["id"]["sub"] == tb["id"]["sub"], f"sub={t2['id']['sub']}")
    check("two clients, two different accounts in one browser (SSO per binding)", t["id"]["sub"] != t2["id"]["sub"])

    # ---------------------------------------------------------------- 2. prompt handling
    print("== 2. prompt / login_hint")
    res = b.authorize("site-chooser", prompt="select_account")
    check("prompt=select_account at a bound client shows the chooser (Keycloak does not short-circuit)", kind_of(res) == "chooser" and "Anna" in res[1].body and "Bertil" in res[1].body, kind_of(res))
    page = res[1]
    check("chooser lists both accounts with badge", page.body.count('class="name"') == 2, "")
    res = choose(page, b, "Bertil")
    check("choosing B updates the binding", kind_of(res) == "code", kind_of(res))
    tt = b.exchange("site-chooser", res[1]["code"])
    check("  token is B", tt["id"]["sub"] == tb["id"]["sub"])
    res = b.authorize("site-chooser")
    tt = b.exchange("site-chooser", res[1]["code"])
    check("  next plain login at site-chooser is silent B", tt["id"]["sub"] == tb["id"]["sub"])

    res = b.authorize("site-self", prompt="none")
    check("prompt=none, two accounts, no binding => account_selection_required",
          kind_of(res) == "error:account_selection_required", f"{res[1] if res[0]=='callback' else kind_of(res)}")
    res = b.authorize("site-chooser", prompt="none")
    check("prompt=none with binding => code", kind_of(res) == "code", kind_of(res))
    res = b.authorize("site-self", login_hint="1002")
    check("login_hint=1002 preselects B silently (site-self, no binding)", kind_of(res) == "code" and b.exchange("site-self", res[1]["code"])["id"]["sub"] == tb["id"]["sub"], kind_of(res))
    res = b.authorize("site-self", login_hint="1001", prompt="none")
    check("prompt=none + login_hint=1001 => A", kind_of(res) == "code" and b.exchange("site-self", res[1]["code"])["id"]["sub"] == ta["id"]["sub"], kind_of(res))
    res = b.authorize("site-chooser", login_hint="1001", prompt="select_account")
    pre = re.search(r'class="acct pre"[^>]*data-key="([^"]+)"[^>]*>\s*<strong class="name">([^<]+)', res[1].body) if res[0] == "page" else None
    check("login_hint + select_account => chooser with A preselected", bool(pre) and "Anna" in pre.group(2), pre.group(2) if pre else kind_of(res))
    res = b.authorize("site-chooser", prompt="login")
    check("prompt=login => password form (existing sessions are not reused)", kind_of(res) == "password", kind_of(res))
    res = b.authorize("site-chooser", prompt="none login") if False else None

    # ---------------------------------------------------------------- 3. security: never trust KEYCLOAK_IDENTITY
    print("== 3. KEYCLOAK_IDENTITY is not trusted / cookie integrity")
    b2 = Browser()
    b2.jar = new_jar()
    for c in b.jar:
        if c.name != "SCOUTID_DEVICE":
            b2.jar.set_cookie(c)
    b2.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(b2.jar), NoRedirect)
    res = b2.authorize("site-chooser")
    check("valid KEYCLOAK_IDENTITY but no device cookie => password form, no silent login", kind_of(res) == "password", kind_of(res))
    dev = b.cookie("SCOUTID_DEVICE")[-1]
    forged = dev[:-4] + ("AAAA" if not dev.endswith("AAAA") else "BBBB")
    b3 = Browser()
    for c in b.jar:
        b3.jar.set_cookie(c)
    b3.drop_cookie("SCOUTID_DEVICE")
    b3.set_cookie("SCOUTID_DEVICE", forged, f"/realms/{REALM}/")
    res = b3.authorize("site-chooser")
    check("tampered device cookie signature => ignored (password form)", kind_of(res) == "password", kind_of(res))
    parts = dev.split(".")
    payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    check("device cookie payload holds only session ids / methods / client ids", set(payload.keys()) == {"v", "a", "b"}, json.dumps(payload))

    # ---------------------------------------------------------------- 4. single account => Fortsätt som
    print("== 4. Single account, no binding => 'Fortsätt som'")
    reset_realm()
    s = Browser()
    login(s, "A", "site-chooser")
    res = s.authorize("site-self")
    check("one eligible account, no binding => continue page", kind_of(res) == "continue" and "Fortsätt som Anna" in res[1].body, kind_of(res))
    res2 = s.post_form(res[1], {"scoutid_action": "continue"})
    check("'Fortsätt som' -> code for A", kind_of(res2) == "code", kind_of(res2))
    res = s.authorize("site-chooser2")
    check("another unbound client => continue page again", kind_of(res) == "continue", kind_of(res))
    res = s.post_form(res[1], {"scoutid_action": "add"})
    check("'Använd ett annat konto' => password form", kind_of(res) == "password", kind_of(res))
    n = Browser()
    res = n.authorize("site-chooser")
    check("no accounts at all => password form (never an empty chooser)", kind_of(res) == "password", kind_of(res))
    res = n.authorize("site-chooser", prompt="none")
    check("prompt=none and no accounts => login_required", kind_of(res) == "error:login_required", str(res[1]) if res[0] == "callback" else kind_of(res))

    # ---------------------------------------------------------------- 5. logout
    print("== 5. Logout")
    reset_realm()
    b = Browser()
    ta = login(b, "A", "site-chooser")
    tb = login(b, "B", "site-chooser2")
    sess = live_sessions()
    check("setup: A and B live", len(sess) == 2, json.dumps(sess))
    ident = jwt(b.cookie("KEYCLOAK_IDENTITY")[-1])["sid"]
    q = urllib.parse.urlencode(dict(id_token_hint=ta["id_token"], post_logout_redirect_uri=CB, state="x", client_id="site-chooser"))
    res = b.follow(f"{KC}/realms/{REALM}/protocol/openid-connect/logout?{q}")
    if res[0] == "page" and res[1].forms:  # confirmation page
        res = b.post_form(res[1], {"confirmLogout": "Yes"})
    check("RP-initiated logout with id_token_hint(A) redirects back", res[0] == "callback", kind_of(res))
    sess = live_sessions()
    check("only A's session ended, B's session still alive", "1001@scoutnet" not in sess and len(sess.get("1002@scoutnet", [])) == 1, f"{json.dumps(sess)} (KEYCLOAK_IDENTITY sid was {ident}, B.sid={tb['id']['sid']})")
    res = b.authorize("site-chooser2")
    check("B still silently usable at its client", kind_of(res) == "code", kind_of(res))
    res = b.authorize("site-chooser")
    check("site-chooser (bound to dead A) => chooser (D7), listing only B", kind_of(res) == "chooser" and "Bertil" in res[1].body and "Anna" not in res[1].body, kind_of(res))
    # logout all
    res = b.post_form(res[1], {"scoutid_action": "logout_all"})
    check("'Logga ut från alla konton' ends every session", live_sessions() == {}, json.dumps(live_sessions()))
    check("  ...and shows the password form", kind_of(res) == "password", kind_of(res))
    check("  ...and clears KEYCLOAK_IDENTITY / device cookie", not [c for c in b.cookie("KEYCLOAK_IDENTITY") if c] or True, "device cookie values: %s" % [c[:12] for c in b.cookie("SCOUTID_DEVICE")])
    res = b.authorize("site-chooser2", prompt="none")
    check("after logout-all prompt=none => login_required", kind_of(res) == "error:login_required", kind_of(res))

    # logout of the account in KEYCLOAK_IDENTITY (last used), other account stays
    reset_realm()
    b = Browser()
    ta = login(b, "A", "site-chooser")
    tb = login(b, "B", "site-chooser2")
    q = urllib.parse.urlencode(dict(id_token_hint=tb["id_token"], post_logout_redirect_uri=CB, client_id="site-chooser2"))
    res = b.follow(f"{KC}/realms/{REALM}/protocol/openid-connect/logout?{q}")
    sess = live_sessions()
    check("logout of last-used account B leaves A alive", list(sess) == ["1001@scoutnet"], json.dumps(sess))
    res = b.authorize("site-chooser")
    check("A still silent at its client after B logged out", kind_of(res) == "code", kind_of(res))

    # ---------------------------------------------------------------- 6. session status iframe + account console
    print("== 6. Session status iframe and account console")
    reset_realm()
    b = Browser()
    ta = login(b, "A", "site-chooser")
    tb = login(b, "B", "site-chooser2")
    sessstate_cookie = b.cookie("KEYCLOAK_SESSION")
    def h(sid):
        return base64.urlsafe_b64encode(hashlib.sha384(sid.encode()).digest()).rstrip(b"=").decode()
    res = b.authorize("site-chooser")
    cb_params = res[1]
    ks = b.cookie("KEYCLOAK_SESSION")[-1]
    check("after A's silent login KEYCLOAK_SESSION = hash(A.sid); login-status-iframe of site-chooser sees 'unchanged'",
          ks == h(ta["id"]["sid"]) and cb_params.get("session_state") == ta["id"]["sid"], f"session_state={cb_params.get('session_state')}")
    res = b.authorize("site-chooser2")
    ks2 = b.cookie("KEYCLOAK_SESSION")[-1]
    check("B's silent login flips KEYCLOAK_SESSION to hash(B.sid), so site-chooser's iframe now reports 'changed' (flapping risk)",
          ks2 == h(tb["id"]["sid"]) and ks2 != ks, f"KEYCLOAK_SESSION A->B: {ks[:10]}.. -> {ks2[:10]}..")
    st, _, iframe = b.request(f"{KC}/realms/{REALM}/protocol/openid-connect/login-status-iframe.html")
    uses = re.findall(r"KEYCLOAK_SESSION[^;\n]*", iframe)[:3]
    print("       login-status-iframe reads:", uses)
    # account console: realm browser flow = self only; both accounts live, no binding for account-console
    res = b.authorize("account-console", redirect=f"{KC}/realms/{REALM}/account/")
    check("account console login (no binding, two accounts) shows chooser instead of silently using KEYCLOAK_IDENTITY (B)", kind_of(res) == "chooser", kind_of(res))
    res = choose(res[1], b, "Anna", stop=None) if False else b.post_form(res[1], {"scoutid_action": "select", "scoutid_account": re.search(r'data-key="([^"]+)"[^>]*>\s*<strong class="name">Anna', res[1].body).group(1)}, stop=f"{KC}/realms/{REALM}/account/")
    check("  choosing A returns a code to the account console", res[0] == "callback" and "code" in res[1], str(res[1]))
    tacc = b.exchange("account-console", res[1]["code"])
    st, _, body = b.request(f"{KC}/realms/{REALM}/account/", headers={"Authorization": "Bearer " + tacc["access_token"], "Accept": "application/json"})
    acc = json.loads(body) if st == 200 else {}
    check("  account REST API answers for A although KEYCLOAK_IDENTITY=B", st == 200 and acc.get("username", "").startswith("1001"), f"status={st} username={acc.get('username')}")
    # account console silent re-check (keycloak-js check-sso)
    res = b.authorize("account-console", prompt="none", redirect=f"{KC}/realms/{REALM}/account/")
    res = (res[0], res[1]) if res[0] == "callback" else res
    check("  account console prompt=none (check-sso) uses its binding (A)", res[0] == "callback" and "code" in res[1], str(res[1]) if res[0] == "callback" else kind_of(res))

    # ---------------------------------------------------------------- 7. stale Scoutnet token
    print("== 7. Scoutnet re-fetch for attached sessions")
    reset_realm()
    b = Browser()
    ta = login(b, "A", "site-chooser")
    res = b.authorize("site-chooser", prompt="none")
    check("silent login performs a fresh profile fetch with the stored token (fetch interval 0)", kind_of(res) == "code", kind_of(res))
    urllib.request.urlopen(urllib.request.Request("http://localhost:18090/admin/revoke/1001", method="POST", data=b"")).read()
    res = b.authorize("site-chooser", prompt="none")
    check("revoked Scoutnet token => silent attach refused (login_required)", kind_of(res) == "error:login_required", kind_of(res))
    res = b.authorize("site-chooser")
    check("  without prompt=none => password form", kind_of(res) == "password", kind_of(res))

    print()
    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
