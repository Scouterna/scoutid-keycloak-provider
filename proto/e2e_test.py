#!/usr/bin/env python3
"""HTTP-level end-to-end checks for the multi-account login. Pure stdlib.

Simulates browsers (one cookie jar each) following the OIDC authorization code flow against the
prototype environment (docker compose up; Keycloak realm "master", mock Scoutnet fixtures).
The theme renders pages with JavaScript, so pages are read from the `kcContext` the
Keycloak FreeMarker template embeds (pageId, url.loginAction, and the provider's attributes).

Run:  python3 proto/e2e_test.py      (KEYCLOAK_PORT, default 8180, selects Keycloak)
Exit code is non-zero if any check fails. Evidence is printed per check.
"""
import base64, hashlib, html, http.cookiejar, json, os, re, secrets, sys, time
import urllib.error, urllib.parse, urllib.request

KC = f"http://localhost:{os.environ.get('KEYCLOAK_PORT', '8180')}"
SCOUTNET = "http://localhost:8091"
REALM = "master"
# Client ids and their redirect URIs. FAM = account chooser flow, LED = self only flow.
FAM, LED = "familjeportalen", "ledarportalen"
REDIRECT = {FAM: "http://localhost:8081/", LED: "http://localhost:8082/", "account-console": f"{KC}/realms/{REALM}/account/",
            "security-admin-console": f"{KC}/admin/master/console/", "noscope": "http://localhost:8081/"}
CB = REDIRECT[FAM]
# member number, password, display name, mock Scoutnet key
USERS = {"A": ("9100001", "losenA", "Förälder A", "forelder-a"), "B": ("9100002", "losenB", "Förälder B", "forelder-b")}
PNR_A = "190001010001"   # Förälder A's personnummer (fixtures). It must never show up in stored data, events or pages.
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

    def authorize(self, client, prompt=None, login_hint=None, **extra):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.verifier, self.redirect = verifier, REDIRECT[client]
        q = dict(client_id=client, redirect_uri=self.redirect, response_type="code", scope="openid", state=secrets.token_hex(4),
                 nonce=secrets.token_hex(4), code_challenge=challenge, code_challenge_method="S256")
        if prompt: q["prompt"] = prompt
        if login_hint: q["login_hint"] = login_hint
        q.update(extra)
        return self.follow(f"{KC}/realms/{REALM}/protocol/openid-connect/auth?" + urllib.parse.urlencode(q), stop=self.redirect)

    def post_form(self, page, extra):
        return self.follow(urllib.parse.urljoin(KC, page.action.replace("&amp;", "&")), data=extra, stop=self.redirect)

    def password_login(self, page, who, username=None, remember=True):
        u, p, _, _ = USERS[who]
        form = {"username": username or u, "password": p}
        if remember:
            form["rememberMe"] = "on"
        return self.post_form(page, form)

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


def admin(path, method="GET", body=None):
    data = urllib.parse.urlencode(dict(grant_type="password", client_id="admin-cli", username="admin", password="admin")).encode()
    tok = json.loads(urllib.request.urlopen(urllib.request.Request(f"{KC}/realms/master/protocol/openid-connect/token", data=data)).read())["access_token"]
    headers = {"Authorization": "Bearer " + tok}
    if body is not None:
        headers["Content-Type"] = "application/json"
    r = urllib.request.urlopen(urllib.request.Request(f"{KC}/admin/realms/{REALM}{path}", method=method, headers=headers,
                                                      data=json.dumps(body).encode() if body is not None else None)).read()
    return json.loads(r) if r else None


def set_fetch_interval(minutes):
    """The chooser flows ask Scoutnet for an account at most this often (the prototype config says 60); tests that need a fresh check set 0."""
    for flow in ("ScoutID self only", "ScoutID account chooser"):
        executions = admin(f"/authentication/flows/{urllib.parse.quote(flow)}/executions")
        config_id = next(e["authenticationConfig"] for e in executions if e["providerId"] == "scoutid-account-chooser")
        config = admin(f"/authentication/config/{config_id}")
        config["config"]["scoutnet.fetch.interval.minutes"] = str(minutes)
        admin(f"/authentication/config/{config_id}", "PUT", config)


def mock_state():
    return json.loads(urllib.request.urlopen(SCOUTNET + "/admin/state").read())


def persons():
    """The person users (username ...@eid) of the realm."""
    return [u for u in admin("/users?search=*%40eid&briefRepresentation=false&max=100") or [] if u["username"].endswith("@eid")]


def delete_users(suffix):
    for u in admin(f"/users?search=*{suffix}&max=200") or []:
        if u["username"].endswith(suffix):
            admin(f"/users/{u['id']}", "DELETE")


def live_sessions():
    """All live user sessions of the realm as {username: [sessionId,...]}, via the admin API."""
    out = {}
    for c in admin("/clients"):
        for s in admin(f"/clients/{c['id']}/user-sessions"):
            if s["username"].endswith("@scoutnet"):
                out.setdefault(s["username"], set()).add(s["id"])
    return {k: sorted(v) for k, v in out.items()}


def mock(path, body=b"{}"):
    urllib.request.urlopen(urllib.request.Request(SCOUTNET + path, method="POST", data=body)).read()


def reset():
    """Every scenario starts without sessions, person users, member users (and their stored tokens) and audit events, with the link endpoint off."""
    admin("/logout-all", "POST")
    delete_users("@eid")
    delete_users("@scoutnet")
    admin("/events", "DELETE")
    mock("/admin/reset")
    mock("/admin/link-endpoint", b'{"enabled":false}')


def link_endpoint(on):
    mock("/admin/link-endpoint", json.dumps({"enabled": on}).encode())


def audit_events():
    """Audit events (custom event details) as [{scoutid_event, ...details}], newest first."""
    return [dict(e.get("details", {}), type=e["type"]) for e in admin("/events?type=CUSTOM_REQUIRED_ACTION&max=500")]


def check(name, ok, evidence=""):
    results.append(bool(ok))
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
    return choose_name(b, page, USERS[who][2])


def choose_name(b, page, display_name):
    return b.post_form(page, {"selectedAccount": page.key_of(display_name)})


def to_login_page(b, client=FAM, **kw):
    """The ScoutID login page (S1), going through the chooser's 'add account' if the browser has accounts."""
    res = b.authorize(client, **kw)
    if kind_of(res) == "code":  # silently logged in: ask for the chooser instead
        res = b.authorize(client, **dict(kw, prompt="select_account"))
    if kind_of(res) in ("chooser", "continue"):
        res = b.post_form(res[1], {"action": "add"})
    assert kind_of(res) == "password", kind_of(res)
    return res


def eid(b, alias, username, client=FAM, **kw):
    """Log in with the fake e-ID `alias` ('bankid' or 'freja'); returns the next result (callback or page)."""
    page = to_login_page(b, client, **kw)[1]
    provider = {p["alias"]: p for p in page.kc["social"]["providers"]}[alias]
    res = b.follow(urljoin(provider["loginUrl"]), stop=b.redirect)
    form = re.search(r'action="([^"]*login-actions/authenticate[^"]*)"', res[1].body) if res[0] == "page" else None
    if form is None:  # the browser still has a session at the fake e-ID: no credentials asked
        return res
    return b.follow(html.unescape(form.group(1)), data={"username": username, "password": username}, stop=b.redirect)


def code_token(b, res, client=FAM):
    assert res[0] == "callback" and "code" in res[1], kind_of(res) if res[0] == "page" else res
    return b.exchange(client, res[1]["code"])


def person_of(username_prefix):
    return next((u for u in persons() if u["username"].startswith(username_prefix)), None)


def device_accounts(b):
    """[(session id, method)] of the signed device cookie of this browser (payload only, signature not checked)."""
    part = b.cookie("SCOUTID_DEVICE")[-1].split(".")[1]
    return [tuple(a) for a in json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["a"]]


def phase2():
    A, B1, B2 = USERS["A"][2], "Barn 1", "Barn 2"

    # ---------------------------------------------------------------- 8. F10 connect yourself, person user, username lifecycle
    print("== 8. e-ID login, connect yourself (F10), person user and username lifecycle")
    reset()
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    pg = res[1]
    check("first e-ID login (no self link yet) shows 'connect yourself' with the masked personnummer only",
          kind_of(res) == "page:connect-self.ftl" and pg.kc["maskedPersonnummer"] == "19000101-••••" and PNR_A not in pg.body, pg.kc.get("maskedPersonnummer"))
    p = person_of("p-")
    check("  ...a person user p-<uuid>@eid exists, with the e-ID linked one-to-one; the clear personnummer is not in it",
          p is not None and PNR_A not in json.dumps(p) and "pnr_hmac" not in json.dumps(p.get("attributes", {})), p["username"] if p else None)
    fed = admin(f"/users/{p['id']}/federated-identity")
    check("  ...the federated identity link holds neither personnummer nor member data", [f["identityProvider"] for f in fed] == ["bankid"] and PNR_A not in json.dumps(fed), json.dumps(fed))
    res = b.post_form(pg, {"action": "connect", "password": "wrong"})
    check("wrong Scoutnet password => the page again with error invalidCredentials", kind_of(res) == "page:connect-self.ftl" and res[1].kc["error"] == "invalidCredentials", res[1].kc.get("error") if res[0] == "page" else res)
    res = b.post_form(res[1], {"action": "notNow"})
    check("'Inte nu' => no accounts yet, so the chooser with 'Lägg till barn' and no cards", kind_of(res) == "chooser" and res[1].accounts == [] and res[1].kc["canAddChild"] is True, kind_of(res))
    res = eid(b, "bankid", "forelder-a")
    check("'Inte nu' is asked again at the next e-ID login", kind_of(res) == "page:connect-self.ftl")
    res = b.post_form(res[1], {"action": "connect", "password": USERS["A"][1]})
    check("correct password => self link; chooser offers A (badge eid) as 'Fortsätt som'", kind_of(res) == "continue" and res[1].accounts[0]["displayName"] == A and res[1].accounts[0]["badge"] == "eid", kind_of(res))
    p = person_of("9100001@eid")
    check("person user renamed p-<uuid>@eid -> 9100001@eid (D24); still exactly one person", p is not None and len(persons()) == 1, [u["username"] for u in persons()])
    check("the persistent Scoutnet token of A was stored by the connect step (mock: 1 persistent token)",
          next(x for x in json.loads(urllib.request.urlopen(SCOUTNET + "/admin/state").read())["people"] if x["key"] == "forelder-a")["persistentTokens"] >= 1)
    t = code_token(b, choose(b, res[1], "A"))
    check("token of the linked self session: sub is the member account, scoutid_relation=self, no act",
          t["at"]["preferred_username"] == "9100001@scoutnet" and t["at"]["scoutid_relation"] == "self" and "act" not in t["at"] and t["id"]["scoutid_relation"] == "self",
          f"sub={t['id']['sub']} relation={t['at'].get('scoutid_relation')}")
    check("the person is not the sub of any token (never offered to services)", t["id"]["sub"] != p["id"])
    kinds = {m for _, m in device_accounts(b)}
    check("device cookie holds a person session and the link-self session", kinds == {"person", "link-self"}, str(kinds))

    print("== 8b. Two e-IDs with the same personnummer resolve to the same person")
    b2 = Browser()
    res = eid(b2, "freja", "forelder-a")
    check("A via Freja (after BankID) => same person, no second 'connect yourself' (self link exists), chooser offers A",
          kind_of(res) == "continue" and len(persons()) == 1 and res[1].accounts[0]["displayName"] == A, kind_of(res))
    fed = sorted(f["identityProvider"] for f in admin(f"/users/{p['id']}/federated-identity"))
    check("  ...the person has both e-IDs linked (bankid, freja)", fed == ["bankid", "freja"], str(fed))
    t = code_token(b2, choose(b2, res[1], "A"))
    check("  ...and the token's sub is the same member account", t["at"]["preferred_username"] == "9100001@scoutnet")

    print("== 8c. Remove the self link: the username goes back (D24)")
    res = b.authorize(FAM, prompt="select_account")
    res = b.post_form(res[1], {"action": "addChild"})
    check("'Lägg till barn' opens 'Mina kopplade konton' with the self link and a way back",
          kind_of(res) == "page:linked-accounts.ftl" and [l["type"] for l in res[1].kc["links"]] == ["self"] and res[1].kc["links"][0]["source"] == "manual" and res[1].kc["backUrl"], kind_of(res))
    res = b.post_form(res[1], {"action": "unlink", "linkId": "9100001"})
    p = person_of("p-")
    check("removing it renames the person back to p-<uuid>@eid and reports justRemoved", p is not None and person_of("9100001@eid") is None and res[1].kc.get("justRemoved") == A, res[1].kc.get("justRemoved"))
    ev = audit_events()
    names = {e.get("scoutid_event") for e in ev}
    check("audit events: link_created, link_removed and person_renamed (twice) were recorded",
          {"link_created", "link_removed", "person_renamed", "account_chosen"} <= names and sum(1 for e in ev if e.get("scoutid_event") == "person_renamed") == 2, str([e.get("scoutid_event") for e in ev]))
    check("audit events never contain the personnummer", PNR_A not in json.dumps(ev))

    # ---------------------------------------------------------------- 9. F11 connect a child (manual guardian link)
    print("== 9. Connect a child (F11, S4) with safety nets; F6 with manual links")
    reset()
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    res = b.post_form(res[1], {"action": "notNow"})
    res = b.post_form(res[1], {"action": "addChild"})
    pg = res[1]
    check("a person without a self link can still add a child: S4 is empty", kind_of(res) == "page:linked-accounts.ftl" and pg.kc["links"] == [], kind_of(res))
    res = b.post_form(pg, {"action": "connectChild", "childUsername": "190001060006", "childPassword": "fel"})
    check("child with a wrong password => invalidCredentials, username echoed", res[1].kc.get("connectChildError") == "invalidCredentials" and res[1].kc.get("childUsername") == "190001060006")
    res = b.post_form(res[1], {"action": "connectChild", "childUsername": PNR_A, "childPassword": USERS["A"][1]})
    check("typing the person's own personnummer => ownPersonnummer (offer the self link instead), Scoutnet is not called",
          res[1].kc.get("connectChildError") == "ownPersonnummer", res[1].kc.get("connectChildError"))
    res = b.post_form(res[1], {"action": "connectSelf"})
    check("'Koppla mitt konto' continues to connect-self with the masked number", res[1].id == "connect-self.ftl" and res[1].kc["maskedPersonnummer"] == "19000101-••••" and PNR_A not in res[1].body, res[1].id)
    res = b.post_form(res[1], {"action": "connect", "password": USERS["A"][1]})
    check("  ...and connecting yourself there leads back to S4 with the self link", res[1].id == "linked-accounts.ftl" and [l["type"] for l in res[1].kc["links"]] == ["self"] and res[1].kc.get("justLinked") == A, res[1].kc.get("justLinked"))
    res = b.post_form(res[1], {"action": "connectChild", "childUsername": "9100001", "childPassword": USERS["A"][1]})
    check("typing the member number of the person's own account => ownAccount (refused)", res[1].kc.get("connectChildError") == "ownAccount", res[1].kc.get("connectChildError"))
    res = b.post_form(res[1], {"action": "connectChild", "childUsername": "9100005", "childPassword": "losenBarn1"})
    check("Barn 1's own credentials => guardian link (source manual), justLinked", res[1].kc.get("justLinked") == B1 and sorted(l["type"] for l in res[1].kc["links"]) == ["guardian", "self"], str(res[1].kc.get("justLinked")))
    mock_state = {x["key"]: x for x in json.loads(urllib.request.urlopen(SCOUTNET + "/admin/state").read())["people"]}
    check("  ...and Barn 1's persistent token was stored for the link", mock_state["barn-1"]["persistentTokens"] >= 1)
    res = b.post_form(res[1], {"action": "connectChild", "childUsername": "9100005", "childPassword": "losenBarn1"})
    check("the same child again => alreadyLinked", res[1].kc.get("connectChildError") == "alreadyLinked", res[1].kc.get("connectChildError"))
    back = b.follow(urljoin(res[1].kc["backUrl"]), stop=REDIRECT[FAM])
    check("'Tillbaka' shows the chooser: A (eid) and Barn 1 (guardian, Ditt barn), person is not a card",
          kind_of(back) == "chooser" and [(a["displayName"], a["badge"]) for a in back[1].accounts] == [(A, "eid"), (B1, "guardian")], str([(a["displayName"], a["badge"]) for a in back[1].accounts]))
    t = code_token(b, choose_name(b, back[1], B1))
    pid = admin(f"/users?username={person_of('9100001@eid')['username']}&exact=true")[0]["id"]
    check("F6: choosing the child opens a guardian session without a password: scoutid_relation=guardian and act.sub = the person's id",
          t["at"]["preferred_username"] == "9100005@scoutnet" and t["at"]["scoutid_relation"] == "guardian" and t["at"]["act"] == {"sub": pid} and t["id"]["act"] == {"sub": pid},
          f"sub={t['at']['preferred_username']} act={t['at'].get('act')}")
    ev = audit_events()
    check("audit: guardian_session_opened for the child, account_chosen with relation guardian, link_created (guardian, manual)",
          any(e.get("scoutid_event") == "guardian_session_opened" and e.get("member_no") == "9100005" for e in ev)
          and any(e.get("scoutid_event") == "account_chosen" and e.get("relation") == "guardian" for e in ev)
          and any(e.get("scoutid_event") == "link_created" and e.get("link_type") == "guardian" and e.get("link_source") == "manual" for e in ev))

    print("== 9b. F7: the same person at the self-only service never gets the child")
    res = b.authorize(LED, prompt="select_account")
    accs = {a["displayName"]: a for a in res[1].accounts}
    check("Ledarportalen offers A, the child is greyed out (notAvailableHere)",
          kind_of(res) == "chooser" and accs[A]["eligible"] is True and accs[B1]["eligible"] is False and accs[B1]["ineligibleReason"] == "notAvailableHere", str({k: v["eligible"] for k, v in accs.items()}))
    before = live_sessions()
    forged = b.post_form(res[1], {"selectedAccount": accs[B1]["key"]})
    check("a forged post that selects the greyed-out child is refused: no code, page shown again", forged[0] == "page" and kind_of(forged) == "chooser", kind_of(forged))
    check("  ...and the refusal is audited (delegated_session_refused)", any(e.get("scoutid_event") == "delegated_session_refused" and e.get("member_no") == "9100005" for e in audit_events()))
    check("  ...no new session was created", live_sessions() == before, json.dumps(live_sessions()))
    res2 = b.authorize(LED, prompt="none", login_hint="9100005")
    check("prompt=none with the child as login_hint at the self-only service never yields the child (hint ignored, A is the only eligible account)",
          kind_of(res2) == "code" and b.exchange(LED, res2[1]["code"])["at"]["preferred_username"] == "9100001@scoutnet", kind_of(res2))
    res = b.authorize(LED, prompt="select_account")
    t = code_token(b, choose(b, res[1], "A"), LED)
    check("A at Ledarportalen: scoutid_relation=self, no act", t["at"]["scoutid_relation"] == "self" and "act" not in t["at"])

    print("== 9c. Remove a guardian link: its session ends")
    res = b.authorize(FAM, prompt="select_account")
    res = b.post_form(res[1], {"action": "addChild"})
    res = b.post_form(res[1], {"action": "unlink", "linkId": "9100005"})
    check("'Ta bort' removes the child link (justRemoved)", res[1].kc.get("justRemoved") == B1 and [l["type"] for l in res[1].kc["links"]] == ["self"])
    check("  ...the guardian session ended at once, before anything used the chooser again", "9100005@scoutnet" not in live_sessions(), json.dumps(live_sessions()))
    back = b.follow(urljoin(res[1].kc["backUrl"]), stop=REDIRECT[FAM])
    check("  ...the chooser no longer offers the child and its guardian session was ended", [a["displayName"] for a in back[1].accounts] == [A] and "9100005@scoutnet" not in live_sessions(), json.dumps(live_sessions()))

    # ---------------------------------------------------------------- 10. Scoutnet link endpoint
    print("== 10. Scoutnet link endpoint (toggle on): links are synced at e-ID login (F6)")
    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    pg = res[1]
    check("links found at login => 'we found these accounts' page with self + both children, source scoutnet",
          kind_of(res) == "page:linked-accounts-found.ftl" and [(l["displayName"], l["type"], l["source"]) for l in pg.kc["links"]]
          == [(A, "self", "scoutnet"), (B1, "guardian", "scoutnet"), (B2, "guardian", "scoutnet")], kind_of(res))
    p = person_of("9100001@eid")
    check("  ...the self link came with it: person renamed to 9100001@eid, no 'connect yourself' step", p is not None and len(persons()) == 1)
    res = b.post_form(pg, {"action": "confirm"})
    check("confirming shows the chooser: A (eid), Barn 1, Barn 2 (guardian)", kind_of(res) == "chooser" and [(a["displayName"], a["badge"]) for a in res[1].accounts] == [(A, "eid"), (B1, "guardian"), (B2, "guardian")],
          str([a["displayName"] for a in res[1].accounts]))
    t = code_token(b, choose_name(b, res[1], B2))
    check("choosing Barn 2 (never logged in, no token) opens a guardian session: act and relation", t["at"]["preferred_username"] == "9100006@scoutnet" and t["at"]["scoutid_relation"] == "guardian" and t["at"]["act"]["sub"] == p["id"],
          f"{t['at']['preferred_username']} {t['at'].get('act')}")
    res = b.authorize(FAM, prompt="select_account")
    check("the guardian session without a stored token does not show 'reconnect' (Phase 1 bug fixed)", all(a["needsReconnect"] is False for a in res[1].accounts), str([a["needsReconnect"] for a in res[1].accounts]))
    b3 = Browser()
    res = eid(b3, "bankid", "forelder-a")
    check("the next e-ID login finds nothing new => no 'found' page, straight to the chooser", kind_of(res) == "chooser", kind_of(res))
    check("audit: link_sync (3 added)", any(e.get("scoutid_event") == "link_sync" and e.get("added") == "3" for e in audit_events()))
    b4 = Browser()
    res = eid(b4, "bankid", "forelder-c")
    check("Förälder C (not a member): the found page lists her child Barn 3 only",
          kind_of(res) == "page:linked-accounts-found.ftl" and [l["displayName"] for l in res[1].kc["links"]] == ["Barn 3"], kind_of(res))
    res = b4.post_form(res[1], {"action": "confirm"})
    check("  ...then 'connect yourself' (no self link, not answered)", kind_of(res) == "page:connect-self.ftl")
    res = b4.post_form(res[1], {"action": "notMember"})
    check("'Jag är inte medlem' => chooser with Barn 3 only", kind_of(res) in ("chooser", "continue") and [a["displayName"] for a in res[1].accounts] == ["Barn 3"], kind_of(res))
    res = eid(b4, "bankid", "forelder-c")
    check("  ...and it is not asked again at the next e-ID login", kind_of(res) in ("chooser", "continue"), kind_of(res))
    link_endpoint(False)
    res = eid(Browser(), "bankid", "forelder-a")
    check("endpoint off again (404): the cached links stay, login still works", kind_of(res) == "chooser" and len(res[1].accounts) == 3, kind_of(res))

    # ---------------------------------------------------------------- 11. linked sessions never outlive the person session
    print("== 11. Linked sessions end with the person session")
    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    res = b.post_form(res[1], {"action": "confirm"})
    code_token(b, choose_name(b, res[1], B1))
    res = b.authorize(LED, prompt="select_account")
    code_token(b, choose(b, res[1], "A"), LED)
    check("setup: guardian session of Barn 1 and self session of A are live", sorted(live_sessions()) == ["9100001@scoutnet", "9100005@scoutnet"], json.dumps(live_sessions()))
    person_sid = next(sid for sid, m in device_accounts(b) if m == "person")
    admin(f"/sessions/{person_sid}", "DELETE")
    res = b.authorize(FAM, prompt="select_account")
    check("person session ended (admin logout): the next use ends the linked sessions and drops them", kind_of(res) == "password" and live_sessions() == {} and device_accounts(b) == [], json.dumps(live_sessions()))
    check("  ...a silent check at the self-only service is login_required, not the old account", kind_of(b.authorize(LED, prompt="none")) == "error:login_required")
    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    res = b.post_form(res[1], {"action": "confirm"})
    code_token(b, choose_name(b, res[1], B2))
    res = b.authorize(FAM, prompt="select_account")
    check("setup: guardian session live", "9100006@scoutnet" in live_sessions())
    res = b.post_form(res[1], {"action": "logoutAll"})
    check("'Logga ut från alla konton' ends person and linked sessions", live_sessions() == {} and kind_of(res) == "page:signed-out.ftl", json.dumps(live_sessions()))
    check("  ...and the person session is gone from the realm", all(not admin(f"/users/{u['id']}/sessions") for u in persons()))
    link_endpoint(False)

    # ---------------------------------------------------------------- 12. D31
    print("== 12. ScoutID password as an alternative to e-ID (D31)")
    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    b.post_form(res[1], {"action": "confirm"})
    link_endpoint(False)
    pb = Browser()
    t = login(pb, "A", FAM)
    res = pb.authorize(FAM, prompt="select_account")
    accs = {a["displayName"]: a for a in res[1].accounts}
    check("(a) password login to A, who is a person's self link => the person's guardian links are offered (assurance scoutnet-password)",
          kind_of(res) == "chooser" and set(accs) == {A, B1, B2} and accs[A]["badge"] == "loggedIn" and accs[B1]["badge"] == "guardian", str(list(accs)))
    check("  ...but no 'Lägg till barn' (creating a guardian link needs an e-ID)", res[1].kc["canAddChild"] is False)
    check("  ...and no card says 'via e-ID' for a session that a password opened", all(a["badge"] != "eid" for a in res[1].accounts), str([a["badge"] for a in res[1].accounts]))
    forged = pb.post_form(res[1], {"action": "addChild"})
    check("  ...and a forged addChild post does not open the linked accounts page", forged[0] == "page" and forged[1].id == "account-chooser.ftl", kind_of(forged))
    t = code_token(pb, choose_name(pb, forged[1], B1))
    check("  ...choosing Barn 1 works through the existing link: guardian + act", t["at"]["scoutid_relation"] == "guardian" and "act" in t["at"])
    pb2 = Browser()
    t = login(pb2, "A", LED)
    res = pb2.authorize(LED, prompt="select_account")
    check("  ...at the self-only service only A is eligible", sorted(a["displayName"] for a in res[1].accounts if a["eligible"]) == [A], str([(a["displayName"], a["eligible"]) for a in res[1].accounts]))

    reset()
    b = Browser()
    page = to_login_page(b, FAM)[1]
    res = b.password_login(page, "A", username=PNR_A, remember=False)
    check("(b) password login with the personnummer as username works", kind_of(res) == "code", kind_of(res))
    p = person_of("9100001@eid")
    check("  ...the person of that personnummer was created and self-linked to the account (username 9100001@eid)", p is not None and len(persons()) == 1 and PNR_A not in json.dumps(p), [u["username"] for u in persons()])
    res = b.authorize(FAM, prompt="select_account")
    check("  ...a password session without a stored token does not show 'reconnect' (Phase 1 bug fixed)", res[1].accounts[0]["needsReconnect"] is False and res[1].kc["canAddChild"] is False,
          str([(a["displayName"], a["needsReconnect"]) for a in res[1].accounts]))
    res = eid(b, "bankid", "forelder-a")
    check("then the e-ID of the same personnummer finds that person (no second person, no 'connect yourself')",
          kind_of(res) in ("chooser", "continue") and len(persons()) == 1, kind_of(res))
    res = b.authorize(FAM, prompt="select_account")
    check("  ...and an e-ID login upgrades the assurance: now 'Lägg till barn' is offered", res[1].kc["canAddChild"] is True)

    # ---------------------------------------------------------------- 13. Phase 1 bug: no remember me
    print("== 13. Password login without 'remember me' is not 'needs reconnect'")
    reset()
    b = Browser()
    page = to_login_page(b, FAM)[1]
    res = b.password_login(page, "A", remember=False)
    res = b.authorize(LED)
    check("no stored token => 'Fortsätt som' (not reconnect)", kind_of(res) == "continue" and res[1].accounts[0]["needsReconnect"] is False, kind_of(res))
    mock("/admin/revoke-tokens/forelder-a")
    check("  ...and still silently usable", kind_of(b.authorize(FAM, prompt="none")) == "code")


def phase3():
    A, B1 = USERS["A"][2], "Barn 1"

    print("== 14. The device cookie is a browser-session cookie unless 'remember me' was used")
    def device_cookie(b):
        return next(c for c in b.jar if c.name == "SCOUTID_DEVICE")
    reset()
    b = Browser()
    b.password_login(to_login_page(b, FAM)[1], "A", remember=False)
    check("password login without 'remember me': no Max-Age, the cookie ends with the browser", device_cookie(b).expires is None)
    reset()
    b = Browser()
    login(b, "A", FAM)
    life = device_cookie(b).expires - time.time()
    check("password login with 'remember me': Max-Age is the session maximum lifespan (30 days) at most", 0 < life <= 30 * 86400 + 120, life)
    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    b.post_form(res[1], {"action": "confirm"})
    check("e-ID login (no remember-me choice): a browser-session cookie", device_cookie(b).expires is None)

    print("== 15. Guardian sessions: no SSO cookie, end with link and person, tokens stop")
    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    res = b.post_form(res[1], {"action": "confirm"})
    t = code_token(b, choose_name(b, res[1], B1))
    gsid = t["id"]["sid"]
    ident = b.cookie("KEYCLOAK_IDENTITY")
    ident_sid = json.loads(base64.urlsafe_b64decode(ident[-1].split(".")[1] + "==")).get("sid") if ident else None
    ks = b.cookie("KEYCLOAK_SESSION")
    check("choosing a child never points KEYCLOAK_IDENTITY / KEYCLOAK_SESSION at the guardian session (they stay on the person's e-ID login or absent)",
          ident_sid != gsid and (not ks or ks[-1] != base64.urlsafe_b64encode(hashlib.sha384(gsid.encode()).digest()).rstrip(b"=").decode()), f"{ident_sid} {gsid}")
    res = b.authorize("security-admin-console")
    check("  ...so a flow that trusts that cookie (the admin console's built-in browser flow) cannot pick the guardian session up", res[0] == "page", kind_of(res))
    st, _, body = b.request(f"{KC}/realms/{REALM}/protocol/openid-connect/token", data=dict(grant_type="refresh_token", client_id=FAM, refresh_token=t["refresh_token"]))
    check("the guardian's refresh token works while the person session lives", st == 200, body[:150])
    t2 = json.loads(body)
    person_sid = next(sid for sid, m in device_accounts(b) if m == "person")
    admin(f"/sessions/{person_sid}", "DELETE")
    st, _, body = b.request(f"{KC}/realms/{REALM}/protocol/openid-connect/token", data=dict(grant_type="refresh_token", client_id=FAM, refresh_token=t2["refresh_token"]))
    check("person session gone: the guardian's refresh fails at once (no wait for the chooser, no idle timeout)", st == 400 and json.loads(body).get("error") == "invalid_grant", f"{st} {body[:150]}")

    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    res = b.post_form(res[1], {"action": "confirm"})
    code_token(b, choose_name(b, res[1], B1))
    t = code_token(b, choose_name(b, b.authorize(FAM, prompt="select_account")[1], A))
    res = b.logout(t["id_token"], FAM)
    check("RP-initiated logout of a self session leaves the guardian session and the person alone (D8, documented)",
          "9100005@scoutnet" in live_sessions() and "9100001@scoutnet" not in live_sessions(), json.dumps(live_sessions()))

    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    res = b.post_form(res[1], {"action": "confirm"})
    code_token(b, choose_name(b, res[1], B1))
    check("setup: Barn 1's guardian session is live", "9100005@scoutnet" in live_sessions())
    mock("/admin/remove-guardian/forelder-a/barn-1")
    eid(Browser(), "bankid", "forelder-a")  # another browser: the sync at this e-ID login finds the relation gone
    check("Scoutnet no longer lists the guardian relation: the sync at the next e-ID login ends that session at once",
          "9100005@scoutnet" not in live_sessions(), json.dumps(live_sessions()))
    link_endpoint(False)

    reset()
    link_endpoint(True)
    b = Browser()
    res = eid(b, "bankid", "forelder-a")
    res = b.post_form(res[1], {"action": "confirm"})
    tg = code_token(b, choose_name(b, res[1], B1))
    b.logout(tg["id_token"], FAM)
    check("logout with the guardian session's id_token_hint ends that session (it has no SSO cookie to log out through)", "9100005@scoutnet" not in live_sessions(), json.dumps(live_sessions()))
    link_endpoint(False)

    print("== 16. A client without the scoutid-delegation scope never gets a guardian session")
    reset()
    link_endpoint(True)
    flow_id = next(f["id"] for f in admin("/authentication/flows") if f["alias"] == "ScoutID account chooser")
    admin("/clients", "POST", dict(clientId="noscope", publicClient=True, standardFlowEnabled=True, redirectUris=["http://localhost:8081/*"],
                                    defaultClientScopes=["profile"], authenticationFlowBindingOverrides={"browser": flow_id}))
    try:
        b = Browser()
        res = eid(b, "bankid", "forelder-a")
        b.post_form(res[1], {"action": "confirm"})
        res = b.authorize("noscope", prompt="select_account")
        accs = {a["displayName"]: a for a in res[1].accounts}
        check("the chooser flow, but the client lacks the scope: it acts as self only (children greyed out, no 'Lägg till barn')",
              res[1].kc["mode"] == "self" and not accs[B1]["eligible"] and accs[A]["eligible"] and res[1].kc["canAddChild"] is False, str(res[1].kc["mode"]))
        forged = b.post_form(res[1], {"selectedAccount": accs[B1]["key"]})
        check("  ...a forged post that selects the child is refused: no code, no guardian session", forged[0] == "page" and "9100005@scoutnet" not in live_sessions(), kind_of(forged))
        res = b.authorize(FAM, prompt="select_account")
        check("  ...while Familjeportalen (with the scope) offers the child", next(a for a in res[1].accounts if a["displayName"] == B1)["eligible"] is True)
    finally:
        admin(f"/clients/{admin('/clients?clientId=noscope')[0]['id']}", "DELETE")
    link_endpoint(False)


def main():
    set_fetch_interval(60)  # a run that crashed in scenario 7 may have left it at 0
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
    res = b.authorize("account-console", prompt="none", response_mode="form_post")
    check("  ...in the client's response mode: form_post gets a form that posts the error, not a query redirect",
          res[0] == "page" and 'name="error" value="account_selection_required"' in res[1].body.lower(), res[1].body[:200] if res[0] == "page" else res)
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
    check("'Logga ut från alla konton' ends every session and shows the 'signed out' page", live_sessions() == {} and kind_of(res) == "page:signed-out.ftl", json.dumps(live_sessions()))
    again = b.follow(urljoin(res[1].kc["url"]["loginUrl"]), stop=REDIRECT[LED])
    check("  ...whose 'Logga in igen' leads to the password form", kind_of(again) == "password", kind_of(again))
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
    print("== 7. Dead Scoutnet token => reconnect; Scoutnet outage => keep the session")
    reset()
    b = Browser()
    login(b, "A", FAM)
    fetches = mock_state()["profileFetches"]
    check("fetch interval 60 (prototype config): silent logins within the hour do not ask Scoutnet again",
          kind_of(b.authorize(FAM, prompt="none")) == "code" and kind_of(b.authorize("account-console", prompt="none")) == "code" and mock_state()["profileFetches"] == fetches, mock_state()["profileFetches"] - fetches)
    set_fetch_interval(0)
    before = mock_state()["profileFetches"]
    check("interval 0: showing the chooser never asks Scoutnet (it only shows what an earlier attach found)",
          kind_of(b.authorize(LED, prompt="select_account")) == "chooser" and mock_state()["profileFetches"] == before, mock_state()["profileFetches"] - before)
    check("silent login does a fresh profile fetch with the stored token", kind_of(b.authorize(FAM, prompt="none")) == "code" and mock_state()["profileFetches"] > before)
    mock("/admin/outage", b'{"enabled":true}')
    check("Scoutnet down (503): the session is kept, silent login still works (not 'reconnect')", kind_of(b.authorize(FAM, prompt="none")) == "code")
    res = b.authorize(LED, prompt="select_account")
    check("  ...and the account is a normal card, not a reconnect card", kind_of(res) == "chooser" and res[1].accounts[0]["needsReconnect"] is False, kind_of(res))
    mock("/admin/outage", b'{"enabled":false}')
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
    set_fetch_interval(60)

    phase2()
    phase3()

    print()
    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
