#!/usr/bin/env python3
"""Throwaway Scoutnet stub for the multi-account spike. Not a faithful Scoutnet, only the shapes the provider reads.

Users (username = member number or email, password in the table):
  1001 anna    / pw1   leader, primary group 999
  1002 bertil  / pw2
  1003 cecilia / pw3

POST /api/authenticate   {"username","password",...} -> {"token","member":{...}}
POST /api/refresh_token  Bearer <token>              -> {"token"}
GET  /api/get/profile    Bearer <token>              -> profile
GET  /api/get/user_roles Bearer <token>              -> roles
POST /admin/revoke/<member_no>                       -> invalidates all tokens of that member (test aid)
"""
import json
import itertools
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    1001: dict(first="Anna", last="Andersson", email="anna@example.test", pw="pw1", dob="1985-03-04", group="Testkåren Alfa", group_no=999, roles={"136": "it_manager"}),
    1002: dict(first="Bertil", last="Bengtsson", email="bertil@example.test", pw="pw2", dob="1990-06-07", group="Testkåren Beta", group_no=998, roles={"11": "leader"}),
    1003: dict(first="Cecilia", last="Carlsson", email="cecilia@example.test", pw="pw3", dob="2012-09-10", group="Testkåren Alfa", group_no=999, roles={}),
}
counter = itertools.count(1)
tokens = {}  # token -> member_no


def find_user(username):
    for no, u in USERS.items():
        if username in (str(no), u["email"]):
            return no
    return None


def member(no):
    u = USERS[no]
    return {"member_no": no, "first_name": u["first"], "last_name": u["last"], "email": u["email"]}


def profile(no):
    u = USERS[no]
    g = str(u["group_no"])
    return {
        "member_no": no, "first_name": u["first"], "last_name": u["last"], "email": u["email"],
        "dob": u["dob"], "sex": "1", "language": "sv",
        "avatar_url": "https://scoutnet.se/user_avatar/%d/auth_key/x/avatar.png" % no,
        "memberships": {"group": {g: {
            "is_primary": True,
            "group": {"name": u["group"], "group_no": u["group_no"]},
            "troop": None, "patrol": None, "roles": u["roles"],
        }}},
        "role_summary": {k: {"role_key": v, "role_name": v} for k, v in u["roles"].items()},
    }


def roles(no):
    u = USERS[no]
    return {"organisation": {}, "region": {}, "project": {}, "network": {}, "corps": {}, "district": {},
            "group": {str(u["group_no"]): u["roles"]} if u["roles"] else {}, "troop": {}, "patrol": {}}


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def _member(self):
        auth = self.headers.get("Authorization", "")
        return tokens.get(auth[7:]) if auth.startswith("Bearer ") else None

    def log_message(self, fmt, *args):
        print("stub:", fmt % args, flush=True)

    def do_POST(self):
        if self.path == "/api/authenticate":
            b = self._body()
            no = find_user(str(b.get("username", "")))
            if no is None or USERS[no]["pw"] != b.get("password"):
                return self._send(401, {"error": "invalid credentials"})
            tok = "tok-%d-%d" % (no, next(counter))
            tokens[tok] = no
            return self._send(200, {"token": tok, "member": member(no)})
        if self.path == "/api/refresh_token":
            no = self._member()
            if no is None:
                return self._send(401, {"error": "bad token"})
            tok = "tok-%d-%d" % (no, next(counter))
            tokens[tok] = no
            return self._send(200, {"token": tok, "member": member(no)})
        if self.path.startswith("/admin/revoke/"):
            no = int(self.path.rsplit("/", 1)[1])
            for t in [t for t, n in tokens.items() if n == no]:
                del tokens[t]
            return self._send(200, {"revoked": no})
        self._send(404, {"error": "not found"})

    def do_GET(self):
        no = self._member()
        if no is None:
            return self._send(401, {"error": "bad token"})
        if self.path == "/api/get/profile":
            return self._send(200, profile(no))
        if self.path == "/api/get/user_roles":
            return self._send(200, roles(no))
        self._send(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
