# Multi-account login prototype environment

Fully mocked local environment for trying the multi-account / parental login
(`docs/multi-account-login-plan.md`, "Prototype plan"). No real Scoutnet, BankID or Freja.
All people and numbers are fake.

## Start

```bash
./generate-certs.sh                 # once (certs/ is git-ignored)
proto/build-provider.sh             # provider from source with Docker -> target/keycloak-scoutnet-authenticator-proto.jar
proto/build-theme.sh                # theme (../scoutid-keycloak-theme, branch proto/multi-account) with Docker -> ./keycloak-theme-for-kc-all-other-versions.jar
docker compose up -d --build        # project name: scoutid-proto
python3 proto/e2e_test.py           # HTTP-level checks (Python 3 stdlib only), after Keycloak and the config import are up
NODE_PATH=/tmp/pw/node_modules node proto/browser-test.cjs   # Chromium rendering checks (texts, badges, names as text), screenshots in proto/shots/ (setup: header of the file)
docker compose down -v              # tear down
```

Keycloak takes 1-3 minutes to start (`start-dev` re-augments on every container start);
`keycloak-config` imports the realms afterwards. After changing provider or theme code, rebuild the
jar and `docker compose restart keycloak`.
`SCOUTNET_BASE_URL=https://scoutnet.se docker compose up` talks to the real Scoutnet again.

Ports: Keycloak listens on `KEYCLOAK_PORT` (default 8180, https `KEYCLOAK_HTTPS_PORT` 8543) **inside and outside**
the container, because its issuer (`http://localhost:$KEYCLOAK_PORT`) must be the same for the browser and for
Keycloak itself (the fake e-ID realms are OIDC providers reached through it). Export both variables to change them;
the demo sites, config import and test scripts read `KEYCLOAK_PORT`. The demo sites (8081, 8082) and the mock
Scoutnet (8091, bound to 127.0.0.1) have fixed ports.

## URLs

| What | URL |
|---|---|
| Keycloak (admin / admin) | http://localhost:8180 (https 8543) |
| Familjeportalen (client `familjeportalen`, flow "ScoutID account chooser") | http://localhost:8081 |
| Ledarportalen (client `ledarportalen`, flow "ScoutID self only") | http://localhost:8082 |
| Mock Scoutnet admin page / API | http://localhost:8091 |
| Fake e-ID realms | `http://localhost:8180/realms/fake-bankid`, `.../fake-freja` |

Local dev realm is `master` (its browser flow is "ScoutID self only", so the account console gets the chooser too).
IdP aliases in it: `bankid`, `freja` (broker endpoint `/realms/master/broker/{alias}/endpoint`).

## Fixtures (mock Scoutnet)

Login username can be personnummer (12 digits, 10 digits, with or without dash), email or
member number. A personnummer matches only the member's own account.
Personnummer are deliberately invalid: born "1900" with a wrong Luhn check digit.

| Person | Member no | Personnummer | Password | Member | Guardian of | Groups / roles |
|---|---|---|---|---|---|---|
| Förälder A | 9100001 | 190001010001 | `losenA` | yes, leader | Barn 1, Barn 2 | Alfa, troop Spårarna leader |
| Förälder B | 9100002 | 190001020002 | `losenB` | yes | Barn 2 | Alfa |
| Förälder C | (9100003) | 190001030003 | `losenC` | **no** until made member in the admin page | Barn 3 | Beta |
| Ledare D | 9100004 | 190001040004 | `losenD` | yes, leader | none | Beta, troop leader, group_leader |
| Barn 1 | 9100005 | 190001050005 | `losenBarn1` | yes, 11 | | Alfa |
| Barn 2 | 9100006 | 190001060006 | `losenBarn2` | yes, 14 | | Alfa |
| Barn 3 | 9100007 | 190001070007 | `losenBarn3` | yes, 9 | | Beta |

Emails are `forelder.a@example.test`, `ledare.d@example.test`, `barn.1@example.test` etc.
Fixture state is in memory; "Återställ allt" (or restarting the container) restores it.

Persistent Scoutnet tokens are only issued when the provider sends `app_id`, i.e. when
"remember me" is ticked on the ScoutID login form. Otherwise tokens are short-lived (10 min).
`/api/refresh_token` rotates the token (old one stops working).

## Fake e-IDs

Users in `fake-bankid`: Förälder A, B, C. In `fake-freja`: Förälder A, C (same personnummer
as in fake-bankid, but different opaque `sub`). Username = password = `forelder-a`,
`forelder-b`, `forelder-c`. The ID token has `personnummer` (12 digits) and `sub` (opaque UUID).
Broker client in the fake realms: `scoutid` / `scoutid-secret`. The IdPs use the flows
"ScoutID e-ID first login" and "ScoutID e-ID post login" (Phase 2, below) and have no IdP mappers.

## Demo websites

Public clients, auth code + PKCE against `master`. Buttons: **Logga in**, **Byt konto**
(`prompt=select_account`), **Kolla tyst** (`prompt=none`, shows the returned error, e.g.
`account_selection_required` / `login_required`), **Logga ut** (RP-initiated logout with
`id_token_hint`). Decoded ID and access token are shown; `sub`, `preferred_username`, `act`,
`scoutid_relation` are highlighted and listed as missing when absent.
The demo sites use no session iframe (keycloak-js `checkLoginIframe: false` equivalent): with several accounts
in one browser `KEYCLOAK_SESSION` only follows the last used account, so the iframe would flap (spike report).

## Demo controls (mock Scoutnet admin page, http://localhost:8091)

- Make Förälder C a member (late membership)
- Revoke a person's tokens (their persistent token fails at `refresh_token` -> "reconnect needed")
- Toggle the invented link endpoint, rename a person (`POST /admin/rename/{key} {first,last}`), remove a guardian relation (`POST /admin/remove-guardian/{guardian}/{child}`)
- Switch a Scoutnet outage on and off (503 for profile, roles and token refresh), reset all fixtures

Same as curl: `POST /admin/make-member/forelder-c`, `POST /admin/revoke-tokens/barn-2`,
`POST /admin/link-endpoint {"enabled":true}`, `POST /admin/outage {"enabled":true}`,
`POST /admin/reset`, `GET /admin/state`.

## Invented link endpoint (does NOT exist in real Scoutnet)

Off by default (`LINK_ENDPOINT_ENABLED`, or toggle in admin page; answers 404 while off).

```
POST /api/ext/link/accounts
Authorization: Bearer mock-service-token          (LINK_SERVICE_TOKEN)
{"personnummer": "190001010001"}
-> [{"member_no": 9100001, "relation": "self"}, {"member_no": 9100005, "relation": "guardian"}, ...]
```
"self" only if the person is a member; guardian entries only for children who are members. Each entry also has
`first_name`, `last_name`, `email` (the provider creates a member stub from them; without an email Keycloak's
profile verification would interrupt the login). The provider only asks when the authenticator config
`scoutid.links.scoutnet` is `true` (it is in the prototype), and treats any non-200 answer (404 while off)
as "cannot answer": cached links are kept (D14).
From inside compose: `http://mock-scoutnet:8080/api/ext/link/accounts`.

## Layout

- `proto/mock-scoutnet/` mock Scoutnet (Node, no dependencies)
- `proto/demo-sites/` the two static portals behind one nginx
- `keycloak-config/05-fake-bankid.yaml`, `06-fake-freja.yaml`, `07-fake-eid-idps.yaml`, and the two clients at the end of `04-clients.yaml`

## Phase 1: how the pieces fit

- Flows (`keycloak-config/02-authentication.yaml`): `scoutid-account-chooser` (ALTERNATIVE, config `scoutid.chooser.mode`
  = `self_only` | `account_chooser`) then `scoutid-password-account` (ALTERNATIVE). Realm browser flow and
  `ledarportalen`: self only; `familjeportalen`: account chooser.
- `ScoutidCookieProvider` is required: without it Keycloak deletes the previous account's session on every login.
  Every account has its own Keycloak user session; the signed `SCOUTID_DEVICE` cookie lists them
  (`DeviceCookieData`: accounts with their `AuthMethod`, and website bindings clientId -> session).
- Pages are the theme's (`account-chooser.ftl`, and `login.ftl` with `addAccountBackUrl`). The provider sets these
  FreeMarker attributes, which reach `kcContext` (contract: `src/login/multiAccount.ts` in the theme):
  `serviceName`, `mode` (`self`|`chooser`), `singleAccount`, `canAddChild` (true when an e-ID person, assurance `eid`, is logged in and the service accepts guardian sessions),
  `accounts[]` = `key`, `displayName`, `memberNo`, `primaryGroup`, `badge` (`loggedIn`|`eid`|`guardian`), `eligible`,
  `ineligibleReason` (`notAvailableHere`), `needsReconnect`. The chooser form posts `selectedAccount=<key>` or
  `action=add|addChild|logoutAll`.
- A dead stored Scoutnet token (`needsReconnect`) is detected when an attach asks Scoutnet (throttled by the config's
  `scoutnet.fetch.interval.minutes`, 60 in the prototype; the e2e sets 0 temporarily) and remembered as a session note, so the chooser never calls Scoutnet itself; a Scoutnet outage keeps the session; selecting such an account opens its password form with the
  member number prefilled and a back link; the password login reuses that account's session.
## Phase 2: person users, links, e-ID and guardian sessions

Code: `se.scouterna.keycloak.person` (person logic) and `se.scouterna.keycloak.chooser` (sessions).

- **Person user** `p-<uuid>@eid` (renamed `<member_no>@eid` while a self link exists, and back). Attributes (not in
  the user profile, so hidden from the account console): `pnr_hmac` (HMAC-SHA256 of the normalised 12 digits, key =
  realm attribute `scoutid.pnr.hmac.key`, generated on first use; a vault in production), `scoutid_link`
  (`type|memberNo|source|created`, multi-valued), `scoutid_not_member`. The clear personnummer exists only in the
  brokered-login auth note during the e-ID login and is never stored, logged or hashed into events.
- **e-ID login** (`EidPersonAuthenticator` in the IdP's first login flow, `EidLoginAuthenticator` in its post login
  flow): find or create the person by `pnr_hmac`, link the IdP identity one-to-one, optionally sync links from
  Scoutnet, show `linked-accounts-found.ftl` for new links, offer `connect-self.ftl` (no self link and not "not a
  member"), then open the **person session** (a user session of the person user, listed in `SCOUTID_DEVICE` as method
  `person`, never offered to services) and restart the browser flow. The chooser then offers the person's links.
  Choosing one opens an ordinary member session (`BANKID_SELF` / `BANKID_GUARDIAN`) with notes `delegated_by`,
  `scoutid_auth_method`, `scoutid_assurance`.
- **Assurance** (`LinkPolicy`, the one place for the policy): `eid` or `scoutnet-password`. Both may use existing links;
  only `eid` may create a guardian link. A password login to an account that is a person's self link (or with a
  personnummer as username) makes that person the anchor with assurance `scoutnet-password` (D31); that person session
  ends when the account's own password session ends.
- **Lifetime**: a linked session never outlives its person session. It is checked on every chooser/attach use
  (`AccountList.build`) and ended with the person session on logout-all. Known gap: Keycloak has no hook for a
  person session expiring or being removed, so tokens already issued, and refresh of a linked session, work until the
  next chooser use. A production version needs a session-removed listener or short linked-session lifespans.
- **Self-only** services (`ledarportalen`) never get guardian sessions: `AccountEligibility`, plus a refused and
  audited attempt if a guardian entry is posted anyway.
- **Connect child**: chooser "Lägg till barn" -> `linked-accounts.ftl` (also lists/removes links). Child credentials ->
  Scoutnet authenticate -> guardian link plus the child's persistent token. Own personnummer offers a self link, own
  self-linked account is refused, already linked says so.
- **Tokens**: client scope `scoutid-delegation` (in the clients' default scopes) with mapper `scoutid-delegation-mapper`:
  `scoutid_relation` = `self`|`guardian`; guardian sessions also get `act: {"sub": "<person user id>"}`. A realm-wide
  default scope needs infra work (setting `defaultDefaultClientScopes` replaces the whole list).
- **Audit**: Keycloak events (`CUSTOM_REQUIRED_ACTION`, detail `scoutid_event`): `link_created`, `link_removed`,
  `person_renamed`, `link_sync`, `guardian_session_opened`, `account_chosen`, `delegated_session_refused`. Events are
  enabled in `01-realm.yaml` (90 days). Admin console: Events.
- **Phase 1 fix**: an account without a stored token (no "remember me") is usable; only a stored token that fails
  and cannot be refreshed means "reconnect needed".
- Theme changes: `Template.tsx` hides the generated person username on the connect-self and found pages;
  `LinkedAccounts.tsx` puts the "connect self" button in its own form.

Tests: `./mvnw test` (unit: personnummer/HMAC, links, policy, eligibility, username lifecycle);
`python3 proto/e2e_test.py` (HTTP, Phase 1 + 2); `proto/browser-test.cjs` (Chromium, rendering only, takes the screenshot dir as
argument; Phase 1 + 2).
