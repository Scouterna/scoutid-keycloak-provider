# Multi-account spike report (Phase 1)

Branch `proto/multi-account-spike`, Keycloak 26.8.0. Everything below was verified end to end
by `proto/spike_test.py` (52 checks, all passing on two consecutive runs) against a real
Keycloak container, plus 29 new unit tests (selection rules, cookie signing, eligibility).

## Verdict

| To verify | Verdict |
|---|---|
| Two concurrent user sessions for different users in one browser, attach either from an authenticator | **Works with workaround** (one small SPI override, see "The blocker") |
| No "different user already authenticated" error | **Works** (own session creation) |
| `prompt` and `login_hint` readable; Keycloak does not short-circuit `prompt=none` / `select_account` | **Works** |
| `account_selection_required` for `prompt=none` | **Works with workaround** (cannot be thrown; forced challenge instead) |
| RP-initiated logout with `id_token_hint` ends only that account | **Works** (confirmation page shown when it is not the last-used account) |
| Account console with `KEYCLOAK_IDENTITY` pointing at another account | **Works** |
| SSO between two clients bound to different accounts | **Works** |
| Session status iframe with mixed accounts | **Works but flaps** (known limitation, mitigation below) |

No fundamental blocker. The design holds.

## The blocker that was found, and the workaround

### 1. Keycloak deletes the previous account's session on every login

`AuthenticationManager.redirectAfterSuccessfulFlow` (static, Keycloak 26.8.0, lines ~966-975)
runs after every successful browser login:

```java
if (!compareSessionIdWithSessionCookie(session, userSession.getId())) {
    AuthResult result = authenticateIdentityCookie(session, realm, false);
    if (result != null) {
        UserSessionModel oldSession = result.session();
        if (oldSession != null && !oldSession.getId().equals(userSession.getId())) {
            logger.debugv("Removing old user session: session: {0}", oldSession.getId());
            session.sessions().removeUserSession(realm, oldSession);
```

It removes the session referenced by the request's `KEYCLOAK_IDENTITY`, for any user. Evidence from the
first run without the workaround: adding B ended A's session
(`Removing old user session: session: 9f11325d-...`, admin API afterwards showed only B).
This also hits selecting a different bound account silently, not only "add account".

**Workaround** (`ScoutidCookieProviderFactory`/`ScoutidCookieProvider`): a `CookieProvider`
(`order()` 100, so it replaces the default) that extends `DefaultCookieProvider` and returns "no cookie" for
`CookieType.IDENTITY` and `CookieType.SESSION` while the authentication session carries the note
`scoutid.keep.other.sessions=true`. Our authenticators set that note immediately before they attach a
session. Both lookups above go through the cookie provider, so the old session is no longer found and not removed.
Everything else (writing the new `KEYCLOAK_IDENTITY`/`KEYCLOAK_SESSION`, logout, other cookies) is unchanged.
It is the only way I found short of forking Keycloak: the method is static and has no hook.

### 2. "Different user already authenticated"

Source: `AuthenticationProcessor.attachSession(...)` (~line 1150). If no authenticator attached a user session it
looks up a session with the id of the **root authentication session**. `AuthorizationEndpointBase.createAuthenticationSession`
(~line 186) re-creates the root auth session with the id of the `KEYCLOAK_IDENTITY` session when the browser has no
auth-session cookie, so that lookup finds the other account's session and throws
`ErrorPageException(DIFFERENT_USER_AUTHENTICATED)` (`Errors.DIFFERENT_USER_AUTHENTICATED`).
Same family: `LoginActionsServiceChecks.checkIsUserValid` (~line 135) refuses action tokens for a user different from
`KEYCLOAK_IDENTITY` ("we don't support yet multiple accounts within a same browser session").

**Avoidance**: `ScoutidPasswordAuthenticator extends ScoutnetAuthenticator` creates the user session itself
(`session.sessions().createUserSession(<random id>, ...)`) and calls `context.attachUserSession(...)` before
`success()`, via a small hook `onCredentialsAccepted` added to `ScoutnetAuthenticator`. If the same account already
has a live session in the device cookie it is reused (one session per account). Selecting an existing account uses
`attachUserSession` of the session found through the device cookie, exactly like
`ScoutnetCookieAuthenticator` does today.

## Other findings (all verified)

- **`prompt` / `login_hint`** are stored by `AuthorizationEndpoint` as client notes and read with
  `authSession.getClientNote(OIDCLoginProtocol.PROMPT_PARAM / LOGIN_HINT_PARAM)`. The flow always runs.
  Keycloak only special-cases `none` (`handleBrowserAuthenticationRequest` -> `authenticateOnly`), `login`
  (ignored by the cookie authenticator, our flow handles it) and `create`. `select_account` is accepted and ignored.
- **`account_selection_required`**: for `prompt=none` Keycloak turns any challenge from the flow into `login_required`
  (`AuthorizationEndpointBase.handleBrowserAuthenticationRequest`). Throwing an `AuthenticationFlowException` with a
  response does **not** work: `DefaultAuthenticationFlow` (~line 325) swallows exceptions of ALTERNATIVE executions and
  falls through to the password form (we saw `login_required`). What works: set auth note
  `AuthenticationProcessor.FORWARDED_PASSIVE_LOGIN=true` and `context.forceChallenge(<302 to redirect_uri with
  error=account_selection_required&state=...>)`; the processor then returns the challenge unchanged. Only
  query (code flow) and fragment (implicit/hybrid) response modes are implemented; `form_post` is not.
- **`KEYCLOAK_IDENTITY` is never trusted**: the chooser never calls `authenticateIdentityCookie` for selection (only
  for the informational `lastUsed` flag). Test: valid `KEYCLOAK_IDENTITY` without device cookie gives the password form.
- **Device cookie integrity**: a cookie with a modified signature is ignored (password form). Signed with HMAC-SHA256 under a
  key derived from the realm's active `hmac-generated-hs512` key (public `KeyManager` SPI), with `kid` for rotation and the
  realm name in the MAC input. HttpOnly, `SameSite=Lax`, `Path=/realms/{realm}/`, `Secure` on https or localhost,
  `Max-Age` = realm SSO max lifespan. Content is only `{v, a:[[sessionId, method]], b:{clientId: sessionId}}`.
- **RP-initiated logout** (`LogoutEndpoint`): with `id_token_hint` of A while `KEYCLOAK_IDENTITY` is B, Keycloak sets
  `forcedConfirmation` (the user sees "Vill du logga ut?"), and on confirmation ends exactly A's session
  (`doBrowserLogout` uses the session from the token; B untouched). Logging out the last-used account needs no confirmation.
  Admin API check after each step is in the script output. Stale device-cookie entries are pruned on the next chooser request;
  a client bound to a dead session gets the chooser (D7).
- **Account console**: `AccountConsole.init` reads `KEYCLOAK_IDENTITY` only for page chrome. The SPA does its own OIDC login
  through the realm browser flow, so with the self-only flow as realm browser flow it gets the chooser, and its REST API
  answers for the account that was chosen (A) while `KEYCLOAK_IDENTITY` is B. Its `prompt=none` re-check uses its binding.
- **Session status iframe**: in 26.8 `KEYCLOAK_SESSION` holds SHA-384(sessionId) of the **last used** account only
  (`login-status-iframe.html` compares it with the client's `session_state`). Client bound to A, last login B => "changed".
  Each silent login rewrites `KEYCLOAK_SESSION`, so two clients bound to different accounts with iframe polling would
  re-authenticate each other forever (verified that the cookie flips A -> B between silent logins; not run in a real browser).
  Mitigation: services must disable the iframe (`checkLoginIframe: false` in keycloak-js; most modern browsers block the
  third-party-cookie iframe anyway). Consider documenting this in the client config guide.
- **Scoutnet re-fetch**: `ScoutnetCookieAuthenticator.refreshProfileIfNeeded` (extracted, now public) is used for every
  attach, with the same throttle/config key. Test: interval 0, silent login works with the stored token; after the stub revokes
  the token, silent attach is refused (`login_required` / password form). Requires "remember me" at password login, as today.
  Phase 1 fallback for a dead token is the password form (which reuses the same user's session); the "needs reconnecting" state
  is not implemented.
- Not tested: expired login page ("already logged in" path in `SessionCodeChecks` ~line 206, `ALREADY_LOGGED_IN` to the client),
  real browsers, `form_post`, remember-me vs non-remember mixes, offline sessions, consent screens.

## Non-public Keycloak internals used (upgrade risk)

| What | Where | Risk |
|---|---|---|
| `CookieProviderFactory` SPI (internal SPI, warning KC-SERVICES0047) + `DefaultCookieProvider` (class in `keycloak-services`) | `ScoutidCookieProvider*` | **High.** Depends on the one static method in `AuthenticationManager` not changing and on `DefaultCookieProvider`'s constructor/`get`. Cookie SPI is young (26.x). The e2e test "B logs in" + "both sessions alive" catches regressions on each upgrade. Also replaces the cookie provider globally (behaviour only differs when the note is set); pin with `--spi-cookie--provider=scoutid` for certainty. Long term: propose an upstream hook or flag. |
| `AuthenticationProcessor.FORWARDED_PASSIVE_LOGIN` note + `forceChallenge` | chooser, prompt=none | Medium. Semantics of that note could change. Test covers it. |
| `AuthenticationManager.isSessionValid`, `.backchannelLogout(session, us, true)`, `new AuthenticationManager().expireIdentityCookie`, `.SSO_AUTH`, `.USER_SESSION_PERSISTENT_STATE`, `authenticateIdentityCookie` (info only) | chooser | Low-medium: public static in `keycloak-services` (not the SPI module) |
| `AuthenticatorFactory` SPI (internal, but already used by this provider) | all | Low (already used) |
| `ClasspathThemeResourceProviderFactory` | fallback templates | Low |
| `KeyManager` / `KeyWrapper.getSecretKey()` for the HMAC key | device cookie | Low (public SPI) |
| `UserSessionProvider.createUserSession(...)` | password authenticator | Low (public SPI) |
| Client notes `prompt`, `login_hint`, `response_type`, `state` | chooser | Low |

## What was built

- `src/main/java/se/scouterna/keycloak/chooser/`
  - `DeviceCookieCodec`, `DeviceCookieData`, `DeviceCookieStore`: signed per-realm cookie (pure codec is unit-tested).
  - `AccountSelector`: the selection rules table as a pure function.
  - `AccountEligibility` (+ `ChooserMode`, `AuthMethod`): the method filter extension point. `DEFAULT`: self-only accepts
    `PASSWORD`/`BANKID_SELF`, rejects `BANKID_GUARDIAN` (reason `not_available_here`); chooser accepts all.
    Pass a custom implementation to `new AccountChooserAuthenticator(eligibility)` to extend.
  - `AccountChooserAuthenticator(+Factory)`: id `scoutid-account-chooser`, config `scoutid.chooser.mode` = `self_only|account_chooser`
    and `scoutnet.fetch.interval.minutes`.
  - `ScoutidPasswordAuthenticator(+Factory)`: id `scoutid-password-account` (password form, new separate session, registers in cookie).
  - `ScoutidCookieProvider(+Factory)`: the workaround above.
  - `ScoutidThemeResourceProviderFactory`: serves `theme-resources/templates/scoutid-chooser.ftl` and `scoutid-continue.ftl`
    to any login theme that does not ship its own.
- `ScoutnetAuthenticator` (hook `onCredentialsAccepted`) and `ScoutnetCookieAuthenticator` (`refreshProfileIfNeeded`) refactored; the
  existing flow and its tests are unchanged in behaviour.
- `proto/`: `docker-compose.spike.yml` (project `scoutid-spike`, Keycloak on 18080, stub on 18090), `spike-stub/stub.py`
  (users 1001 anna/pw1, 1002 bertil/pw2, 1003 cecilia/pw3; `POST /admin/revoke/<no>`), `keycloak-config/spike-realm.yaml`
  (realm `spike`, flows "ScoutID self only" and "ScoutID account chooser", clients `site-self`, `site-chooser`, `site-chooser2`;
  realm browser flow = self only), `spike_test.py`.
- Flows (see `proto/keycloak-config/spike-realm.yaml`): `[scoutid-account-chooser ALTERNATIVE (config per mode), scoutid-password-account ALTERNATIVE]`.
  Production-ready config for `keycloak-config/` was deliberately not changed; copy from the spike realm.

## How to run

```
docker run --rm -v "$PWD":/w -v "$HOME/.m2":/root/.m2 -w /w maven:3.9-eclipse-temurin-21 ./mvnw -q package   # includes unit tests
docker compose -f proto/docker-compose.spike.yml up -d     # first start ~2-3 min (Keycloak augmentation), then config import
python3 proto/spike_test.py                                # needs only python3 stdlib
docker compose -f proto/docker-compose.spike.yml down -v
```
After rebuilding the jar: `docker compose -f proto/docker-compose.spike.yml restart keycloak` (re-augments, ~2 min).
For manual clicking use a browser on `http://localhost:18080/realms/spike/protocol/openid-connect/auth?client_id=site-chooser&redirect_uri=http://localhost:19000/cb&response_type=code&scope=openid`
(callback will not resolve; the code is in the address bar).

## Template data contract (for the Keycloakify theme)

Pages are rendered with `context.form().createForm("scoutid-chooser.ftl" | "scoutid-continue.ftl")`. Attributes:
`scoutid` (object below) and `scoutidJson` (same content as a JSON string, convenient when the theme cannot read nested attributes).

```
scoutid = {
  view:          "chooser" | "continue",          // continue = "Fortsätt som {name}" (exactly one account shown)
  mode:          "self_only" | "account_chooser",
  serviceName:   client display name (falls back to clientId),
  singleAccount: boolean,                          // true for view=continue
  preselected:   account key or null,              // login_hint + prompt=select_account
  fields: { action: "scoutid_action", account: "scoutid_account",
            actions: ["select","continue","add","logout_all"] },
  accounts: [ { key, displayName, memberNo|null, primaryGroup|null,
                eligible, ineligibleReason: null|"not_available_here",
                badge: "signed_in"|"via_eid"|"guardian",
                preselected, lastUsed } ]
}
```
Form contract: `POST url.loginAction` with `scoutid_action` = `select` (+ `scoutid_account=<key>`), `continue` (+ account key),
`add` (goes to the Scoutnet password form, existing sessions untouched), `logout_all`. Ineligible accounts are listed with
`eligible=false` and must not be selectable. The `view=continue` page contains only the one account. Swedish strings are
hardcoded in the fallback templates; the theme should use its own message bundle. The password form is the standard
`login.ftl` (`createLoginUsernamePassword`); a "Tillbaka" link to the chooser is not implemented (needs one more action).
Keycloakify note: custom page ids need handling in the theme and extra attributes need exposing to `kcContext`.

## What agent D (integration) must know

1. The `ScoutidCookieProvider` workaround is mandatory; without it the second login deletes the first account's session.
   Keep `ScoutidCookieProviderFactory` registered (`META-INF/services/org.keycloak.cookie.CookieProviderFactory`).
2. Always use `scoutid-password-account` (not `scoutnet-authenticator`) after the chooser in multi-account flows.
3. Do not mix: a client on the old "ScoutID browser login" flow (cookie authenticator) still deletes sessions via the
   same Keycloak code path only if the cookie provider note is set, so it is safe, but it will follow `KEYCLOAK_IDENTITY`.
   The realm browser flow (used by the account console) should be the self-only flow.
4. Bindings are written on every successful chooser/password login for that client; `prompt=select_account` plus choosing
   updates them. `login_hint` (username, member number, `<no>@scoutnet`, or email) overrides the binding and, with
   `select_account`, only preselects.
5. `prompt=none` with exactly one eligible account and no binding is silent (design doc D12 only requires the "Fortsätt" page when
   interactive). Change in `AccountSelector.decide` if the opposite is wanted.
6. Phase 2 hooks: record `BANKID_SELF`/`BANKID_GUARDIAN` via `DeviceCookieData.addAccount(sessionId, method)` and set the
   session notes (`scoutid_auth_method` is already written for password sessions). Guardian sessions must also be ended with the
   parent session; not built.
7. Known gaps: no "needs reconnecting" state (dead stored token falls back to the password form), no back link from the
   password form, no standalone logout-all endpoint (it is a chooser action, CSRF-protected by the flow's action URL), `Secure` flag on
   the device cookie only for https/localhost, iframe flapping mitigation is a client setting, action-token flows
   (`LoginActionsServiceChecks`) still refuse a different user than `KEYCLOAK_IDENTITY`.
