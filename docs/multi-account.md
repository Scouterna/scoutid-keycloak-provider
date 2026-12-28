# Multi-account login, phase 1

Design and decision numbers (D1 to D36, R1 to R9): [multi-account-login-plan.md](multi-account-login-plan.md)
(only on the reference branch `proto/multi-account`). This page says what phase 1 does in production.

## What it does

Several Scoutnet accounts can be logged in in one browser. Each account has its own, ordinary Keycloak user
session, so tokens, refresh, logout, events and the admin console work as for any login. A signed device cookie
lists the accounts of the browser and which account each website used last (its *binding*). An account chooser, modelled on
Google's "Choose an account", lets the user pick, add or remove accounts. It is shown at every interactive login once the
browser has an account; only silent requests (`prompt=none`) and a `login_hint` naming the account the website last used
skip it.

Not in phase 1: BankID, person users, links, guardian or child accounts. The provider has no surface for any of
these: the chooser page has no badge, eligibility or guardian fields, and there is no account that a service could be refused.

## One login flow for every service

The realm's browser flow is `ScoutID login` (chart: `02-authentication.yaml`); no service needs a flow override. Its steps,
all ALTERNATIVE:

1. `scoutid-account-chooser`: single sign-on. Shows the chooser, or for a silent or hinted request re-uses an account's
   session without a page; either way with the throttled Scoutnet refresh.
2. `identity-provider-redirector`: `kc_idp_hint` (for example Microsoft login) when no account was used; with a signed in
   account on the device the chooser comes first, and "Använd ett annat konto" then goes to the identity provider.
3. `scoutid-password-account`: the Scoutnet password form, with "remember me".

The only setting of the chooser step is `scoutnet.fetch.interval.minutes` (default 60). The chooser must be a top-level step:
nested in a subflow it logs a warning (once per client), because the cookie provider (D30) only recognises a top-level
chooser and consent could fail with several accounts.

A browser with one account needs one click on the chooser, not the password, at each interactive login; silent requests
use that account without a page. When its session has ended the chooser shows it greyed. A session from before this flow is adopted (D19), so the rollout of the flow itself
logs nobody out. (The session limits of the data freshness release before it do: a session without remember-me that is
older than 60 minutes ends at that upgrade, and a younger one without a stored Scoutnet key and recorded fetch time ends at
its next refresh.)

Only a completed login counts. A session whose login stopped at consent or a required action (declined, or abandoned) is
not used by the chooser: the account shows as signed out, and using it asks for the password again.

A request that demands a new authentication (`prompt=login`, `max_age`, SAML `ForceAuthn`, a `kc_action` that needs a
recent login) goes to the password form; after `max_age` and the like the chosen account's member number is filled in.
`prompt=login` and `ForceAuthn` skip the chooser.

An identity provider login (`kc_idp_hint`, or a button on the password form) is an ordinary Keycloak login: like any such
login it ends the last used account's session in this browser, and its own account is listed at the next request.

## SAML services

The same rules apply to clients with the SAML protocol:

| SAML request | Counts as |
|---|---|
| `IsPassive="true"` | `prompt=none`: the bound live account, else the only live one of a service without binding, else a response with status `NoPassive` (no page; SAML has no `account_selection_required`) |
| `ForceAuthn="true"` | `prompt=login`: the password form |
| `Subject` `NameID` | `login_hint` |

Keycloak keeps `ForceAuthn` (a client note) and the `NameID` (the `login_hint` note) but passes `IsPassive` on to nobody: it
runs a passive request through the authenticators without saying so. The chooser therefore reads it from the request
itself (`SamlRequests`: redirect and POST binding, with Keycloak's parser). A request that cannot be read is an interactive
login; so is one over the artifact binding, where the request holds no `SAMLRequest`. If Keycloak starts to mark passive
requests, the e2e quirk test fails and this can go.

## Guardian login: one setting per service

A service allows guardian logins by having the client scope `scoutid-guardian-login` as a **default** scope
(`GuardianLogin.allowed(client)`); without it the service is "self only". Nothing else is set per service. Phase 1 has no
guardian accounts, so the setting changes nothing yet: the scope and `GuardianLogin` are a seam for phase 2, which nothing
calls today.

The claim `scoutid_relation` (`self` today) is in ID token, access token, userinfo and introspection for every service: the
chart maps it on the `profile` scope, next to the member number (D21/D33). Services identify users by the member number,
never by `sub` (unless it is overwritten with the member number) or email (D34).

## Device cookie secret

The device cookie `SCOUTID_DEVICE` is HMAC-SHA256 signed with a secret from the environment:

- `SCOUTID_DEVICE_COOKIE_SECRET`, 32 characters or more, random. The chart takes it from an existing Kubernetes
  Secret (`scoutid.deviceCookie.*`); there is no default anywhere.
- `SCOUTID_DEVICE_COOKIE_SECRET_PREVIOUS` (optional): still verifies, never signs. Rotation: new secret in
  `..._SECRET`, old one in `..._PREVIOUS`, and remove the old one 90 days later, the lifetime of a cookie. A cookie
  signed with the previous key is rewritten with the active one at its next use; a browser not seen in those 90 days has
  no cookie left. The key id in the cookie is derived from the secret, with a label of its own.
- A blank variable counts as unset. A secret that is set but shorter than 32 characters stops Keycloak from
  starting, so that a rolling restart does not replace working instances with ones that refuse every login. The same
  holds for `SCOUTID_TOKEN_KEY` (README, "Stored Scoutnet tokens").
- Without a secret nobody can log in through the `ScoutID login` flow (error page, ERROR log; WARN at startup); the
  chart therefore requires it. The admin console uses Keycloak's own flow and is not affected. A cookie that is not signed by a known key (tampered, foreign, rotated away) is ignored as if absent.

The cookie value is `<kid>.<base64url(json)>.<base64url(HMAC-SHA256(key, realm.kid.base64url(json)))>`; the json holds only opaque
ids: `{"v":1,"a":[[userId, sessionId, ...]],"b":{clientId: userId},"s":hash}` (an account without session ids is expired; an id
written as `~id` is a session of an earlier browser run, only to be ended; unknown fields are ignored). Path
`/realms/<realm>/`, HttpOnly, and like Keycloak's own identity cookie `SameSite=None; Secure` in a secure context (https,
localhost) and `SameSite=Lax` otherwise. SameSite=None is needed because a silent request (`prompt=none` in an iframe) is
cross-site: with Lax the login would see only `KEYCLOAK_IDENTITY`, the last used account, instead of the account the website is
bound to. CSRF: the chooser's forms post to the login action URL, which Keycloak protects with `session_code`; the cookie is
written once per response. Limits: 20 bindings, 3500 characters; beyond that the
oldest bindings go first, then signed out accounts, then the oldest ones (their sessions end), never the account just
logged in.

**Lifetime.** The account list, signed out accounts included, is kept for 90 days after the cookie was last written
(`Max-Age`), whatever happens to the sessions and with or without remember-me; "Ta bort ett konto" and "Logga ut från alla
konton" take accounts off it. The logins are not kept that long: a session opened without remember-me still ends with the
browser. The cookie holds, in `s`, the hash of a random value kept in a second, browser-session cookie `SCOUTID_BROWSER`.
When they do not match, the browser has been restarted: only remember-me sessions are still used and the other accounts
show as signed out, so the next login to them asks for the password. "Ta bort" and "Logga ut från alla konton" still end
their sessions on the server.

## Behaviour

Selection rules (`AccountSelector`, unit-tested row by row):

| Request | Result |
|---|---|
| `prompt=login` | password form |
| `prompt=select_account` | chooser (password form if the device has no account) |
| `login_hint` (member number, `<no>@scoutnet`, username; not email) | silent only if the one matching account is live and is the bound one. One expired match: the password form with the member number. Otherwise the chooser, with the hinted account first. Never the binding or another account instead |
| no hint, no prompt | the chooser, also with one account or a binding; no account: the password form |
| `prompt=none` | the bound live account (with a hint: only if it names that account); else the only live account of a website without binding; else `account_selection_required`; no live account: `login_required` |

The chooser is never shown twice in one login: it is a step before the password form, so a user who has just entered a
password (the first login on the device, or "Använd ett annat konto") goes straight on. `max_age` and other demands for a
new authentication show the chooser first and then the password form. The binding is what `prompt=none` uses.

With `kc_idp_hint` and no live account, a request that would only show signed out accounts goes to the identity provider.

Probing: under `prompt=none` a website must not learn which accounts a browser holds, nor get tokens for an account it was
never bound to. A hint that is not the bound account gives the same answer whether it names an account of the
device, an expired one or nothing. An interactive request with a `login_hint` shows the user a page (the chooser, or for an
expired account its password form) unless it names the bound account, so a website gets tokens without a click only for the
account it used last. `account_selection_required` carries `iss` (RFC 9207) and is recorded as a LOGIN_ERROR event.

Device cookie missing: then there is no binding information at all, and the session of `KEYCLOAK_IDENTITY` (the last used account,
which Keycloak's own login would also give) is adopted: the chooser lists it, and a silent request of a website without binding
information gets it. A website whose binding is
known but unusable never gets "the only account" (see the table). The device cookie outlives
`KEYCLOAK_IDENTITY`, so this takes the user (or the browser) removing it, and SameSite=None removes the cross-site cause.

Expired accounts (D35): when an account's session has ended (logout or expiry) it stays in the cookie with its user id
only; the chooser shows it greyed (`expired: true`, still selectable) with its name, looked up on the server, and nothing
else: no member number or group, since the card stays for 90 days and the next user of the computer sees it. Choosing it
opens the password form with the member number prefilled. "Ta bort ett konto" (`action=manage`) shows the same list with a
remove button per account until "Klar" (`action=done`); "Ta bort från den här enheten" (`action=remove` with
`selectedAccount`) ends the session if alive and forgets the account. Standard OIDC logout (RP-initiated) ends one
session; that account then shows as signed out, which is also how a second person gets on a shared browser: log out, then
"Använd ett annat konto". Logging out an account that is not the last used one shows Keycloak's "Do you want to log out?" page first; confirming
ends that account's session only.

"Logga ut från alla konton" is not on the chooser but on Keycloak's logout confirmation page
(`logout-confirm.ftl`, attribute `scoutidLogoutAll`). It posts to `POST /realms/<realm>/scoutid/logout-all`, which ends every
session of the device, forgets the accounts and shows `signed-out.ftl`. The form carries a CSRF token, valid for 10
minutes: a MAC with the cookie key over its expiry time, the accounts of the browser and the `SCOUTID_BROWSER` value. A
logout with `id_token_hint` for the current session shows no page, so it offers no such button.

Adoption (D19): a session already named by `KEYCLOAK_IDENTITY` (logged in before, or through an identity provider)
is added to the device list at the first chooser request, so such a login is kept. Keycloak's own cookie
vouches for it; the device cookie never lets in anything that `KEYCLOAK_IDENTITY` would not.

Freshness and remember-me are as today: choosing an account runs the same throttled Scoutnet refresh as the cookie
authenticator (`ScoutnetCookieAuthenticator.refreshProfileIfNeeded`, extracted unchanged). If a fetch is due and the stored token
is missing or rejected, the user gets the password form with the member number prefilled, and the password login
reuses the account's session if its remember-me matches the form's. Unticking "remember me" ends the account's
remembered sessions and opens one that ends with the browser. A password login stores a persistent token only with remember-me (S8-S10 unchanged).

A signed out card shows the name only. When two cards in the list have the same name (one person with two member
accounts, or two people on a shared computer), the signed out ones also show the last three digits of the member number,
e.g. "Förälder A · …001". The page never gets the whole number of a signed out account.

Consent is per user: after the account is chosen the flow ends normally, so Keycloak's consent step runs for that account.

Page contract with the theme (`src/login/multiAccount.ts`):
`account-chooser.ftl` attributes `serviceName`, `removeMode`, `accounts[]` (`key` = the user id, `displayName`, `expired`;
`memberNo` and `primaryGroup` only when not expired, `memberNoSuffix` only when expired and another card has the same
name); form fields `selectedAccount`, `action` = `add` | `manage` | `done` | `remove`.
The password form gets `addAccountBackUrl` when opened from the chooser. `signed-out.ftl` gets `backUrl` (the service's base URL, if it has one), `logout-confirm.ftl` gets `scoutidLogoutAll`
(`action`, `token`). The consent page (`login-oauth-grant.ftl`) gets
`scoutidAccount` (`displayName`, `memberNo`) for the consenting account, from `ScoutidLoginFormsProvider` (a login forms provider
with `order()` 100 that only adds those two attributes; every other page is unchanged).

## Version endpoint

`GET /realms/<realm>/scoutid/version` answers `{"version":"<x>"}` from the environment variable `SCOUTID_VERSION` (`unknown` if
unset) and nothing else. The image sets it from the release tag; staging checks read it.

## D30: the cookie provider workaround, re-evaluated

Problem: Keycloak's static `AuthenticationManager.redirectAfterSuccessfulFlow` ends the session named by the request's
`KEYCLOAK_IDENTITY` after every login, whoever it belongs to. Without a workaround, adding or choosing an account ends the
previously used one. Keycloak 26.8.4 has no hook, option or SPI for this (the method is static, nothing in the
authenticator context reaches it), and the other routes cost more:

- renaming/forging `KEYCLOAK_IDENTITY` per request: cookies are read from the request headers, which an authenticator cannot rewrite;
- a custom login endpoint or Keycloak fork: far bigger and harder to upgrade;
- a single session per browser with account switching inside it: loses per-account tokens, refresh, logout and events.

Decision: keep the workaround, in its smallest form. `ScoutidCookieProvider` (a `CookieProviderFactory`, `order()` 100, so it replaces
the default) extends `DefaultCookieProvider` and answers "no cookie" for `IDENTITY` and `SESSION` only while the authentication
session carries the note `scoutid.attached.session` (the id of the session our authenticators attach, set right before they attach it).
For SESSION it answers "no cookie"; for IDENTITY it answers a cookie value for the attached session itself (see the next section).
Everything else is the default. (The prototype's second job, withholding the SSO cookies from guardian sessions, is not needed in phase 1.)

Upgrade risk: high-ish. It depends on the internal `CookieProvider` SPI (logged as internal), the `DefaultCookieProvider`
constructor, and on the removal still going through the cookie provider. Guards: the e2e test
`test_multi_account.TwoAccounts.test_keycloak_keeps_other_sessions` fails loudly on an upgrade that changes it (account A's session
disappears when B logs in); the Keycloak upgrade PR must be green on it. Keep the factory registered
(`META-INF/services/org.keycloak.cookie.CookieProviderFactory`). If it breaks and cannot be fixed quickly, the login flow
falls back to losing the other accounts, never to mixing them up. Long term: ask upstream for a hook.

Other internals used: `AuthenticationProcessor.FORWARDED_PASSIVE_LOGIN` (`account_selection_required`; covered by the prompt=none e2e tests),
`AuthenticationManager.isSessionValid`, `backchannelLogout`, `expireIdentityCookie`, `authenticateIdentityCookie`, `SSO_AUTH`,
`USER_SESSION_PERSISTENT_STATE`, `Urls.realmLoginRestartPage`.

## Consent and required actions

Keycloak's consent and required action steps run in later requests and find the user session through `KEYCLOAK_IDENTITY`, or
else by the id of the root authentication session (which Keycloak sets to the session in `KEYCLOAK_IDENTITY` when the login
starts: some other account's, with several accounts). Neither matches a session the chooser attached from the list, so Keycloak
would open a second session, or stop with "different user authenticated". Once an authenticator has attached a session,
`ScoutidCookieProvider` therefore answers `KEYCLOAK_IDENTITY` with a cookie value for that very session (built by Keycloak's
`createIdentityToken`, valid for this request only, never sent to the browser). Every later step of the login then finds the
attached session, and the final redirect has no other session to end. For the authorization request (OIDC or SAML) of a
chooser-flow client the real cookie is hidden, so the root authentication session gets a fresh id, which a session created by `Sessions.create`
takes (state `LOGGED_IN`, as in Keycloak's `attachSession`). Result: consent is asked once per user and client and never
creates another session (e2e `Consent` and the multi-account tests with consent-required clients). An account can list more than
one session in the device cookie (for example after a remember-me upgrade); the newest is used and all are ended on remove and sign-out.

## Phase 2 UX rules (decided)

No code for these in phase 1; they bind the phase 2 pages and flows.

- On the login page "Behöver du hjälp att logga in?" sits below the BankID option.
- When an e-ID provider is configured, the help text briefly explains BankID and says that the first BankID login asks the user
  to link their account(s). The text is shown only when an e-ID provider exists.
- Adding a child is a call to action of its own (a row like "Använd ett annat konto"), not a text link. The BankID
  button also belongs on the chooser, not only on the password form.
- A username/password login never shows link prompts (connect yourself, a child or BankID), in any service. Linking happens only
  right after a BankID login, or from the linked-accounts page the user opens themselves.
- Link steps after a BankID login are interstitials. Each can be skipped, and the user then returns to the original
  authorization request.
- Self-only services never offer "lägg till barn". In a self-only service the BankID path may only resolve the user's own
  account (connect-self).

## Known limits

- The session status iframe (`KEYCLOAK_SESSION`) tracks the last used account only; services bound to different accounts should
  disable it (`checkLoginIframe: false` in keycloak-js).
- `account_selection_required` is built for the query and fragment response modes (and form_post); signed JWT modes answer in the plain mode.
- Action-token flows (for example required actions by email) still refuse a user other than `KEYCLOAK_IDENTITY`.
- On the chooser the account a `login_hint` names comes first but is not marked (the page contract has no field for it).
