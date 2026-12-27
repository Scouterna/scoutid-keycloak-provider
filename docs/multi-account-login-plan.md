# Multi-Account Login and Parental Access — Design

**Status: design; Phase 1 and Phase 2 prototyped on branch `proto/multi-account` (see `proto/README.md`).** Extends Phase 3 and Phase 4 in
[persistent-token-plan.md](persistent-token-plan.md). Based on `origin/main`
(provider `899913f`). The repos have no `master` branch.

> **Terminology:** "BankID" in this document stands for any accepted e-ID (BankID,
> Freja eID at Extended/Plus, later others) unless a section says otherwise. See
> "Person users".

## Decisions log

| # | Decision |
|---|---|
| D1 | Google-style model: a browser can hold several logged-in accounts and switch between them. |
| D2 | Each service chooses one of two login methods: **self only** or **account chooser**. |
| D3 | Self only is about identity, not age. No age blocking. Accounts reached through someone else's login are never accepted. |
| D4 | BankID is allowed in self-only services, but only for the account holder's own account (personnummer verified against Scoutnet). |
| D5 | Self-only services also show a chooser when more than one eligible account is present. |
| D6 | A session from a self-type BankID link has the same lifetime as a password session. |
| D7 | When a website's bound account has expired, show the chooser (no forced re-login as the same account). |
| D8 | "Drop this website's binding but keep the account" is deferred. Website logout plus standard OIDC logout cover the need for now. |
| D9 | Order of work: multiple Scoutnet accounts in one browser first, then identity links. |
| D10 | Next step is a prototype built by sub-agents against mocked Scoutnet and mocked BankID, not production code. |
| D11 | Accounts a service does not allow are shown greyed out with a short label, not hidden. |
| D12 | With exactly one eligible account and no binding, show "Fortsätt som {name}" with a way to pick another account, instead of logging in silently. |
| D13 | BankID login always creates a separate **person user** (not a `<member_no>@scoutnet` user). The person user is linked to member accounts: a *self* link to their own account, *guardian* links to children. |
| D14 | Scoutnet will provide a link endpoint (personnummer → self/guardian accounts, service-token authenticated). Design for it now behind a link-source interface; it does not exist yet. |
| D15 | With the Scoutnet endpoint, profiles of linked accounts are fetched using the related BankID login (no member token needed). |
| D16 | Whether manual linking reaches production is decided later, depending on Scoutnet's delivery. |
| D17 | When the Scoutnet endpoint arrives, users with manual links are shown a prompt urging them to fix their links. |
| D18 | Legal ownership (GDPR, child notification, retention) is deferred. |
| D19 | Existing logged-in users are adopted into the device cookie at rollout without being logged out. |
| D20 | Native apps and embedded web views not sharing the browser's account list is acceptable. |
| D21 | *(Proposed)* Token contract: `sub` and all claims describe the chosen account, so simple clients work unchanged. Guardian logins also carry the standard `act` claim and a flat `scoutid_relation` claim. |
| D22 | *(Proposed)* Audit events as described under "Audit". |
| D23 | *(Proposed)* The person user is about a **verified personnummer**, not about one e-ID. BankID and Freja eID (and later others) both resolve to the same person user. |
| D24 | Person usernames: `<member_no>@eid` when the person has a self link, otherwise `p-<uuid>@eid`. The username is derived from the self link and renamed when it appears or disappears. The person user is never offered to services; services only receive member accounts. |
| D25 | Phases 1 and 2 need **no Scoutnet changes**. Until the Scoutnet endpoint exists, a self link is proven by one Scoutnet login with the username fixed to the e-ID-verified personnummer. Every other link is a guardian link. |
| D26 | Scoutnet confirmed: a personnummer login only ever returns the member's own account, never a child's. |
| D27 | *(Proposed)* "Connect yourself" and "connect your child" are separate actions, never one form that guesses. "Connect yourself" is offered once, right after the first e-ID login. |
| D28 | Prototype UX defaults: children's badge "Ditt barn"; "Lägg till barn" only shown when an e-ID person is logged in; "Ta bort" asks for confirmation; reconnect cards hide the badge. |
| D29 | The age rule is withheld for now (likely replaced by more complex logic later). The prototype has no age threshold. |
| D30 | Spike result accepted for the prototype: a replacement `CookieProvider` hides Keycloak's identity cookie during our login steps, because `AuthenticationManager.redirectAfterSuccessfulFlow` otherwise removes the previous session regardless of user. Production acceptability decided after the prototype. |
| D31 | A ScoutID password login can act as the person, as an alternative to e-ID. (a) Password login to a member account with a self link resolves to that person and offers its guardian links. (b) A password login with a personnummer username proves that personnummer at Scoutnet-password strength, and can create or find the person user. Each person session records its assurance (`eid` / `scoutnet-password`); policy decides which links each assurance unlocks. |
| D32 | First case study for a multi-account service: the Joomla plugin `byhq-ab/joomla-hq-oidc`. |
| D33 | *(Proposed, prototype default)* `scoutid_relation` is always present for every client (`self` included), from a default scope, so a missing claim never silently means "probably self". |
| D34 | Services identify users by the member number, never by `sub` unless it is overwritten with the member number (`sub` is a Keycloak UUID that is not guaranteed to be stable), and never by email (parents and children may share one). Goes in the service guide. |
| D35 | Like Google: an account whose session has expired stays in the chooser, greyed out with its name, and selecting it opens the password login with the member number prefilled. Explicit "logga ut från alla konton" and "ta bort från den här enheten" remove it. The device cookie stores only the user id for such entries; the name is looked up server-side. |
| D36 | *(Proposed)* Services can require an authentication level via OIDC `acr_values` / Keycloak's per-client "Minimum ACR value". The chooser shows sessions below the required level greyed out with a step-up action (e.g. "Logga in med BankID"). See scoutid-keycloak `docs/authentication-levels.md`. |
| D37 | One chooser, like Google's "Choose an account" (supersedes D12 and the UX below where they differ): no "Fortsätt som" page and no "always use this account" setting. The invisible per-website binding replaces the setting: choose once per website, then it is silent. A browser whose only account is signed out shows it greyed. See scoutid-keycloak-provider `docs/multi-account.md`. |
| D38 | *(Proposed, phase 2+)* Passkeys log a user in as **themselves**; a passkey never creates a guardian link. See "Passkeys". |
| D39 | *(Phase 2+)* Scoutnet application ids: one for ScoutID's own data key, and each guardian's own on a child's account, built from the guardian's BankID name. The same name means the same guardian. See "Scoutnet application ids". |

### Changes after review (prototype)

| # | Decision |
|---|---|
| R1 | The device cookie is a browser-session cookie (no Max-Age) unless a listed session was opened with remember-me; then its Max-Age is the remember-me session lifespan. It never outlives the sessions it lists. It is capped (20 bindings, 3500 bytes encoded): the oldest account is dropped and its session ended. |
| R2 | A linked (guardian) session lives only as long as its person session and its link. Ended at once on: unlink, Scoutnet link sync removing or changing a link, person logout, "Logga ut alla". Keycloak has no per-session idle timeout, so the protocol mapper also refuses to issue tokens (refresh included: `invalid_grant`) for a linked session whose person session is gone or whose link no longer exists. Introspecting such a session errors instead of answering `active:false`. A password-assured person session ends with its password login at the next chooser use only (the mapper does not check the basis session). |
| R3 | The legacy "ScoutID browser login" flow is removed from the config (the authenticator class remains, refuses guardian sessions). Guardian sessions never get `KEYCLOAK_IDENTITY` / `KEYCLOAK_SESSION`, so no flow that trusts those cookies (the admin console's built-in `browser` flow) can pick them up. Logout with `id_token_hint` ends the guardian session. |
| R4 | A client without the default scope `scoutid-delegation` is treated as "self only" by the chooser flow (warn in the log): no guardian session can be opened for it, forged selections included. |
| R5 | D31 policy in one place (`LinkPolicy` javadoc): every assurance may use existing links, only `eid` may create a guardian link. Badges say what really happened: guardian = "Ditt barn", `eid` only for a self session of an e-ID person, otherwise "Inloggad". |
| R6 | Fetch interval 60 minutes in the prototype config (same as production). The chooser page never asks Scoutnet; a failed attach (token rejected) sets a `scoutid_reconnect` note on the session, which the chooser shows as "reconnect". Timeout/5xx keeps the session (no reconnect). A login counts as a fetch. |
| R7 | Standard logout (RP-initiated, id_token_hint) ends one session (D8 stands); "Logga ut alla" is the only way to end everything. |
| R8 | Unknown Scoutnet `relation` values are ignored (warn), never mapped to guardian. The HMAC key is created at startup and on realm creation, with a key id (`<kid>.<base64>`; the cookie's MAC is `<kid>.<hex>`). `findBySelfMember` checks the self link, not just the username. |
| R9 | Known limits: a child linked as guardian of its own holder is not detected (needs the clear personnummer, never kept; the later self link replaces it); `findOrCreate` of a person can race in two transactions (documented). |
| R10 | 2026-12-27, corrected by the maintainer: D34 said services must match users on `sub`, never on username. That was wrong; D34 now says member number. |

## Goal

A login experience similar to Google's multi-account sign-in:

- A browser can hold several logged-in ScoutID accounts at once and switch between
  them without logging in again.
- A person who has logged in with BankID gets every account linked to their identity
  offered in that browser, on any device. Example: a parent and their children.
- Each service chooses whether users may act only as themselves, or may pick any
  available account.

## Concepts

### Two login methods (chosen per service)

| Method | Who is offered | Intended for |
|---|---|---|
| **Self only** | Accounts logged in *as themselves*: a password login, or BankID with a **self** link | Services where the user must always be themselves (e.g. adult/leader services) |
| **Account chooser** | Every account in the browser, including accounts reached through a **guardian** link | Family/member services where a parent may act as a child |

Both methods show a chooser when more than one eligible account is present, plus
"add another account". Each service is bound to one of two Keycloak authentication
flows through the client's flow override. This is native Keycloak configuration,
managed with keycloak-config-cli.

Self only is about **identity, not age**. Nobody is blocked by age. The rule is only
that an account reached through someone else's login is never accepted.

### Two ways an account gets into the browser

| | Proven in this browser | Linked to an identity |
|---|---|---|
| How | Logged in with that Scoutnet account's password on this device | The account is linked to a BankID identity |
| Scope | This device only | Any device, after one BankID login |

### Two kinds of BankID link

| Link | Meaning | Verified by | Self only | Chooser |
|---|---|---|---|---|
| **self** | The BankID holder *is* the account holder | BankID personnummer = personnummer in Scoutnet | ✅ | ✅ |
| **guardian** | The BankID holder may act for the account | Phase 1: logging in once as the child (manual). Later: guardian data from Scoutnet | ❌ | ✅ |

**Proving a self link before the Scoutnet endpoint exists (D25):** after an e-ID login
ScoutID holds a verified personnummer P. The person is offered "Koppla ditt eget
medlemskonto" with the username **fixed to P** (prefilled from the e-ID, not editable)
and types only their Scoutnet password. ScoutID calls the existing `/api/authenticate`
with P. If it succeeds, the returned account is the one Scoutnet holds under P, so it is
a self link; the returned profile gives the member number (username becomes
`<member_no>@eid`). The same login stores a persistent Scoutnet token. A parent cannot
create a self link to a child this way, because the username is locked to their own
personnummer. Anything linked differently is a guardian link.

Limits: one password login is needed (also after late membership), and members without a
personnummer in Scoutnet cannot self-link this way. Once the Scoutnet endpoint exists,
self links are created automatically at e-ID login.

### Person users (D13, D23)

An e-ID login (BankID, Freja eID, later others) always resolves to a **person user**, a
Keycloak user separate from any member account. The person user represents *a verified
personnummer*, not a specific e-ID provider.

**Naming (proposed):**

| Thing | Name | Notes |
|---|---|---|
| Concept | *person* (sv. person) | As opposed to a member *account* |
| Username | `<member_no>@eid` with a self link, otherwise `p-<uuid>@eid` (D24) | Follows `<member_no>@scoutnet`: the suffix names the namespace. Digits-only vs `p-` prefix can never collide. The UUID is random, never derived from the personnummer. Both forms are safe in the admin console, logs and events |
| Identity provider aliases | `bankid`, `freja` | Both linked to the same person user |
| Matching attribute | `pnr_hmac` | HMAC-SHA256 with a realm secret over the normalised 12-digit number. Used only to find the person user. Hidden from the user profile and account console |
| Display name | `firstName`/`lastName` from the e-ID claims | Refreshed at each e-ID login, used in the chooser |
| `act.sub` in tokens | The person user's Keycloak ID | Opaque to services |

**Username lifecycle (D24):** the username is *derived from the self link*, never the
other way round. When a self link appears (late membership, Scoutnet sync), rename
`p-<uuid>@eid` → `<member_no>@eid`. If the self link disappears, rename back. Each
rename is an audit event. Renaming is safe because everything stable (e-ID links,
sessions, guardian links, `act.sub`) uses Keycloak's internal user ID, and the person
user is never offered to services. Scoutnet's one-person-one-member rule, plus Keycloak's
unique usernames, prevent two people claiming one member number.

**One person, several e-IDs:**

- Each e-ID is linked **one-to-one** to the person user, using Keycloak's ordinary
  federated identity link. Keycloak allows one link per provider per user, so `bankid`
  and `freja` can sit on the same user. Keycloak's broker login expects one user per
  external identity, so links never go from an e-ID to member accounts.
- First login with any e-ID: a custom step in the first-login flow for identity providers
  computes `pnr_hmac` and looks for an existing person user. If found, it links the new
  e-ID to it; otherwise it creates the person user. This replaces Keycloak's default
  "match existing user by email".
- **Only verified personnummer count.** BankID always qualifies. Freja eID only at
  registration level **Extended or Plus**: Basic does not verify identity and does not
  return a personnummer. The Freja provider requests a minimum registration level.
- **To verify:** what each provider puts in `sub`. If a provider's `sub` *is* the
  personnummer, Keycloak stores it in clear text in the federated identity link
  (`FEDERATED_USER_ID`), which defeats the hashing. Prefer a broker/configuration with
  an opaque `sub`, or map the ID ourselves.
- Edge case: someone with a samordningsnummer who later gets a personnummer becomes a new
  person user. Rare; handled by an admin merge.
- Links go from the person user to member accounts, and are **our own data**:
  `{type: self|guardian, member_no, source, created, ...}`.
- The personnummer is stored as a keyed hash (HMAC with a realm secret), enough to match
  against Scoutnet without keeping the number in clear text.
- **Late membership:** a person who becomes a member later gets a self link automatically
  at their next BankID login (or when the member account logs in and matches), with
  nothing to migrate.
- **Non-member parents** exist naturally: a person user with only guardian links.
- **Session model:** the person user's session is the anchor in the browser. Member
  sessions opened through its links (self or guardian) never outlive it.
- The person user is **never offered to services** (D24). Services only ever receive
  member accounts.

## Architecture

### One Keycloak session per account

Keycloak keeps one login session per browser per realm, in the `KEYCLOAK_IDENTITY`
cookie. Instead of changing that model:

- Every account in the browser has its **own real Keycloak user session**. Tokens,
  refresh, `sub`, the existing mappers, events and admin session views keep working
  unchanged.
- A new signed, HttpOnly **ScoutID device cookie** (per realm) holds:
  - the **account list**: the session IDs present in this browser, and how each one
    was authenticated (password / link-self / link-guardian / person; the name says which link a session came through, not how the person proved who they are: that is the person session's assurance);
  - the **website bindings**: a map from client ID to session ID, meaning "this website
    uses this account in this browser".
- The chooser authenticator validates the chosen session from the list and attaches it
  with `context.attachUserSession(...)`, as `ScoutnetCookieAuthenticator` already does.
- A session opened through a guardian link carries session notes
  (`delegated_by=<parent user id>`, `auth_method=link-guardian`). A mapper turns them
  into an `act` claim ([RFC 8693 §4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1)),
  so services can see that a parent is acting.

**Security point:** `KEYCLOAK_IDENTITY` then only means "the last used account". Neither
flow may trust it directly. Today `ScoutnetCookieAuthenticator` does
(`AuthenticationManager.authenticateIdentityCookie`). Both flows must go through the
device cookie and apply their own filter. Otherwise a parent who just picked a child for
one service would be logged in silently as the child in a self-only service.

### Account selection rules (per authorization request)

| Request | Behaviour |
|---|---|
| no `prompt` | Use the website's binding if its session is still alive and allowed by the method. Otherwise, if exactly one account is allowed, use it. Otherwise show the chooser. |
| `prompt=none` | Use the binding. If there is none and the choice is ambiguous, return `account_selection_required` (OIDC Core). |
| `prompt=select_account` | Always show the chooser. Update the binding. |
| `login_hint` | Preselect the matching account if it is present and allowed. |

Keycloak currently accepts `prompt=select_account` but ignores it. Honouring it lets
services use standard OIDC with no ScoutID-specific parameters.

### Switching the account a website uses

1. The website offers "Switch account" and starts a login with `prompt=select_account`.
2. ScoutID shows the chooser, filtered by the website's method.
3. The user picks account B, or adds a new account.
4. ScoutID returns a code and records the binding "website → B".
5. The website replaces its local login with B. This is the website's responsibility.
6. Account A stays logged in to ScoutID and still appears in the chooser.

## Token contract for services (D21, proposed)

Services range from full OIDC implementations to simple ones that only read `sub` and a
few claims. The contract works for both:

- **`sub` and every normal claim describe the chosen account.** A simple client sees an
  ordinary login by the child and needs no changes. OIDC Core (§2) requires clients to
  ignore claims they don't understand, so the extra claims below are safe.
- **The safety boundary is the login method, not the claims.** A service that must never
  see guardian logins chooses *self only*. It then never receives one, whether or not it
  reads the claims below.
- **`act`** (RFC 8693 §4.1, registered in the IANA JWT claims registry): present only in
  guardian logins, e.g. `"act": {"sub": "<opaque person id>"}`. It is the standard way
  to say "this subject is being acted for by someone else". It comes from OAuth token
  exchange; it is not part of OIDC Core and plain OIDC logins don't normally carry it, so
  only advanced services will read it.
- **`scoutid_relation`**: a flat string, `self` or `guardian`, for services whose
  libraries make nested claims awkward. Present in every login from a chooser flow.
- `act.sub` is an opaque, stable ID for the person user. It tells a service that the same
  person acted, not who they are. Whether to expose the guardian's member number or name
  is a later decision (privacy).
- Both claims come from one client scope (e.g. `scoutid-delegation`), a default scope on
  chooser clients.

## Audit (D22, proposed)

Keycloak's event store (user events, with an expiration), also shipped to central logs.
Never log the personnummer, not even hashed.

| Event | Details |
|---|---|
| Person username renamed | person id, from, to, reason (self link added/removed) |
| Link created / removed | person id, member_no, type, source (`manual`/`scoutnet`), who acted (parent, child, admin, sync, age rule) |
| Scoutnet link sync | person id, links added/removed compared with the cache |
| Guardian session opened | person id → member_no, client |
| Account chosen / switched for a website | client, from-account, to-account, relation |
| Reconnect needed / reconnected | member_no, person id |
| Self-only refused a delegated session | client, member_no (should never happen; alert if it does) |

Suggested retention: about 90 days in Keycloak, longer in central logs, aligned with
Scouterna's policy once the legal question (D18) is settled. Later, the same events can
power a "who has logged in as me" view for the child.

## From one account to several

Most browsers hold one account and never see the chooser. There are three ways to get a second one:

1. **Log out.** The account stays in the list, greyed (D35), and the chooser is what the next login shows. "Använd ett
   annat konto" adds the second person. This is the way for a family sharing a device, and needs nothing from services.
2. **"Byt konto" in a service** (`prompt=select_account`), then "Använd ett annat konto". Family services should offer it.
3. **Linked accounts through BankID** (phase 2): after a BankID login the chooser also offers the accounts linked to the
   person. The BankID button belongs on the chooser page too, not only on the password form.

## Passkeys (phase 2+, D38)

A passkey replaces a password or a BankID round trip, never a proof of who may act for whom.

| Passkey of | Registered | Logs in as |
|---|---|---|
| A member account | by the logged in user | that member, instead of the password |
| A person user | after the first BankID login | that person again, with the links it already has |

A passkey never **creates** a guardian link: that needs the identity BankID verifies. Which assurance a passkey login has,
and so what it unlocks, follows scoutid-keycloak [authentication levels](https://github.com/Scouterna/scoutid-keycloak/blob/main/docs/authentication-levels.md).

**Constraint:** a passkey login has no password to send to Scoutnet, so it needs a stored Scoutnet key to fetch current
data. Registering a passkey stores one. If Scoutnet rejects it later, ask for the password once and store a new key.

## Scoutnet application ids (phase 2+, D39)

A Scoutnet token is issued to an `app_id` with a name, and the member sees and can revoke it in Scoutnet. ScoutID needs:

| Token | Held by | `app_id` | Name shown in Scoutnet |
|---|---|---|---|
| ScoutID's data key (remember-me, BankID self link, passkey) | the user's own account | `scoutid-keycloak-<realm>` | "ScoutID – håller dina uppgifter uppdaterade" |
| A guardian's access to a child | the child's account, **one per guardian** | `scoutid-guardian-<realm>-<slug of the guardian's name>` | "ScoutID – vårdnadshavare <Förnamn Efternamn>" |

Two guardians is the normal case, so one child account holds two guardian tokens side by side:

- **Each guardian gets its own app id** when ScoutID requests a token on the child's account. An app id is never reused
  across guardians.
- The app id and the name are built from the **name BankID returns** for the guardian. The slug is lowercase ASCII, with
  å, ä and ö mapped to a, a and o, and every other character mapped to `-`.
- **Two guardians with the same name count as the same guardian**, and linking again replaces the token. Accepted on
  purpose.
- A personnummer (or a hash of one) is never part of an app id or a name.
- Revoking one guardian's token ends only that guardian's access: the link shows "needs reconnecting", and the other
  guardian's keeps working.

**To confirm against the test Scoutnet:** a new token request with the same `app_id` for the same member replaces the
earlier token, which is the intended behaviour here, and the guardian's name is what the member sees in the token list.

## Session lifetimes

| Layer | What it is | Lifetime rule |
|---|---|---|
| Device cookie | Account list + website bindings | No lifetime of its own. Entries whose session is gone are pruned. |
| Account session | One Keycloak session per account | As today (idle/max, remember-me). A session from a self-type BankID link has the same lifetime as a password session. |
| Guardian session | Session opened through a guardian link | Never outlives the parent's session that opened it. Ending the parent's session ends it. |
| Website binding | client → session pointer | Only a pointer; never keeps a session alive. If the bound session has expired, show the chooser. |
| Website tokens | Access/refresh tokens | Unchanged |

Scoutnet re-fetching stays per account, using each account's stored persistent
`scoutnet-token` credential. A guardian link whose child token is missing or revoked
shows as "needs reconnecting" in the chooser.

### Logout

- **Sign out of this website:** the website clears its own login. The binding goes stale
  and the website gets the chooser next time.
- **Sign out of this account:** standard OIDC logout with `id_token_hint` ends that
  account's session, and any guardian sessions it opened.
- **Sign out of all accounts:** a new endpoint/page that ends every session in the
  device cookie and clears it.
- **Deferred:** a combined "drop this website's binding but keep the account". Add it
  if a service asks for it.

## Phasing

1. **Multiple Scoutnet accounts in one browser.** No BankID. Device cookie, chooser
   authenticator, both flows (self only / account chooser), `prompt` handling and
   website bindings. Useful on its own.
2. **Identity anchor + links.** BankID, or a mock OIDC provider that returns a test
   personnummer, linked one-to-one to the person's user. Automatic self links. Manual
   guardian links: the parent logs in once as the child, the child's persistent token is
   stored, and the link record is created.
3. **Scoutnet-governed links.** Self and guardian links come from the future Scoutnet
   link endpoint (below), replacing manual linking.

### Future Scoutnet link endpoint (planned, does not exist yet)

Scoutnet plans an endpoint where ScoutID authenticates as a service (a specific secret
token) and sends a personnummer. Scoutnet answers which member accounts that
personnummer is approved for, as **self** or **guardian**. Linking then happens by
default, with no manual step.

What this means for the design:

- **Scoutnet is the source of truth for links.** ScoutID calls the endpoint at every
  BankID login and replaces the person user's Scoutnet-sourced links with the answer.
  The stored links are only a cache. Revocation, and probably the age rule, then follow
  Scoutnet automatically.
- **ScoutID's promise to Scoutnet:** only a personnummer taken from a BankID assertion in
  the current login is ever sent. It is never typed by a user, never taken from a stored
  attribute, and the call is never made outside a BankID login. Clear text is only needed
  in memory during the login, which fits the keyed-hash storage of person users.
- **Design for it now:** links have a `source` (`manual`, `scoutnet`). The code that
  produces links sits behind one interface (a "link source"), so the Scoutnet source can
  be added without touching the chooser, sessions or tokens.
- **The prototype mocks the endpoint already**, behind a toggle, so both modes can be
  tried: manual linking and default linking.

## e-ID provider options

The Keycloak code should only depend on "an external OIDC identity provider that returns
a verified personnummer", so the choice can change later. Each accepted e-ID is one
identity provider in Keycloak.

- **Freja eID:** offers OIDC directly, and through brokers such as Signicat and Idura.
  Request a minimum registration level of Extended; the personnummer claim is only
  available at Extended/Plus.

- **OIDC broker** (e.g. [Idura/Criipto](https://docs.idura.app/verify/e-ids/swedish-bankid/),
  [Signicat](https://developer.signicat.com/identity-methods/sbid/integration-guide/oidc-sbid/)):
  configured as a plain OIDC identity provider, with no code. Costs a fee per login.
- **Fork of [bankid4keycloak](https://github.com/sweid4keycloak/bankid4keycloak)**
  (Apache-2.0): calls the BankID API directly and needs our own BankID relying-party
  certificate, which means an agreement with a bank. Supported Keycloak versions are not
  documented.

## Dependencies outside this repo

- **Scoutnet link endpoint** (Phase 3, planned): personnummer → self/guardian member
  accounts, authenticated with a ScoutID service token. Once it exists, self links no
  longer need Scoutnet to return the personnummer in the profile API.
- **Until then, for self links:** no Scoutnet change is needed (D25). Two questions to
  confirm with Scoutnet:
  1. ~~Does a personnummer login match only the member's own personnummer?~~ Confirmed
     yes (D26).
  2. What revokes a persistent token (defines "reconnect needed")?
- **Profile fetch for linked accounts through the endpoint** (D15). Until it exists, a
  linked account needs its own stored token, hence "reconnect needed".
- **BankID provider contract**, if a broker or our own relying-party agreement is chosen.

## Open questions

- Storage for guardian links: a user attribute, or a custom JPA entity (a proper table
  for revocation, audit and "who can act as this child" lookups).
- Who can see and revoke guardian links (parent, child, group admin), and whether the
  child is notified.
- Abuse limits for manual linking in Phase 2 (expiry, notification, a cap on links).
- Whether a combined "drop this website's binding" action is ever needed (deferred).
- Age threshold for guardian access (15, 18, per service?) and what happens above it.
- Where linked accounts are managed (S4): in the login pages (prototype) or a separate
  account page later.
- What exactly revokes a persistent Scoutnet token (needed to define "reconnect").
- Pilot: which service is the first chooser service and which is the first self-only
  service.
- Confirm the token contract (D21) and audit events (D22).
- Legal ownership (deferred, D18).
- Logging out an account that is not the last-used one shows Keycloak's "Vill du logga ut?" page after the service has already logged out locally. Skip it when `id_token_hint` is valid? (custom code in the logout path)
- Confirm with Scoutnet that member numbers are never reused for another person.

## To verify with a prototype before committing

**Phase 2 findings:** a finished first-broker login cannot open a second member session in the same root auth session
("different user already authenticated"), so the post-login step opens the person session and restarts the browser flow;
the chooser then creates member sessions. Keycloak has no provider event for removed user sessions, so "linked
sessions end with the person session" is enforced on use only (tokens already issued live on). No realm-wide default
client scope without replacing the default list. Scoutnet link responses need name and email for stub members.

These come from the Keycloak code's design, not from verified documentation. Test them
against Keycloak 26.8:

- Two concurrent user sessions in one browser; attaching either one from an authenticator.
- `prompt` and `login_hint` are readable in the authenticator, and Keycloak does not
  short-circuit `prompt=none` or `prompt=select_account` before our flow runs.
- Behaviour of the account console, RP-initiated logout and the session status iframe
  when `KEYCLOAK_IDENTITY` points to a different account than the one a client uses.

## UX (proposed, pending alignment)

UI language: Swedish first, with English strings in the theme as today.

### Screens

**S1 Login** (existing page, extended)
- Username/password as today, plus one button per e-ID: **"Logga in med BankID"**,
  **"Logga in med Freja eID"**.
- When opened from "add another account", it has a "← Tillbaka" link to the chooser.

**S2 Account chooser**: "Välj konto för *{service name}*"
- One card per eligible account: avatar/initials, name, primary group, and a badge:
  - *Inloggad* for an account with a live session in this browser;
  - *Via e-legitimation* for an account available through your e-ID but not opened yet;
  - *Förälder/vårdnadshavare* for a guardian-linked account, with an "acting as" hint.
- Last row **Använd ett annat konto** (goes to S1). **Ta bort ett konto** below the list; "Logga ut från alla konton" is
  on the logout page (D37).
- Accounts the service does not allow are shown greyed out with a short label, e.g.
  *"Inte tillgängligt här"* (D11). Exact wording to be decided in the theme.
- ~~Single-account variant "Fortsätt som {name}" (D12)~~: removed (D37). One live account is used silently.

**S3 Reconnect needed**: a card state in S2, "Kopplingen behöver förnyas". It appears
when the child's stored Scoutnet token fails and `/api/refresh_token` also fails. This
happens when Scoutnet no longer accepts the token. Exactly what revokes a persistent
Scoutnet token (password change, removal of the app in Scoutnet, expiry) must be
confirmed with Scoutnet. Clicking the card opens the child's password login once, which
stores a new token. In Phase 3 (guardian links governed by Scoutnet) reconnecting should
disappear.

**S4 Linked accounts** (Phase 2): "Mina kopplade konton"
- Lists the accounts linked to your BankID, with type (self/guardian), when each was
  linked, and a **Ta bort** button.
- **Koppla ett konto**: log in once with the child's Scoutnet credentials. This creates a
  guardian link.

**S5 Signed out**: confirmation after "Logga ut från alla konton".

**S6 Connect yourself** (D27): shown once, right after an e-ID login, if the person has
no self link and has not answered "not a member".
- Heading "Är du själv medlem i Scouterna?", with a one-line benefit ("logga in med
  BankID i stället för lösenord").
- Personnummer shown masked (`19800101-••••`), taken from the e-ID and not editable.
  Only the Scoutnet password is asked for.
- Actions: **Koppla mitt konto** · **Jag är inte medlem** (remembered, not asked again)
  · **Inte nu** (asked again at the next e-ID login).
- Never shown again once a self link exists.

**Connect your child** (part of S4, also "Lägg till barn" in the chooser for chooser
services): the child's username (personnummer, email or member number) plus password.
Safety nets:
- the person types their own personnummer → "Det här är ditt eget konto" and offer the
  self link instead;
- the account is the person's own self-linked account → refuse;
- the account is already linked → say so.

Why not one form that infers the type: inferring would need a second login attempt with
the person's personnummer and the child's password, which shows up as a failed login on
the parent's own Scoutnet account (log noise, lockout risk). The two actions also mean
different things (self-only services vs acting for someone), so users should know which
one they are doing.

**With the Scoutnet endpoint (Phase 3):** S6 and "connect your child" mostly become a
confirmation, "Vi hittade de här kontona kopplade till dig: …", using the link `source`
already shown in S4.

### Removing a link

| Who | How |
|---|---|
| The parent | S4, "Ta bort" |
| The child | A page in the child's own account: "Vem kan logga in som mig", with remove. Not designed yet |
| An administrator | Keycloak admin console (the link data on the person user) |
| Automatically | When an age rule applies (below), or when Scoutnet says the relationship has ended (Phase 3) |

A link whose token is revoked is **not** removed automatically. It stays in the
"reconnect needed" state until someone reconnects or removes it.

### Age rule (not settled)

Guardian access may need to end when the child reaches a certain age (15 or 18 have
been discussed). Design: a configurable realm-level threshold, evaluated from `dob` each
time the chooser is built. Above the threshold, guardian links stop being offered
(greyed out with a label, or removed). The prototype uses a configurable value so the
behaviour can be tried.

### Flows

| # | Situation | What the user sees |
|---|---|---|
| F1 | No accounts in the browser | S1 directly, never an empty chooser |
| F2 | The website has a binding and its session is alive | Nothing; silent login |
| F3 | Exactly one eligible account, no binding | Nothing; silent login (D37). Signed out or expired: S2 with it greyed |
| F4 | More than one eligible account, no binding | S2 |
| F5 | The user presses "switch account" on the website (`prompt=select_account`) | S2, always |
| F6 | Parent logs in with BankID at a chooser service | S2 with their own account (if they have one) plus linked children. Choosing a child opens the child's session without a password |
| F7 | Same parent at a self-only service | Only accounts logged in as themselves. Children are not offered |
| F8 | The bound account has expired | S2 (D7) |
| F9 | "Add account" from S2 | S1, then back to the website as the new account; the new account joins the list |
| F10 | First e-ID login, no self link | S6 "connect yourself", then continue to S2 or the website |
| F11 | Parent connects a child | S4 / "Lägg till barn" → child's credentials → child appears in S2 with a guardian badge |

## Prototype plan

Goal: **feel** the UX and **retire the Keycloak-internals risk**, with no real Scoutnet
and no real BankID. This is throwaway quality: no production hardening, but the risky
parts (sessions, cookie, flows) must behave for real.

Branches: `proto/multi-account` from `origin/main` in **scoutid-keycloak-provider** and
in **scoutid-keycloak-theme**.

### Building blocks

1. **Mock Scoutnet**: a small service in docker-compose implementing the four endpoints
   the provider uses (`/api/authenticate`, `/api/refresh_token`, `/api/get/profile`,
   `/api/get/user_roles`). Keycloak points to it via `SCOUTNET_BASE_URL`. Response
   shapes follow the existing DTOs and `config_support/` examples. In Scoutnet one
   person is exactly one member, so every fixture person has at most one member account.
   Fixture names are neutral labels (names to be decided):

   | Fixture | Member | BankID | Children | Case it covers |
   |---|---|---|---|---|
   | Förälder A | Yes, leader | Yes | Barn 1, Barn 2 | Parent who is also a member |
   | Förälder B | Yes | Yes | Barn 2 | Child with two guardians; two adults sharing one browser |
   | Förälder C | No | Yes | Barn 3 | Non-member parent; can be made a member during the demo (late membership) |
   | Ledare D | Yes, leader | No | — | Password-only adult |
   | Barn 1 | Yes, age 11 | — | — | Ordinary child |
   | Barn 2 | Yes, just under the age threshold | — | — | Age rule |
   | Barn 3 | Yes, age 9 | — | — | Child of a non-member parent |

   The mock accepts a personnummer login only for the member's own personnummer (the
   assumption in D25).

   A small mock admin endpoint can change fixture data during a demo: make Förälder C a
   member, revoke a child's token (to trigger S3), or change a birth date.

   Each fixture person has a personnummer that the mock accepts as login username, as
   real Scoutnet does. The profile API does **not** return it (matching today's API). The
   mock also implements the future link endpoint behind a toggle (D14).
2. **Fake e-IDs**: two extra realms in the same Keycloak, `fake-bankid` and
   `fake-freja`, each configured as an OIDC identity provider (aliases `bankid`,
   `freja`). Their test users carry a `personnummer` claim and an opaque `sub`. Some
   people exist in both, to test that two e-IDs resolve to the same person user. No
   external services needed.
3. **Two demo websites** (test clients): **Familjeportalen** (account chooser) and
   **Ledarportalen** (self only). Each is a tiny page that shows the token claims
   (including `act`), with "Byt konto" (`prompt=select_account`), "Logga ut" and a silent
   re-check (`prompt=none`) button.
4. **Provider prototype**: device cookie, chooser authenticator, two flows, `prompt` and
   `login_hint` handling, website bindings, person users with
   self/guardian links (stored as attributes in the prototype), `act` mapper, linked
   sessions tied to the person session, configurable age threshold.
5. **Theme prototype**: S1 additions, S2, S3, S4, S5 and S6 as Keycloakify pages, with
   Storybook stories so the UX can be reviewed without Keycloak running.

### Sub-agent split

| Agent | Work | Depends on |
|---|---|---|
| A: Environment | Mock Scoutnet, fake-bankid realm, demo websites, compose and keycloak-config | — |
| B: Keycloak spike | Two sessions in one browser, attaching either one, "add another account" while logged in, `prompt`/`login_hint` reachable, behaviour of logout and the account console | A for end-to-end runs (can start with unit tests) |
| C: Chooser UX | Theme pages S1–S6 in Storybook with fixture data | — |
| D: Integration | Wire B and C together, run flows F1–F11 in both demo websites | A, B, C |

A, B and C can run in parallel. B reports first on the "to verify" list below. If one of
those fails, revisit the design (or the smaller one-session alternative) before D.

### Done when

- Every flow F1–F11 can be clicked through in the demo websites, with mocked data only.
- A self-only website can never receive a guardian session (checked by a test).
- A short report on each item in "To verify with a prototype", with what worked and what
  needed workarounds.
