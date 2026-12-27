<div>
  <img align="right" height="40" src="./docs/scoutid.png" alt="ScoutID Logo">

  <h1>ScoutID Keycloak Provider</h1>
</div>

> [!TIP]
> ScoutID configuration documentation available at [ScoutID Wiki](https://github.com/Scouterna/scoutid-keycloak/wiki).
>
> This repo is part of a family:
> - [scoutid-keycloak](https://github.com/Scouterna/scoutid-keycloak)
> - [scoutid-keycloak-provider](https://github.com/Scouterna/scoutid-keycloak-provider) (this repo)
> - [scoutid-keycloak-theme](https://github.com/Scouterna/scoutid-keycloak-theme)
> - [scoutid-keycloak-helm](https://github.com/Scouterna/scoutid-keycloak-helm)
> - [scoutid-keycloak-infra](https://github.com/Scouterna/scoutid-keycloak-infra) (private)

This repository contains a custom provider for Keycloak to sign in with ScoutID,
the Guides and Scouts of Sweden's membership system.

If you want to setup a client, follow instructions in docs/client_config_guide.md.

## Running a local Keycloak instance

This repo contains a Docker Compose project to quickly spin up a local Keycloak
instance. You can use this to try out ScoutID configurations for you project.
This development docker compose configures the provider and theme correctly on
the master realm, suitable for development and integration purposes.

Make sure you've got Docker installed.

```bash
# Generate certificates to run Keycloak in HTTPS mode. You should only need to do this once.
./generate-certs.sh

# Fetch the latest release of ScoutID theme
curl -fsSL -o keycloak-theme-for-kc-all-other-versions.jar https://github.com/Scouterna/scoutid-keycloak-theme/releases/latest/download/keycloak-theme-for-kc-all-other-versions.jar

# Fetch the latest release of ScoutID provider
export VERSION=$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
  https://github.com/Scouterna/scoutid-keycloak-provider/releases/latest \
  | sed -E 's#.*/tag/v?##')
curl -fsSL -o keycloak-scoutnet-authenticator.jar "https://github.com/Scouterna/scoutid-keycloak-provider/releases/latest/download/keycloak-scoutnet-authenticator-${VERSION}.jar"

# Start Keycloak
docker compose up # add -d to run in background (daemonized)

# And to stop it if you're running it in the background
docker compose down
```

`docker-compose.yml` sets `SCOUTID_DEVICE_COOKIE_SECRET` and `SCOUTID_TOKEN_KEY` to fixed, public values so that the
login flow runs and tokens can be stored. They are for local development only; never use them anywhere else.

Access the keycloak instance on localhost:8080 with default credentials (admin:admin).

## Compiling the provider package
To compile a new version of the provider based on your development, you need Maven installed. Then run:
```bash
./mvnw clean package
# Maven outputs to the folder target, with a version.
export PROVIDER_VERSION=$(./mvnw -q help:evaluate -Dexpression=project.version -DforceStdout)
# Update docker compose file by changing from the release package to the development package
docker compose up
```

## Using the scoutnet based custom authentication

`docker compose up` will start Keycloak and automatically apply all configuration via [keycloak-config-cli](https://github.com/adorsys/keycloak-config-cli). This sets up the ScoutID authentication flow, all client scopes with mappers, and a local test client — no manual steps needed.

You can verify login at http://localhost:8080/realms/master/account once Keycloak is ready. The admin console at http://localhost:8080/admin/ keeps its own flow override so admin/admin still works there.

The configuration is split by concern under `keycloak-config/`:
- `01-realm.yaml` — token lifetimes and login settings
- `02-authentication.yaml` — ScoutID browser flow (Cookie Re-authenticator → Password Authenticator) and a direct grant flow for integration tests
- `03-scopes.yaml` — client scope definitions with all mappers (this is the canonical reference for what claims ScoutID exposes)
- `04-clients.yaml` — local test client (`scout-test-client`) and integration test client (`scout-it-client`)


### Data freshness

A service's **security level** is a default client scope: `scoutid-level-low`, `scoutid-level-high`, or neither
for `standard`.

| Level | Today: Scoutnet data in a token at most | Planned, not built |
|---|---|---|
| `low` | 24 hours old | |
| `standard` | 60 minutes old | |
| `high` | 15 minutes old; session limits and `max_age` are set per client | two-factor authentication, step-up per login |

The realm attributes `scoutid.freshness.{low,standard,high}.minutes` override the numbers.

- Login and silent authentication: `scoutnet-cookie-authenticator`. A request that demands a new authentication
  (`prompt=login`, `max_age`, SAML `ForceAuthn`, a `kc_action` that needs a recent login) asks for the password.
- Identity provider logins: the authenticator `scoutid-freshness-check`, as a required step of the provider's post
  login flow (the Helm chart declares the flow `ScoutID post broker login`; set it on each identity provider).
  Without it such a login issues the stored data.
- Refresh and offline tokens: the client policy executor `scoutid-data-freshness`, which the realm must apply to
  every client through a client policy (the Helm chart does). Without the policy, refreshed tokens are not
  checked.

Older data is fetched with the stored Scoutnet key (remember-me). If Scoutnet refuses (the key, or any request
with a 4xx other than 429), or no key is stored, the refresh fails with `invalid_grant` and a login asks for the
password. If Scoutnet does not answer (timeout, 5xx, 429), the stored data is used, but only up to a hard cap on
its age, set per level by `scoutid.freshness.{low,standard,high}.cap.minutes`. The defaults are standard
24 hours, low 7 days, high 0 (a high level client gets nothing older than its 15 minutes).

To spare Scoutnet and Keycloak's request threads, each node waits at most 3 seconds for a whole answer, runs at
most 8 such fetches at once and, after an unanswered one, does not ask about that user again for 2 minutes. In all
three cases the stored data and the cap apply.

Token exchange is refused (ScoutID does not use it, and it would skip these checks).

The executor relies on Keycloak internals that may change between releases: the `TOKEN_REFRESH` client policy
event firing before the user is loaded. The e2e suite in scoutid-keycloak checks it.

### Stored Scoutnet tokens

With remember-me the provider keeps the member's Scoutnet token, which does not expire, as a credential of type
`scoutnet-token`. Keycloak does not encrypt credentials, so the provider does: the secret value is
`v1.<kid>.<base64url(iv | ciphertext | tag)>`, AES-256-GCM with a random IV per write, authenticated against the realm
and user id. The AES key is HKDF-SHA256 of the secret in the environment:

- `SCOUTID_TOKEN_KEY`, 32 characters or more, random (`openssl rand -base64 48`). Do not reuse the device cookie
  secret. The chart takes it from an existing Kubernetes Secret (`scoutid.tokenKey.*`).
- `SCOUTID_TOKEN_KEY_PREVIOUS` (optional): decrypts, never encrypts.

The token is deleted only when Scoutnet says it is dead: the profile or roles request is answered 401 with Scoutnet's
error body (`{"err": "..."}`, `application/json`). Any other refusal (a 401 without that body, 403 or another 4xx, for
example from a wrong `SCOUTNET_BASE_URL` or a proxy) refuses the login or refresh and keeps the token. So does the
`err` `Valid token required for this URI`: Scoutnet got no token although one was sent, so something on the way strips
the `Authorization` header (a WARN says so). The provider never renews a token: `/api/refresh_token` only works on a
live token, and replaces it with one that lasts 40 minutes.

A blank variable counts as unset; a key that is set but shorter than 32 characters stops Keycloak from starting.

**What this protects:** copies of the database, its backups and replicas, and `kc.sh export` files. **What it does
not:** somebody who has both the database and the key (a shell in the pod, read access to the Kubernetes Secret, an
etcd backup next to a database backup), or a live, compromised Keycloak.

**Without a usable key** Keycloak runs and password login works, but no token is stored and stored ones are not used:
once the data is too old, silent login shows the password form and a token refresh fails with `invalid_grant`. A WARN
is logged at startup and, at most once a minute, when a token is skipped.

**Rotation.**

1. Set `SCOUTID_TOKEN_KEY` to a new secret and `SCOUTID_TOKEN_KEY_PREVIOUS` to the old one, and restart. A token moves
   to the new key the next time it is used successfully. (During a rolling restart, instances that do not know the new
   key yet treat tokens written with it as missing. To avoid that, first roll out the new secret as `..._PREVIOUS`.)
2. Keep the previous key for as long as a stored token may still be used: the longest remember-me or offline session.
3. Remove `..._PREVIOUS` and destroy the old key. Members whose token had not moved type their password once. Backups
   made with the old key can no longer be decrypted, which matters because the tokens do not expire.

**A lost or replaced key** (without `..._PREVIOUS`) costs the same: each member enters the password once. Nobody is
locked out.

**Rolling out the first version with encryption**, instances of the old version send an encrypted value to Scoutnet
and are refused: that member types the password once, or a token refresh fails with `invalid_grant`. Nothing is
deleted, and rolling back is safe in the same way.

**Tokens stored in clear text** by earlier versions are encrypted the first time they are read. Members who do not
come back keep a clear text row. Delete those 30 days after the release (by then a rollback is out of the question
and most active members have been back), in the Keycloak database and then clear the user cache (Realm settings, or restart):

```sql
DELETE FROM credential WHERE type = 'scoutnet-token' AND secret_data NOT LIKE 'v1.%';
```

Backups taken before still hold the clear text until they expire, and these tokens do not expire: shorten the
retention of pre-release backups, or delete them, once the release is settled. (An earlier version cannot use an encrypted token:
after a rollback those members type their password once.)

Scoutnet keeps one token per member, `app_id` and `User-Agent`, so two deployments with the same `app_id` replace each
other's stored tokens: logging in with "remember me" on dev would end the member's token in production. Production
leaves `SCOUTID_DEPLOYMENT_NAME` unset (`app_id` `scoutid-keycloak-<realm>`, `app_name` `ScoutID`). Every other
deployment sets it, for example to `dev` or `staging` (1 to 20 lowercase letters, digits or dashes, else Keycloak does
not start), which gives `scoutid-keycloak-<name>-<realm>` and `ScoutID (<name>)`. Tokens stored before it was set stay
under the old `app_id` until the member's next password login with "remember me" there.

Scoutnet ties a token to the `User-Agent` that asked for it, and a login without an `app_id` revokes the member's
earlier tokens of that agent. The provider therefore sends `ScoutID-Keycloak` for stored tokens and
`ScoutID-Keycloak-login` for logins without "remember me". Changing the first name drops every stored token.
Tokens stored by a release that sent Java's default agent are dropped the first time they are used: those members
log in with their password once.

### Claim overview

| Scope | Claims |
|-------|--------|
| `openid` | `sub`, `preferred_username` (`<member_no>@scoutnet`) |
| `profile` | `name`, `given_name`, `family_name`, `picture`, `birthdate`, `locale`, `scoutnet_member_no` |
| `email` | `email`, `email_verified`, `scouterna_email`, `alt_email` *(optional)* |
| `phone` | `phone_number` |
| `scoutnet-memberships` | `primary_group_name`, `primary_group_no`, `memberships`, `group_emails_json` *(optional)* |
| *(stored, not exposed)* | `firstlast` (used to derive group email addresses), `scoutnet_profile_hash` (change detection) |

#### The `memberships` claim

`memberships` is a JSON object keyed by entity type. Each type maps entity IDs (strings) to an entry object:

| Entity type | Entry fields |
|-------------|-------------|
| `groups` | `name`, `is_primary`, `roles[]` |
| `troops` | `name` *(if known)*, `groupId` *(int, null if unknown)*, `roles[]` |
| `patrols` | `name` *(if known)*, `groupId` *(int, null if unknown)*, `roles[]` |
| `organisations`, `regions`, `districts`, `corps`, `networks`, `projects` | `roles[]` |

Each role is `{"id": <int>, "key": "<string>", "name": "<string>"}`. Display name (`name`) is only populated for group-level roles where a translation is available from Scoutnet.

See config_support/access_token_example.json for a full example.

### Using scoutid as sub

For some clients a predictable `sub` is needed — for example to pre-populate members before first login, or for compatibility with other login methods.

1. Go to **Clients** → your client → **Client scopes** → `[client-name]-dedicated`
2. **Configure a new mapper** → **User Attribute** and set:

| Field | Value |
|-------|-------|
| Mapper type | User Attribute |
| Name | `sub member_no mapper` |
| User Attribute | `scoutnet_member_no` |
| Token Claim Name | `sub` |
| Claim JSON Type | String |
| Add to ID token | On |
| Add to access token | On |
| Add to lightweight access token | On |
| Add to userinfo | On |
| Add to token introspection | On |
| Multivalued | Off |
| Aggregate attribute values | Off |

## Consent for new clients

The jar also has the client-policy executor `scoutid-consent-on-create`: it switches **Consent required** on when a client is created (admin console, admin API or dynamic client registration) and never touches it again. The policy that applies it is in the Helm chart (`scoutid-config/06-client-policies.yaml`).

## Debugging and Development

### Debugging authentication issues

1. **Run unit tests** to verify consistent handling:
   ```bash
   # Run all unit tests
   ./mvnw test
   ```

2. **Run integration tests** to verify basic functionality:
   ```bash
   export SCOUTNET_USERNAME=your-personnummer-or-email
   export SCOUTNET_PASSWORD=your-scoutnet-password
   ./mvnw verify
   ```
   This runs two sets of integration tests:
   - `ScoutnetClientIT` — tests Scoutnet API authentication and profile fetch directly (no Keycloak needed)
   - `KeycloakClaimsIT` — authenticates via a running local Keycloak and verifies all expected claims appear in the ID token (requires `docker compose up` first)

3. **Test with full local Keycloak setup**:
   ```bash
   # Compile the provider
   ./mvnw clean package
   
   # Start Keycloak with your compiled provider
   docker compose up
   ```
   Then test login at: http://localhost:8080/realms/master/account

4. **Check Keycloak logs** for correlation IDs and error details:
   ```bash
   docker compose logs -f keycloak
   ```

5. **Enable debug logging** for the ScoutID provider via `KC_LOG_LEVEL` in `docker-compose.yml`:
   ```yaml
   KC_LOG_LEVEL: INFO,se.scouterna.keycloak:DEBUG
   ```
   This is the default — DEBUG only for the ScoutID provider, INFO for everything else. For full Keycloak debug logging use `KC_LOG_LEVEL: DEBUG` (very verbose).

   At **INFO** level (default), you will see: login success/failure, first-time user creation, and profile data updates.
   At **DEBUG** level, you will additionally see: cookie validation details, fetch throttle decisions with timestamps, remember-me status, profile hash comparisons, and token storage events.

6. **Common error patterns**:
   - `404 Not Found`: API endpoint doesn't exist (check SCOUTNET_BASE_URL)
   - `invalidUserMessage`: Wrong credentials or user not found
   - `loginTimeout`: Service unavailable or network issues

### VS Code Setup

1. **Install required extensions**:
   - [Extension Pack for Java](https://marketplace.visualstudio.com/items?itemName=vscjava.vscode-java-pack) (includes Language Support, Debugger, Test Runner, Maven, and Project Manager)
   - [Docker](https://marketplace.visualstudio.com/items?itemName=ms-azuretools.vscode-docker) (for managing Docker Compose)

2. **Open the project**:
   ```bash
   code scoutid-keycloak-provider
   ```

3. **Configure Java**:
   - Press `Ctrl+Shift+P` (or `Cmd+Shift+P` on Mac)
   - Type "Java: Configure Java Runtime"
   - Set Java 21 as the project JDK

4. **Verify setup**:
   - Open `src/main/java/se/scouterna/keycloak/ScoutnetAuthenticator.java`
   - Check that there are no red error underlines
   - The status bar should show "Java 21" in the bottom right

5. **Run tests in VS Code**:
   - Open the Test Explorer (Testing icon in sidebar)
   - Set environment variables in `.vscode/settings.json`:
     ```json
     {
       "java.test.config": {
         "env": {
           "SCOUTNET_USERNAME": "your-personnummer-or-email",
           "SCOUTNET_PASSWORD": "your-scoutnet-password",
           "SCOUTNET_BASE_URL": "https://scoutnet.se"
         }
       }
     }
     ```
   - Click the play button next to `ScoutnetClientIT` to run integration tests

6. **Build and debug**:
   - Use `Ctrl+Shift+P` → "Java: Rebuild Projects" to compile
   - Set breakpoints by clicking in the gutter next to line numbers
   - Use F5 to start debugging tests

## Commits and releases

This repository uses
[release-please](https://github.com/googleapis/release-please) to manage
releases and all commits must therefore follow the [Conventional
Commits](https://www.conventionalcommits.org/) format.

Every commit pushed to the `main` branch will inspected by release-please.
Commits that cause a version bump will cause release-please to create or update
an existing release pull request. Merging this pull request will trigger a
release.

Immediately after a release is created, release-please will create a SNAPSHOT
pull request. We've configured a workflow to automatically merge this since our
main branch is also our development branch. It enables auto-merge and, if the PR
is release-please's own and only moves the version to a snapshot, approves it.
An administrator sets this up once:

1. Settings, General: enable **Allow auto-merge** and **Allow squash merging**.
2. Settings, Actions, General: enable **Allow GitHub Actions to create and
   approve pull requests** (first in the organization's settings if it is greyed
   out here). Without it the run warns and a person has to approve.
3. Protect `main` and require the pull request checks. Without required status
   checks the workflow does nothing, since auto-merge would merge at once.
4. If `main` also requires an approval, enable **dismiss stale pull request
   approvals when new commits are pushed** and do not require review from code
   owners. Note that step 2 lets any workflow of this repository approve a PR, so
   the approval does not protect against someone with write access.
5. Keep the secret `RELEASE_PLEASE_TOKEN`, which release-please opens its PRs
   with and which enables auto-merge: after a merge enabled with `GITHUB_TOKEN`,
   release-please would not run on `main`. Without the secret the snapshot PR is
   left for a person.

Once a release is created a workflow will automatically build the project and
publish the resulting jar to the GitHub Packages Maven registry and also add it
to the release assets.
