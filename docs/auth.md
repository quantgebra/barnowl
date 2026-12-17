# YardDog auth — how it fits together

The auth stack is three packages, each depending only on the ones below it (enforced by
dependency-cruiser rules `auth-knows-no-*` and `rbac-knows-no-*`):

```
auth        the domain: who someone is, how they proved it. Knows no HTTP, no RBAC, no product.
rbac        roles: what a person may be in. Built on auth's records.
auth-http   the adapter: how a request is recognized and how logins are driven from pages.
```

## The identity model

A **user** (`UserRecord`) is a person, known by **who vouches for them and what that one calls
them** — an `issuer` and a `subject` — never by their email address. There are three issuers:

- `"local"` — an account of this server, with a password (argon2id) chosen through an invite
  link. Subject is the user's own id. Created by `LocalAuthentication` (invite flow, first
  administrator bootstrap, or the `auth-tool` command).
- `"service"` — a service account: a user for a program, with no password, reached only with
  api keys. Created by `UserRecord.createServiceAccount`.
- an **OIDC provider's issuer** — a person the provider vouched for. Subject is the provider's
  `sub` claim. Created on first login by `OidcAuthentication`.

A person who has both a local account and an OIDC account is **two users**. That is deliberate:
linking accounts by email is exactly the identity the model refuses.

## How a request is recognized

Exactly one of two gates recognizes a request, selected by its route:

1. **`LoginSessionGate`** recognizes a session cookie outside the api. The cookie carries a secret; only its SHA-256
   hash (`LoginSessionRecord.tokenHash`) is stored, so reading the database cannot take over a login. The record also
   carries the CSRF token that forms of that login must present, and a snapshot of the provider groups the user was in
   when they logged in. An authenticated page always has its `LoginSessionRecord`.
2. **`ApiKeyGate`** recognizes only an api key (`yd_` prefix) in the bearer header of an api request. A session cookie
   is not an api credential. A key is not a login: it makes no session, and its user acts with the roles an
   administrator gave them together with the mapped roles of the provider groups recorded at their latest OIDC login.

Both end at a `UserRecord` that is found and not disabled. What the user **may do** is not the
auth library's decision: that is the product's, worked out from who they are and how they got
here (`RoleService.roleNamesOfLogin` combines roles given by administrators with roles the session's provider
groups map to, while `RoleService.roleNamesOfUser` combines roles given by administrators with roles the user's
latest provider groups map to).

## The three authentication methods

Local and OIDC authentication each find out who the person is, then call
`AuthService.createLoginSession` **in the transaction that found or made the user**, so the
user and the login are stored together when it commits. API keys authenticate each request directly and never create a
login session:

- `LocalAuthentication.login` — user name and password, throttled per user name and per
  address, every failure saying the same thing so accounts cannot be enumerated.
- `OidcAuthentication.login` — after `OidcProvider` (openid-client) checked the ID token:
  issuer, audience, expiry, nonce and signature. Authorization code flow with PKCE, state and
  nonce.
- `ApiKeyAuthentication.authenticate` — a hash lookup of the key's secret; not a login.

Invitations and password resets are hashed one-use tokens (`InviteRecord`); the first
administrator is bootstrapped with a link when the server has no accounts at all.

## Login and authentication sequences

### API key

An API key authenticates every request independently. It does not create a session or set a cookie, and the actor receives
the roles assigned to the key's user together with the mapped roles of the provider groups from their latest login.

```mermaid
sequenceDiagram
    autonumber
    actor C as API client
    participant G as ApiKeyGate
    participant A as ApiKeyAuthentication
    participant D as Auth database
    participant R as API resource

    C->>G: API request<br/>Authorization: Bearer yd_...
    G->>A: authenticate(entityManager, token)
    A->>D: Find the key by SHA-256(token), then find its user
    D-->>A: Key and user records, when present

    alt Key is unknown or expired, or the user is missing or disabled
        A-->>G: null
        G-->>C: 401 unauthenticated
    else Key and enabled user are valid
        A->>D: Note lastUsedAt when due
        A-->>G: UserRecord
        G->>D: Build an actor with the user's assigned and mapped provider roles
        Note over G,D: The authentication transaction commits

        alt A changing request has a foreign Origin
            G-->>C: 403 forbidden
        else The actor fails canEnter
            G-->>C: 403 no_access
        else The actor may enter
            G->>R: next() with UserAndActor
            R-->>C: API response
        end
    end

    Note over C,R: No LoginSessionRecord is made and no session cookie is set
```

### Local user name and password

Local login checks the password and creates a session in one database transaction. Password failures are throttled by
both user name and source address; unknown accounts use a dummy password hash so they take the same verification path.

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser
    participant G as LoginSessionGate
    participant P as LoginPage
    participant L as LocalAuthentication
    participant S as AuthService
    participant D as Auth database

    B->>G: GET a protected page without a session cookie
    G-->>B: 303 /login?next=/deployments
    B->>P: GET /login?next=...
    P-->>B: 200 local login form
    B->>P: POST /login with user name, password and next
    P->>L: login(entityManager, username, password, address)
    L->>L: Normalize the name and check the name/address throttles

    alt Too many recent failures
        L-->>P: AuthError throttled
        P-->>B: 429 login page with a retry delay
    else The attempt may proceed
        L->>D: Find the local UserRecord and LocalCredentialRecord
        L->>L: Verify the argon2id hash, or a dummy hash for an unknown user

        alt Password is wrong or the user is missing or disabled
            L->>L: Record a failure for both the name and address
            L-->>P: AuthError invalid_credentials
            P-->>B: 401 login page with the same generic error
        else Password is valid and the user is enabled
            L->>S: createLoginSession(user, local, no provider groups)
            S->>D: Store the session's token hash, CSRF token and expiry<br/>and update the user's lastLoginAt
            S-->>L: LoginSessionRecord with the secret in memory
            L-->>P: LoginSessionRecord
            Note over P,D: The user lookup, password check and session creation transaction commits
            P-->>B: 303 to next<br/>Set-Cookie: yarddog_session=secret<br/>HttpOnly and SameSite=Lax
        end
    end

    Note over B,D: The cookie carries the raw secret, while the database stores only its SHA-256 hash
```

### OpenID Connect

OIDC uses the authorization-code flow with PKCE, state and nonce. Provider discovery and the token exchange are
back-channel calls; the browser carries the authorization redirect and callback. Provider reads, pending-login storage,
pending-login consumption and session creation use separate transactions so no database transaction stays open during a
provider request.

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser
    participant G as LoginSessionGate
    participant P as LoginPage
    participant F as OidcLoginFlow
    participant R as OidcProviders
    participant C as OidcProvider
    participant A as OidcAuthentication
    participant D as Auth database
    participant I as OIDC provider

    B->>G: GET /deployments without a session cookie
    G-->>B: 303 /login?next=/deployments
    B->>P: GET /login?next=/deployments
    P->>D: Check for local accounts and list provider records
    P-->>B: 200 login page with the provider's sign-in link
    Note over B: The person chooses the OIDC provider
    B->>F: GET /auth/oidc/provider/login?next=/deployments
    F->>R: find(entityManager, providerName)
    R->>D: Read the OidcProviderRecord
    R-->>F: OidcProvider with current settings, reused while unchanged
    Note over F,D: The provider-lookup transaction commits
    F->>C: begin(callbackUrl)

    opt Discovery is not cached
        C->>I: GET /.well-known/openid-configuration
        I-->>C: Authorization and token endpoints, issuer and JWKS address
    end

    C-->>F: Authorization URL and new state, nonce and PKCE verifier
    F->>D: Store a ten-minute PendingLoginRecord in a new transaction
    F-->>B: 303 provider authorization URL<br/>with state, nonce and PKCE challenge
    B->>I: Log in at the provider, including MFA when required
    I-->>B: Redirect to YardDog's callback with a one-use code and state
    B->>F: GET /auth/oidc/provider/callback?code=...&state=...
    F->>R: Find the provider again
    F->>D: Take the matching, unexpired PendingLoginRecord<br/>and consume it in one transaction

    alt Pending login is missing, expired or for another provider
        F-->>B: 400 The login was not started here, or took too long
    else Pending login is valid
        Note over F,D: The pending-login transaction commits before the token request
        F->>C: finish(callbackUrl, pendingLogin)
        C->>I: POST code, redirect URI, PKCE verifier,<br/>client id and client secret to the token endpoint
        I-->>C: ID token and access token
        C->>C: Verify the ID token's signature, issuer, audience,<br/>expiry and nonce, then map its identity and group claims
        C-->>F: ExternalIdentity
        F->>A: login(entityManager, providerSettings, identity)
        A->>D: Find or create the user by issuer and sub<br/>update profile fields and record provider groups
        A->>D: AuthService.createLoginSession with provider id and groups<br/>store token hash, CSRF token and expiry
        A-->>F: LoginSessionRecord
        Note over F,D: The user, groups and login session are stored when this transaction commits
        F-->>B: 303 to next<br/>Set-Cookie: yarddog_session=secret<br/>HttpOnly and SameSite=Lax
    end
```

Provider, token-validation and disabled-account failures produce the generic OIDC refusal page; detailed errors go to the
server log. `auth/docs/oidc-sign-in.html` contains a more detailed wire-level walkthrough.

## Things that are decisions, not oversights

- **Session tokens are hashed at rest**, and CSRF tokens are per-session and stored — reading
  the database yields neither a usable login.
- **Provider groups are a login-time snapshot.** Removing someone from a group at the provider
  does not end the roles it mapped them to until they log in again (or their session expires and they re-authenticate,
  or an administrator disables their account for personal api keys).
  Re-checking would need a refresh token, which the flow does not keep.
- **OIDC pending logins are stored in the database** (`PendingLoginRecord`): the state, nonce and PKCE verifier are
  consumed once and expire after ten minutes. A restart or another server process can finish a login in flight.
- **Passwords** are argon2id with a dummy hash for unknown accounts, so every login costs the
  same and reveals nothing about which names exist.