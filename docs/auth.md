# BarnOwl (`barnowl-ts`) — Architecture & Flows

BarnOwl is split into three packages, each depending only on the layers below it (enforced by `dependency-cruiser` in [.dependency-cruiser.cjs](../.dependency-cruiser.cjs)):

```text
@quantgebra/barnowl-auth   the domain: users, sessions, audit events, local passwords, OIDC, API keys.
                           Knows no HTTP, no RBAC, and no host product.
@quantgebra/barnowl-rbac   roles: server roles, user memberships, and OIDC group mappings on barnowl-auth.
@quantgebra/barnowl-http   the Express 5 adapter: request entity managers, cookies, gates, and OIDC redirects.
```

## The Identity Model

A **user** (`UserRecord`) is identified strictly by **who vouches for them and what that issuer calls them** (`issuer` and `subject`), never by email address. There are three kinds of issuers:

- `"local"` — an account of the host server, with an argon2id password chosen through a one-use invite link. `subject` is the user's own UUID `id`. Created by `LocalAuthentication` (invite flow, first-administrator bootstrap, or `AuthTool`).
- `"service"` — a service account for automation with no password, reached only via API keys. Created by `UserRecord.createServiceAccount`.
- **An OIDC provider's issuer URL** — a person vouched for by an external identity provider. `subject` is the ID token's `sub` claim. Created or updated on login by `OidcAuthentication`.

A person with both a local account and an OIDC account is deliberately **two distinct users**: linking accounts automatically by email is an account-takeover vector that this model refuses.

## Request Recognition

Exactly one gate recognizes each HTTP request, selected by route prefix:

1. **`LoginSessionGate`** recognizes a session cookie outside the API. The cookie carries a 32-byte random secret; only its SHA-256 hash (`LoginSessionRecord.tokenHash`) is stored in `app_login_session` alongside a generated UUID `id`, a per-session CSRF token, optional client `address`/`userAgent` metadata, and the login-time OIDC provider-group snapshot.
2. **`ApiKeyGate`** recognizes only a product-prefixed bearer key (e.g., `yd_...` in YardDog, `pr_...` in PackRat) in the `Authorization` header. Session cookies are never accepted as API credentials. API keys create no session; the user acts with directly assigned roles plus mapped roles from their latest OIDC login (capped when `ApiKeyRecord.isReadOnly` is `true`).

## Authentication & Audit Trail

Every security-relevant action writes an immutable `AuthEventRecord` (`app_auth_event`) in the same database transaction:

- **`LocalAuthentication.login`** returns a commit-safe `LocalLoginOutcome` (`logged-in`, `failed`, or `throttled`):
  - Wrong credentials or disabled accounts verify against argon2id (using a dummy hash for unknown accounts or oversized inputs > 256 characters), update windowed `LoginThrottle` buckets, record `login-failed` (and `login-throttled` once at the lock transition), and return `{ kind: "failed" }` so the caller's transaction commits the audit row.
  - Requests arriving while a username or address bucket is already locked return `{ kind: "throttled" }` from memory without touching the database.
  - Valid logins transparently rehash stored passwords when `ARGON2_PARAMETERS` change, create a `LoginSessionRecord`, and record `login-succeeded`.
- **`OidcAuthentication.login`** runs after `OidcProvider` (`openid-client`) verifies the authorization code + PKCE + state + nonce + ID token signature, updates user profile and seen `ProviderGroupRecord`s, creates a `LoginSessionRecord`, and records `login-succeeded`.
- **`ApiKeyAuthentication.authenticateKey`** looks up the SHA-256 hash of a prefixed token, verifies account enablement and key expiry, and debounces `lastUsedAt` updates to 5-minute intervals.

## Login and Authentication Sequences

### API Key

```mermaid
sequenceDiagram
    autonumber
    actor C as API client
    participant G as ApiKeyGate
    participant A as ApiKeyAuthentication
    participant D as Auth database
    participant R as API resource

    C->>G: API request<br/>Authorization: Bearer <prefix>...
    G->>A: authenticateKey(entityManager, token)
    A->>D: Find key by SHA-256(token), then find user
    D-->>A: ApiKeyRecord and UserRecord, when present

    alt Prefix mismatch, unknown/expired key, or missing/disabled user
        A-->>G: null
        G-->>C: 401 {"error": "unauthenticated"}
    else Key and enabled user are valid
        A->>D: Update lastUsedAt when >= 5 min since last note
        A-->>G: AuthenticatedApiKey { user, key }
        G->>D: actorOf(entityManager, user, key)
        Note over G,D: Gate transaction commits

        alt Mutating request has foreign Origin
            G-->>C: 403 {"error": "forbidden"}
        else Actor fails canEnter
            G-->>C: 403 {"error": "no_access"}
        else Actor may enter
            G->>R: next() with UserAndActor
            R-->>C: API response
        end
    end
```

### Local Username and Password

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser
    participant G as LoginSessionGate
    participant P as LoginPage
    participant L as LocalAuthentication
    participant S as AuthService
    participant D as Auth database

    B->>G: GET protected page without session cookie
    G-->>B: 303 /login?next=/deployments
    B->>P: POST /login with username, password, next
    P->>L: login(entityManager, username, password, address, userAgent)
    L->>L: Check windowed username & address LoginThrottle buckets

    alt Already locked in memory
        L-->>P: { kind: "throttled", retryAfterSeconds, message }
        P-->>B: 429 login page (zero DB writes)
    else Attempt may proceed
        L->>D: Find local UserRecord and LocalCredentialRecord
        L->>L: Verify argon2id hash (or dummy hash for unknown/oversized input)

        alt Wrong password or missing/disabled user
            L->>L: Update throttle buckets
            L->>D: Write AuthEventRecord (login-failed, plus login-throttled on lock transition)
            L-->>P: { kind: "failed", message }
            Note over P,D: Transaction commits audit event(s)
            P-->>B: 401 login page with generic error
        else Valid password and enabled user
            opt Stored hash uses older Argon2 parameters
                L->>D: Rehash password in place
            end
            L->>S: createLoginSession(user, "local", [], { address, userAgent })
            S->>D: Store LoginSessionRecord (UUID id, tokenHash, csrfToken, expiry)
            L->>D: Write AuthEventRecord (login-succeeded)
            L-->>P: { kind: "logged-in", loginSession }
            Note over P,D: Transaction commits session + audit event
            P-->>B: 303 to sanitized next<br/>Set-Cookie: HttpOnly; SameSite=Lax; Secure (from startup config)
        end
    end
```

### OpenID Connect

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser
    participant F as OidcLoginFlow
    participant R as OidcProviders
    participant C as OidcProvider
    participant A as OidcAuthentication
    participant D as Auth database
    participant I as OIDC provider

    B->>F: GET /auth/oidc/:provider/login?next=/deployments
    F->>R: find(entityManager, providerName) in short transaction
    F->>C: begin(callbackUrl) outside transaction
    C-->>F: Authorization URL + state, nonce, PKCE verifier
    F->>D: Store 10-minute PendingLoginRecord (with sanitized nextPath)
    F-->>B: 303 provider authorization URL
    B->>I: Authenticate at provider
    I-->>B: Redirect to /auth/oidc/:provider/callback?code=...&state=...
    B->>F: GET callback
    F->>D: Consume matching unexpired PendingLoginRecord in short transaction
    F->>C: finish(rawCallbackUrl, pendingLogin) outside transaction
    C->>I: Exchange code + PKCE verifier; verify ID token signature, iss, aud, exp, nonce
    C-->>F: ExternalIdentity
    F->>A: login(entityManager, providerSettings, identity, { address, userAgent })
    A->>D: Upsert user, record seen groups, create LoginSessionRecord & AuthEventRecord
    F-->>B: 303 to sanitized nextPath with Set-Cookie
```

## Intentional Design Boundaries

- **Revocable server-side sessions (never stateless JWTs):** Disabling an account, deleting an OIDC provider, changing a password, or revoking a session takes effect on the very next request.
- **Startup-configured cookie security:** `SessionCookie` determines `Secure` once from startup configuration (`isInsecureHttpAllowed`) rather than sniffing per-request headers, and `RequestOrigin` relies on Express 5's `trust proxy` configuration.
- **Provider groups are a login-time snapshot:** Removing a user from an external group at the OIDC provider takes effect when they next sign in or their session expires (since BarnOwl intentionally does not retain OIDC refresh tokens).
