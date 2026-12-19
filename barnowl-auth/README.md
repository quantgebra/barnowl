# `@quantgebra/barnowl-auth`

Core authentication for MikroORM-backed TypeScript servers (YardDog, PackRat, and siblings): users, revocable login sessions, append-only authentication audit events, local argon2id passwords & invite bootstrap, OpenID Connect (PKCE) providers, and SHA-256 API keys.

Roles live in `@quantgebra/barnowl-rbac`, Express HTTP adapters live in `@quantgebra/barnowl-http`, and authorization policy remains each host server's own responsibility.

## What Is in the Package

`barnowl-auth/src/` is organized into a method-agnostic core plus three independent authentication mechanisms (`local/`, `oidc/`, `apikey/`), enforced by `dependency-cruiser`:

- **Core (`src/`):**
  - `AuthService`: creates, validates, lists, and revokes `LoginSessionRecord`s (`createLoginSession`, `getLoginSessionForToken`, `listActiveLoginSessions`, `endLoginSession`, `endLoginSessionById`, `endOtherLoginSessions`, `endAllLoginSessionsForUser`).
  - `UserRecord`: users identified strictly by `(issuer, subject)` (`"local"`, `"service"`, or an OIDC issuer URL), `createServiceAccount`, and `disable` / `enable`.
  - `LoginSessionRecord`: hashed session tokens (`tokenHash` unique, UUID `id` primary key), per-session CSRF token, OIDC provider-group snapshot, and optional client `address` / `userAgent` metadata.
  - `AuthEventRecord`: append-only security audit log (`app_auth_event`) written inside the caller's transaction across logins, failed/throttled attempts, logouts, session revocations, account disable/enable, invites, password changes, API keys, and OIDC provider updates (`listRecent`, `listByUser`, `deleteOlderThan`).
  - `ProviderGroupRecord`: provider groups observed across OIDC logins.
  - `AUTH_SCHEMAS` (`AuthSchemas.ts`): all MikroORM `EntitySchema` definitions registered by a consuming server.
- **Local accounts (`src/local/`):**
  - `LocalAuthentication`: `login` returning a commit-safe `LocalLoginOutcome` (`logged-in`, `failed`, or `throttled`), invitations, first-administrator bootstrap, password reset links, and password changes.
  - `PasswordHasher`: explicit OWASP-aligned `ARGON2_PARAMETERS` (`argon2id`), automatic rehashing on login when parameters change, constant-time dummy verification for unknown accounts, and oversized-input DoS protection.
  - `LoginThrottle`: per-process windowed failure buckets with TTL eviction and bounded memory capacity.
  - `AuthTool`: CLI helper (`create-invite`, `reset-link`) for out-of-band server recovery.
- **OpenID Connect (`src/oidc/`):**
  - `OidcAuthentication`, `OidcProvider` (`openid-client` v6 authorization code + PKCE + state + nonce + stored `redirectUri` + ID token signature verification), `OidcProviders` (cached discovery per secret-hashed settings fingerprint), `OidcSettings` (`addProvider`, `updateProvider`, `removeProvider`, and transaction-free `OidcSettings.checkProvider`), `OidcProviderRecord` (`listOptions` for secret-free login buttons; deleting a provider revokes its pending logins, active login sessions, and stored provider groups), and `PendingLoginRecord`.
- **API keys (`src/apikey/`):**
  - `ApiKeyAuthentication`: product-prefixed (`new ApiKeyAuthentication("yd_")`, `new ApiKeyAuthentication("pr_")`) SHA-256 hashed bearer keys for personal or service accounts, optional `isReadOnly` cap, and debounced `lastUsedAt` tracking.
  - `ApiKeyRecord`: key persistence and revocation.

## Host Server Responsibilities

- **Transactions at the entry point:** No record or service opens its own transaction or forks an `EntityManager`; every operation accepts the caller's transactional `EntityManager` as its first argument.
- **Configuration at the edge:** Nothing in `@quantgebra/barnowl-auth` reads `process.env` or filesystem config files. The host resolves environment/config values once at startup and passes typed values into constructors.
- **Authorization at the host boundary:** Administrative methods trust their caller; guard admin routes at the HTTP layer (e.g., `LoginSessionGate.createAdministratorRequestHandler()` from `@quantgebra/barnowl-http`).

## Tests

From the `barnowl-ts` workspace root:

```bash
pnpm exec vitest run barnowl-auth/tests
```

Suites run against in-memory SQLite by default, or against PostgreSQL when `TEST_DATABASE_URL` is set to a disposable test database.

## License

Apache-2.0 — see [LICENSE](./LICENSE).
