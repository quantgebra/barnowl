---
name: barnowl-ts
description: >-
  Integrate, extend, or troubleshoot authentication, RBAC roles, audit logs, and Express 5 request
  gates using barnowl-ts (@quantgebra/barnowl-auth, @quantgebra/barnowl-rbac,
  @quantgebra/barnowl-http). Use whenever a MikroORM + Express 5 TypeScript service (such as
  YardDog, PackRat, or siblings) wires up user accounts, session cookies, live session revocation,
  CSRF/Origin checks, argon2id passwords, invite/reset links, first-administrator bootstrap,
  OIDC + PKCE providers, dry-run OIDC claim inspection, SHA-256 API keys (including read-only
  keys), service accounts, roles, OIDC group-to-role mappings, or AuthEventRecord audit logs.
---

# BarnOwl TypeScript Integration Guide (`barnowl-ts`)

`barnowl-ts` is a three-package authentication, RBAC, and Express 5 adapter stack for MikroORM-backed TypeScript servers (counterpart to Python `barnowl-py`):

| Package | Subpath Imports | Responsibility |
| :--- | :--- | :--- |
| `@quantgebra/barnowl-auth` | `@quantgebra/barnowl-auth/<File>.js` *(or `.ts` in workspace/source runners)* | Users (`(issuer, subject)`), revocable login sessions, append-only `AuthEventRecord` audit log, local argon2id passwords & single-use invites, OIDC + PKCE providers (`OidcSettings`), and prefixed SHA-256 API keys (`isReadOnly`). Knows no HTTP, no RBAC, and no host permissions. |
| `@quantgebra/barnowl-rbac` | `@quantgebra/barnowl-rbac/<File>.js` | `RoleRecord`, `UserRoleRecord` memberships, `RoleMappingRecord` OIDC-group mappings, `RolePolicy`, and `RoleService`. |
| `@quantgebra/barnowl-http` | `@quantgebra/barnowl-http/<File>.js` | Express 5 `RequestEntityManagers`, `SessionCookie`, `LoginSessionGate<TActor>`, `ApiKeyGate<TActor>`, `RequestOrigin`, and `OidcLoginFlow`. |

> **No barrel files:** Import each class, type, or module directly by its file path (e.g. `@quantgebra/barnowl-auth/AuthService.js`, `@quantgebra/barnowl-http/LoginSessionGate.js`).

---

## 1. Non-Obvious Invariants (Read First)

1. **Entry-Point Transactions (`EntityManager` first, never forked inside services)**
   - Every record and service method in `@quantgebra/barnowl-auth` and `@quantgebra/barnowl-rbac` accepts the caller's transactional `EntityManager` first and never opens a nested transaction, forks, or flushes on its own.
   - Mount `RequestEntityManagers.createRequestHandler(orm.em)` **before** any gate or route handler. Each HTTP request receives its own `orm.em.fork()`, and every transaction on that request is opened via `RequestEntityManagers.entityManagerOf(response).transactional(...)`.
   - **Network I/O stays outside transactions:** `OidcLoginFlow` and `OidcSettings.checkProvider(provider)` intentionally run OIDC discovery and token HTTP requests *outside* any database transaction so SQLite/PostgreSQL connections are never held across network calls.
2. **Commit-Safe `LocalLoginOutcome` (Never Roll Back Failed-Login Audit Events)**
   - `LocalAuthentication.login(entityManager, username, password, address, userAgent)` returns a discriminated `LocalLoginOutcome` (`{ kind: "logged-in", loginSession } | { kind: "failed", message } | { kind: "throttled", retryAfterSeconds, message }`) rather than throwing.
   - Letting the route handler's `transactional(...)` return normally on `"failed"` commits the `login-failed` (and one-time `login-throttled`) `AuthEventRecord` rows, while `"throttled"` returns from memory with zero database writes during brute-force sprays.
3. **Separate Cookie and API-Key Gates by Route**
   - Never accept session cookies on API routes or bearer keys on browser page routes.
   - `LoginSessionGate` authenticates `SessionCookie` and enforces `Origin` + CSRF (`req.body._csrf` or `x-csrf-token` header) on mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`; `GET`, `HEAD`, `OPTIONS` are safe).
   - `ApiKeyGate` authenticates `Authorization: Bearer <prefix>...` tokens (where `<prefix>` is required on `new ApiKeyAuthentication("yd_")` / `new ApiKeyAuthentication("pr_")`) without creating sessions.
4. **Canonical Origin & Startup Cookie `Secure` Setting**
   - Configure `new SessionCookie("myapp_session", { isInsecureHttpAllowed })` once from startup configuration (`Secure` defaults to `true`), and call `cookie.set(response, loginSession)` / `cookie.clear(response)`.
   - Pass optional canonical `baseUrl` into `LoginSessionGateSettings`, `ApiKeyGateSettings`, and `OidcLoginFlow` (or configure Express `app.set("trust proxy", ...)` when running behind a header-stripping reverse proxy).

---

## 2. Registering MikroORM Schemas & Startup Bootstrap

Register `AUTH_SCHEMAS` and `RBAC_SCHEMAS` alongside the host server's own MikroORM `EntitySchema`s, then run `RoleService.startUp` and `ensureFirstAdministrator` inside one startup transaction:

```typescript
import type { EntityManager } from "@mikro-orm/core";
import { AUTH_SCHEMAS } from "@quantgebra/barnowl-auth/AuthSchemas.js";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.js";
import { LocalAuthentication } from "@quantgebra/barnowl-auth/local/LocalAuthentication.js";
import type { FirstAdministratorOutcome } from "@quantgebra/barnowl-auth/local/LocalAuthentication.js";
import { RBAC_SCHEMAS } from "@quantgebra/barnowl-rbac/RbacSchemas.js";
import { RoleRecord } from "@quantgebra/barnowl-rbac/RoleRecord.js";
import { RoleService } from "@quantgebra/barnowl-rbac/RoleService.js";
import { UserRoleRecord } from "@quantgebra/barnowl-rbac/UserRoleRecord.js";

const allSchemas = [...AUTH_SCHEMAS, ...RBAC_SCHEMAS, ...hostSchemas];

const authService = new AuthService(480);
const localAuthentication = new LocalAuthentication(authService);

const bootstrapOutcome: FirstAdministratorOutcome = await orm.em.fork().transactional(
    async (entityManager: EntityManager): Promise<FirstAdministratorOutcome> => {
        await RoleService.startUp(entityManager);
        await RoleRecord.createMissing(entityManager, ["administrators", "viewers", "writers"]);

        const outcome = await localAuthentication.ensureFirstAdministrator(entityManager);

        if (outcome.kind === "link") {
            const adminRoles = await RoleRecord.listByNamesOrRefuse(entityManager, [RoleRecord.ADMINISTRATORS]);
            await UserRoleRecord.setUserRoles(entityManager, outcome.user, adminRoles);
        }

        return outcome;
    },
);

if (bootstrapOutcome.kind === "link") {
    console.log(`First administrator setup link: ${baseUrl.replace(/\/+$/, "")}${bootstrapOutcome.link.path}`);
}
```

---

## 3. Building Host Actors & Wiring Express 5 Gates

- **Browser session (`LoginSessionGateSettings.actorOf`)**: `(entityManager, user, loginSession) => Promise<TActor>`
  - Call `RoleService.roleNamesOfLogin(entityManager, user, loginSession)` (combines direct roles + mapped roles from the session's login-time OIDC groups).
- **API key (`ApiKeyGateSettings.actorOf`)**: `(entityManager, user, key) => Promise<TActor>`
  - Call `RoleService.roleNamesOfUser(entityManager, user)` (combines direct roles + mapped roles from the user's latest OIDC login).
  - **Enforce `key.isReadOnly`**: When `key.isReadOnly` is `true`, cap the constructed `TActor` to read-only permissions regardless of the user's higher roles.

```typescript
import * as express from "express";
import { ApiKeyAuthentication } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.js";
import { ApiKeyGate } from "@quantgebra/barnowl-http/ApiKeyGate.js";
import { LoginSessionGate } from "@quantgebra/barnowl-http/LoginSessionGate.js";
import * as requestEntityManagers from "@quantgebra/barnowl-http/RequestEntityManagers.js";
import { SessionCookie } from "@quantgebra/barnowl-http/SessionCookie.js";

const app = express.default();
const sessionCookie = new SessionCookie("myapp_session", {
    isInsecureHttpAllowed: !baseUrl.startsWith("https://"),
});
const apiKeyAuthentication = new ApiKeyAuthentication("pr_");

const apiKeyGate = new ApiKeyGate(apiKeyAuthentication, {
    actorOf: makeApiKeyActor,
    canEnter: (actor) => actor.canView,
    baseUrl,
});

const loginSessionGate = new LoginSessionGate(authService, sessionCookie, {
    publicPrefixes: ["/login", "/auth/", "/invite/"],
    loginPath: "/login",
    actorOf: makeSessionActor,
    canEnter: (actor) => actor.canView,
    isAdministrator: (actor) => actor.isAdmin,
    renderRefusal: renderErrorHtml,
    baseUrl,
});

app.use(requestEntityManagers.createRequestHandler(orm.em));
app.use("/api", apiKeyGate.createRequestHandler(), apiRouter);
app.use(loginSessionGate.createRequestHandler());
app.use("/admin", loginSessionGate.createAdministratorRequestHandler(), adminRouter);
```

---

## 4. OIDC Flows, Settings, Claim Inspection & Live Sessions

- **Public login options (secret-free):** `await OidcProviderRecord.listOptions(entityManager)` returns `OidcProviderOption[]` (`{ id, name, label }`).
- **Managing providers (`OidcSettings`):** `addProvider`, `updateProvider`, `removeProvider` (evicts cached `OidcProviders` and revokes active OIDC sessions + pending logins + seen groups; also remember `await RoleMappingRecord.deleteByProvider(entityManager, provider)` when using `@quantgebra/barnowl-rbac`), and `await OidcSettings.checkProvider(provider)` outside any DB transaction.
- **Redirects & dry-run claim inspection (`OidcLoginFlow`):**
  - `await flow.begin(req, res, providerName, req.query.next)` (`nextPath` is automatically sanitized via `RequestOrigin.sanitizeNextPath`).
  - `await flow.beginInspect(req, res, providerName)` (guard route with administrator check!).
  - `const outcome = await flow.finish(req, res, providerName)`:
    - `outcome.kind === "logged-in"`: cookie already set; redirect `303` to `outcome.nextPath`.
    - `outcome.kind === "failed"`: inspect `outcome.errorCode` (`"expired" | "cancelled" | "provider_refused" | "disabled" | "failed"`) and optional `outcome.nextPath`.
    - `outcome.kind === "inspected"` / `"inspect-failed"`: dry-run verified `outcome.identity` and `outcome.providerSettings` without creating a user or replacing the admin's cookie.
- **Live sessions & audit log:**
  - Sessions: `authService.listActiveLoginSessions(em, user)`, `authService.endLoginSessionById(em, user, sessionId)`, `authService.endOtherLoginSessions(em, currentSession)`.
  - Events: `AuthEventRecord.listRecent(em, limit)`, `AuthEventRecord.listByUser(em, userId, limit)`, `AuthEventRecord.deleteOlderThan(em, cutoff)`.

---

## 5. Translating `AuthError` to HTTP Status Codes

Domain operations throw `AuthError(reason, message)` with user-facing messages:

| `error.reason` | HTTP Status |
| :--- | :--- |
| `"invalid_request"`, `"invalid_invite"`, `"weak_password"` | `400 Bad Request` |
| `"invalid_credentials"` | `401 Unauthorized` |
| `"disabled"`, `"forbidden"` | `403 Forbidden` |
| `"not_found"` | `404 Not Found` |
| `"conflict"` | `409 Conflict` |
| `"throttled"` | `429 Too Many Requests` |
