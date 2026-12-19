# `@quantgebra/barnowl-http`

Express 5 HTTP adapter for `@quantgebra/barnowl-auth`: per-request MikroORM entity-manager forks, startup-configured `SessionCookie`, `LoginSessionGate`, `ApiKeyGate`, `RequestOrigin`, and `OidcLoginFlow`.

## What Is in the Package

- **`RequestEntityManagers`:** `createRequestHandler(entityManager)` attaches a dedicated `entityManager.fork()` to each incoming request (`entityManagerOf(response)`) so records loaded in a gate's transaction remain the same managed instances in downstream route transactions.
- **`SessionCookie`:** `new SessionCookie(name, { isInsecureHttpAllowed })` manages `HttpOnly`, `SameSite=Lax` login cookies (`tokenOf(request)`, `set(response, loginSession)`, `clear(response)`). Cookie `Secure` is fixed from startup configuration (`true` by default), `maxAge` reflects remaining session lifetime, and malformed percent-encoding is safely ignored without throwing.
- **`RequestOrigin`:** `originOf(request, baseUrl?)` uses an explicit canonical `baseUrl` when configured or falls back to Express 5's `trust proxy`-aware `request.protocol` and `request.host`; `isSafeMethod(method)` treats `GET`, `HEAD`, and `OPTIONS` as non-mutating; `sanitizeNextPath(candidate)` normalizes post-login redirect paths to local relative paths (`/`).
- **`LoginSessionGate<TActor>`:** authenticates browser requests via `SessionCookie`, builds the host server's `TActor`, enforces segment-bounded `publicPrefixes`, redirects unauthenticated browsers (`303`) with a sanitized `next` parameter, verifies `Origin` and per-session CSRF tokens (`_csrf` body field or `x-csrf-token` header) on mutating requests, and provides `createAdministratorRequestHandler()`.
- **`ApiKeyGate<TActor>`:** authenticates API requests strictly via `Authorization: Bearer <token>` (never session cookies), checks `Origin` on mutating requests, passes both `UserRecord` and `ApiKeyRecord` (including `isReadOnly`) to `actorOf`, and responds with JSON `401` / `403`.
- **`UserLoginSessionAndActors`:** attaches and retrieves `UserAndActor<TActor>` (`userAndActorOf`) and `UserLoginSessionAndActor<TActor>` (`userLoginSessionAndActorOf`) on `response.locals`.
- **`OidcLoginFlow`:** runs multi-process-safe OIDC redirects (`begin`, `beginInspect`, `finish`) backed by `PendingLoginRecord`, sanitizing `nextPath`, preserving the raw callback query string, returning structured `OidcLoginErrorCode`s (`expired`, `cancelled`, `provider_refused`, `disabled`, `failed`), and recording client `address` and `userAgent` on created sessions.

## Tests

From the `barnowl-ts` workspace root:

```bash
pnpm exec vitest run barnowl-http/tests
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
