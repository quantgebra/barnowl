# BarnOwl (`barnowl-ts`) — Future Considerations & Guardrails

The initial design-review backlog items (append-only `AuthEventRecord`, windowed `LoginThrottle` eviction & memory cap, startup-configured `SessionCookie` `Secure` attribute, explicit `ARGON2_PARAMETERS` with transparent rehash-on-login and oversized-input DoS guard, live session listing & revocation, configurable API key prefixes, and `barnowl-http` / `AuthTool` behavior suites) are implemented in `0.1.0`.

## Future Considerations

- **Multi-node login throttling:** `LoginThrottle` (`barnowl-auth/src/local/LoginThrottle.ts`) keeps windowed failure buckets per-process in memory. If a host server scales horizontally across multiple nodes behind a load balancer, move throttle buckets into a MikroORM table so failure counts are shared across instances.
- **Optional audit-log retention scheduling:** `AuthEventRecord.deleteOlderThan(entityManager, cutoff)` prunes old `app_auth_event` rows; host servers with long-lived high-traffic deployments can invoke it during startup or a periodic maintenance task.

## What Not to Add

- **JWT sessions:** Sessions must remain immediately revocable mid-flight (disabling a user, removing an OIDC provider, changing a password, or revoking a session); stateless tokens fight that requirement.
- **A dynamic plugin registry:** The authentication strategies (`local`, `oidc`, `apikey`, each isolated by `dependency-cruiser` and delegating session creation to `AuthService`) are fixed by design, keeping `@quantgebra/barnowl-auth` small and auditable.
- **Acting as an identity provider:** Local invite/reset links and external OIDC relying-party support cover host servers without turning BarnOwl into an OAuth/OIDC authorization server.
