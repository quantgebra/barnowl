# YardDog auth — suggested improvements

From the design review of the auth stack (`auth`, `auth-http`, `rbac`), compared with
better-auth, Auth.js, Lucia and the heavyweight identity servers. `docs/auth.md` says how the
current design fits together; this file is what is worth changing about it. The known bugs
(throttling eviction, and others) are in `TODO.md`; the items here are design gaps, ordered by
value.

## 1. An auth event log

A compromise of this server means arbitrary code execution on deploy targets, but failed logins,
disabled accounts, key creation and revocation, and provider changes leave no trace — only
`lastLoginAt` and `lastUsedAt` crumbs. Every serious system (Keycloak events, Ory login flows,
better-auth plugin hooks) keeps one.

Fix: an append-only `AuthEventRecord` (`{id, at, kind, userId?, address?, detail}`) written in
the same transaction as the event it describes. Kinds worth starting with: `login-succeeded`,
`login-failed`, `account-disabled`, `account-enabled`, `key-created`, `key-revoked`,
`provider-changed`, `invite-created`, `password-changed`. Read it from an administrators page.

## 2. Make the login throttle evict, and say where it lives

`auth/src/local/LoginThrottle.ts` never evicts `failures` (see `TODO.md` #3 for the leak). While
fixing it, make the buckets TTL-shaped — `{count, firstFailureAt}` per key, dropped once older
than the lock window plus slack — so username spray cannot grow memory either. Note that the
throttle is per-process: two instances, or a restart, reset it. If the server ever runs more
than one node, move it to the database like everything else; until then, say so in a comment.

## 3. Stop sniffing the scheme for the cookie's `secure` flag

`auth-http/src/SessionCookie.ts` decides `secure` per request from how the request arrived, so
someone who can intercept the first request decides whether the cookie is ever marked secure.
There is already `isInsecureHttpAllowed` on providers for the same problem.

Fix: one server-level setting (resolved once at the edge, per AGENTS.md rule 45) that the cookie
reads, instead of inferring it per request.

## 4. Name the argon2 parameters, and rehash on login

`auth/src/local/PasswordHasher.ts` uses `@node-rs/argon2` defaults: sane, but invisible — no
named constant, and no path to change them later.

Fix: an explicit `Argon2Parameters` constant beside the class; on a correct login whose stored
hash was made with different parameters, rehash in place. The record already lives in the
caller's transaction, so it is a few lines in `LocalAuthentication.login`.

## 5. Let a person see and end their live sessions

`LoginSessionRecord.deleteByUser` exists; nothing lists a user's sessions or ends them all.
For a deploy tool people may share machines, "log out everywhere" is worth having.

Fix: a `listByUser` beside `deleteByUser`, and a page method that deletes all but the current
one (the shape `changePassword` already uses).

## 6. Say out loud that provider-group membership is a login-time snapshot

Removing someone from a group at the provider does not end the roles it mapped them to until
their session expires. Re-checking would need a refresh token, which the flow does not keep.
This is documented in `docs/auth.md` now; the remaining choice is whether to cap
`sessionDurationMinutes` shorter, or leave it and rely on the documentation.

## What not to add

- **JWT sessions.** Sessions here must be revocable mid-flight (disabling a user deletes their
  logins); stateless tokens fight exactly that.
- **A plugin registry** (better-auth's extensibility). The strategies are fixed by the product;
  the current fixed structure — local, OIDC, api key, each calling
  `AuthService.createLoginSession` — is the strategy pattern without the registry, and it is why
  `auth` stays small.
- **Being its own identity provider.** The invite and local-account part is already the right
  amount for a deploy server.