# auth

Who someone is, for any server that keeps its records with MikroORM: YardDog now, PackRat next. It holds the users, the
logins, the accounts of the server with their passwords and invitations, the OIDC providers and the api keys, and the
settings of logging in. The roles that people are in are in `@quantgebra/barnowl-rbac`, and what a person may do is not here
either: each server works that out from the roles for itself (YardDog with its grant rules, in
`yarddog-server/src/permissions`). The package imports nothing of YardDog, which `pnpm exec depcruise` enforces, so that
it can move to a repository of its own.

## What is in it

`auth/src`, in folders by way of logging in. The files in `src/` itself are the core, which every way of logging in
uses and none of which it knows:

- `AuthService`: the logins (`createLoginSession`, `getLoginSessionForToken`, `endLoginSession`), which last as long as
  the host says. Looking up a token gives its `LoginSessionRecord` only while it is in time and its user exists and is
  not disabled; `loginSession.getUser()` then gives the `UserRecord`. The service has the names that accounts are
  vouched for by (`LOCAL`, `SERVICE`, `API_KEY`).
- `UserRecord`: the users, including `createServiceAccount` for a program that has no password, and `disable`, which
  ends all the user's logins and refuses to let an administrator disable their own account.
- The roles are in `@quantgebra/barnowl-rbac` (`rbac/`), which builds on this package and is used by the servers. This package
  does not know them: an account that it makes is in no role, and the server puts it in the ones it is meant for.
- Nothing here knows where the server is reached: an invitation is a path (`/invite/<token>`) that the server puts
  after the address of the request, and the OIDC redirects are addresses that the server gives.
- The records (`UserRecord`, `LoginSessionRecord`, `InviteRecord` and the others), each with its schema and the methods
  that find, make and remove its records in the transaction that the caller hands it, and `AUTH_SCHEMAS`
  (`AuthSchemas.ts`), the list of every schema of the package, which a server registers in its own database. The
  services never open a transaction: every operation takes the entity manager of the transaction that its entry point
  opened (a page, a command, a step of starting the server) as its first parameter, and what it made and changed is
  stored when that transaction commits.
- `local/`: accounts of the server: `LocalAuthentication` (user name and password, invitations, reset links, changing a
  password, and the first administrator that a new server makes), `PasswordHasher` (argon2), `LoginThrottle`, and
  `AuthTool`, the commands that are run on the server's machine: invitations, and links to choose a new password. The
  tool knows nothing of roles: an account that it makes is in none.
- `oidc/`: logging in through a provider: `OidcAuthentication`, `OidcProvider` (the protocol, with `openid-client`),
  `OidcProviders` (which reads each `OidcProviderRecord` and keeps its client until the settings change), and
  `PendingLoginRecord` (the one-use, ten-minute state between sending someone to a provider and receiving its callback,
  stored so a restart does not lose it). A provider record keeps its secret, and deleting it removes its pending logins
  and the groups that it sent.
- `apikey/`: getting in without logging in: `ApiKeyAuthentication` makes and recognizes keys, while `ApiKeyRecord`
  finds, lists and revokes them. The users that they act as, including service accounts, belong to `UserRecord`; key
  pages make their own view models from the records and their owners.

`local`, `oidc` and `apikey` never use each other, and the core uses none of them, except `AuthSchemas`, which lists
every schema.

## What a server gives it

- **Who may call what.** The services trust their callers: the operations for administrators (managing users, roles,
  providers and every key) do not check who is asking. The server decides that where requests come in, with the
  handler that `@quantgebra/barnowl-http`'s `LoginSessionGate.createAdministratorRequestHandler()` makes, in front of what only
  administrators may use, and in its pages where the answer depends on the data (YardDog lets only administrators make
  keys for service accounts and revoke someone else's). The package checks no permission at all. What an operation
  means stays in it: a key acts as the person who makes it or as a service account, never as another person.
- **An entity manager** of its own database, in which it has registered `AUTH_SCHEMAS`, which its entry points open
  their transactions on. A server that puts people in roles registers `@quantgebra/barnowl-rbac`'s `RBAC_SCHEMAS` too, and runs
  its `RoleService.startUp` in its startup transaction, which makes `administrators` and says whether the server is new.
  A new server has no providers: people log in with accounts of the server, starting with the first administrator's
  invitation. The schemas import `EntitySchema` from `@mikro-orm/core`, not from a driver. The table and column names
  are those that YardDog has always used.
- **How long a login lasts**, given to `new AuthService(sessionDurationMinutes)`.
- **Nothing from the environment or from files.** The package reads no environment variables and no files of
  settings: its host resolves all of that and passes it in. The client secrets of the OIDC providers are kept in the
  database with the providers (`OidcProviderRecord.clientSecret`) and never shown; the host should make the database
  readable only by the user that it runs as.
- **How to open its database** for the `AuthTool`, which only the server knows (YardDog's is
  `yarddog-server/src/AuthToolMain.ts`, run with `pnpm run auth-tool`).

Who someone is is their `UserRecord` everywhere: what the package recognizes, and what its services take for the person
who acts (`actingUser`, or `creator` for whoever made a link). A server that gives each request an entity manager of
its own (`@quantgebra/barnowl-http`'s `RequestEntityManagers`) finds the record that its gate read again in the later
transactions of the request, as the same object, and can change it there.

The pages (logging in, invitations, accounts, users, roles, keys, the settings) are not here: each server has its own,
on top of the services.

## How logging in through a provider works

`docs/oidc-sign-in.html`, opened in a browser, follows a login through an OIDC provider step by step, with sequence
diagrams: the redirects through the browser, the calls that the server makes to the provider itself, what each message
carries, what the state, nonce, PKCE and client secret guard against, and which class does each step. It draws its
diagrams with Mermaid, which it loads from jsDelivr, so it needs a connection to the internet.

## Build, and how other servers get it

YardDog runs the sources: it imports `@quantgebra/barnowl-auth/<file>.ts`, which the package's `exports` map to `src/`. A server
that does not run TypeScript imports `@quantgebra/barnowl-auth/<file>.js`, which they map to the build in `dist/` (JavaScript,
an ES module, with declarations), made by `pnpm run build` in this folder and git-ignored. Inside `src/` the files
import each other by relative paths, since the build only turns the `.ts` of relative imports into `.js`.
`@mikro-orm/core` is a peer dependency, so that the package's schemas belong to the server's own MikroORM.

PackRat gets the package as a tarball in its repository (`server/vendor/quantgebra-auth-<version>-<commit>.tgz`), the
way it would get it from a registry, so that it builds and is released without this repository beside it.
`scripts/update-auth.sh` in PackRat packs this folder (`pnpm pack`, which builds it first), puts the tarball there and
installs it; run it after a change here that PackRat should have.

## Tests

`auth/tests`, run from the root of the repository: `pnpm run test:auth` runs them all, and `pnpm test` runs them with
the rest. They run on a database that has only the tables of the package (`tests/support/TestDatabase.ts`): SQLite
in memory, or the Postgres database that `TEST_DATABASE_URL` names, the same variable as PackRat's tests. A Postgres
test database is emptied (its `public` schema dropped and made again) by every test, so name one that holds nothing
else, such as one in a container that is thrown away:

```bash
docker run -d --rm --name auth-test-postgres -e POSTGRES_USER=auth -e POSTGRES_PASSWORD=auth \
  -e POSTGRES_DB=auth_test -p 127.0.0.1:5433:5432 postgres:17
TEST_DATABASE_URL=postgres://auth:auth@127.0.0.1:5433/auth_test pnpm run test:auth
docker stop auth-test-postgres
```

The tests that need YardDog's server, its pages or its rules are in `yarddog-server/tests/auth`, and run on SQLite,
which is the only database YardDog has.
