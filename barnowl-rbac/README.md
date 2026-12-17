# rbac

The roles that people are in, for any server that keeps `@quantgebra/barnowl-auth` in a MikroORM database: YardDog now, PackRat
next. It builds on `@quantgebra/barnowl-auth`, whose users it puts in roles, and whose OIDC providers' groups it maps to roles.
What a role lets a person do is not here: each server works that out for itself (YardDog with its grant rules, in
`yarddog-server/src/permissions`). The package imports nothing of YardDog and nothing of http, which
`pnpm exec depcruise` enforces.

## What is in it

- The records, each with its schema and the methods that find, make and remove its records in the transaction that
  the caller hands it: `RoleRecord` (a role, with its name and what it is for), `UserRoleRecord` (a user that an
  administrator put in a role) and `RoleMappingRecord` (a provider's group whose people are in a role).
- `RoleService`: the operations on roles that need more than one kind of record, or the server's policy. The roles
  always have `administrators` (`RoleRecord.ADMINISTRATORS`; `startUp` makes it, and it cannot be removed). Nothing
  keeps an administrator from removing the last way in: whoever runs the server gets back in with a reset link from
  the auth tool, for an account of the server that is an administrator. `roleNamesOfLogin(entityManager, user,
  loginSession)` and `roleNamesOfUser(entityManager, user)` give the roles that someone is in now: those that an
  administrator gave them, and those that the groups their provider sent are mapped to, worked out for each request.
- `RolePolicy`, what the server says about its roles: how many of its own rules name each role (a role in use cannot
  be removed), and which role names it keeps for the roles that it makes itself. A server with no rules of its own
  uses `AdministratorsRolePolicy`. YardDog's is `Permissions`.
- `RBAC_SCHEMAS` (`RbacSchemas.ts`), the list of every schema of the package, which a server registers in its own
  database beside `AUTH_SCHEMAS`.

## Tests

`rbac/tests`, run from the root of the repository: `pnpm run test:rbac` runs them, and `pnpm test` runs them with the
rest. They run on the test database of `@quantgebra/barnowl-auth`
(`auth/tests/support/TestDatabase.ts`) with the tables of this package added, SQLite in memory or the Postgres
database that `TEST_DATABASE_URL` names, and use its `AuthEntryPoints` beside their own `RoleEntryPoints`, which
does what a server's entry points do with the roles.
