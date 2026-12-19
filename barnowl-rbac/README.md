# `@quantgebra/barnowl-rbac`

Role-based access control built on `@quantgebra/barnowl-auth` for MikroORM-backed TypeScript servers: server roles, direct user-to-role assignments, and OIDC provider-group-to-role mappings.

## What Is in the Package

- **Records & schemas (`RBAC_SCHEMAS` in `RbacSchemas.ts`):**
  - `RoleRecord` (`auth_role`): roles keyed by UUID `id` with unique `name`, `description`, and optional host-managed `generatedKind` / `generatedSubject` so roles can be renamed without breaking memberships or mappings.
  - `UserRoleRecord` (`app_user_role`): direct user-to-role memberships (`roleNamesByUser`, `roleNamesByUsers`, `countsByRole`, `setUserRoles`).
  - `RoleMappingRecord` (`auth_role_mapping`): mappings from `(providerId, providerGroup)` to `roleId` (`mappedRoleNames`, `countsByRole`, `deleteByProvider`).
- **`RoleService`:**
  - `RoleService.startUp(entityManager)`: runs `AuthService.startUp` and ensures the permanent `administrators` role (`RoleRecord.ADMINISTRATORS`) exists.
  - `RoleService.roleNamesOfLogin(entityManager, user, loginSession)` & `RoleService.roleNamesOfUser(entityManager, user)`: compute effective sorted role names combining direct assignments with mapped OIDC provider groups.
  - Instance administration operations (`list` returning `RoleView[]`, `listProviderGroups`, `create`, `changeDescription`, `remove`, `addMapping`, `removeMapping`).
- **`RolePolicy` & `AdministratorsRolePolicy`:** hook allowing a host server to report how many of its own grant rules reference each role (preventing deletion of in-use roles) and reserve generated role-name patterns.

## Tests

From the `barnowl-ts` workspace root:

```bash
pnpm exec vitest run barnowl-rbac/tests
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
