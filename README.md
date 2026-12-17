# BarnOwl

Shared authentication, Express request gates, and role-based access control for MikroORM-backed TypeScript servers (YardDog, PackRat, and siblings).

## Packages

| Package | Directory | Purpose |
| :--- | :--- | :--- |
| `@quantgebra/barnowl-auth` | `barnowl-auth/` | Users, revocable login sessions, local argon2id passwords & invite bootstrap, OIDC + PKCE providers, and SHA-256 API keys. |
| `@quantgebra/barnowl-http` | `barnowl-http/` | Express 5 request entity managers, `LoginSessionGate`, `ApiKeyGate`, `SessionCookie`, and `OidcLoginFlow`. |
| `@quantgebra/barnowl-rbac` | `barnowl-rbac/` | Roles, user-to-role memberships, and OIDC provider group-to-role mappings. |

See [docs/auth.md](./docs/auth.md) for the full architecture and sequence diagrams.

## Development

```bash
pnpm install
pnpm run check   # tsc --noEmit + dependency-cruiser layer checks
pnpm test        # vitest behavior suites (SQLite in-memory; set TEST_DATABASE_URL for Postgres)
pnpm run build   # compile dist/ with .js declarations
```

## CI Publishing (`https://packrat.quantelligent.ai/npm/main/`)

Packages are published **exclusively by GitHub Actions** ([.github/workflows/ci-and-publish.yaml](./.github/workflows/ci-and-publish.yaml)) using `scripts/ci-publish-packrat.mjs` (which refuses to run outside `GITHUB_ACTIONS=true`):

- Pushes to `main` stamp `${baseVersion}-${revCount}-${shortSha}` (for example `1.0.1-3-abc1234`); `v*` tags stamp the exact release version (`v1.0.1` -> `1.0.1`).
- All three packages are staged inside a single PackRat transaction with `githubRepo` and `githubCommit` provenance attached and committed atomically using the `PACKRAT_API_KEY` GitHub Actions secret (`publish:npm:main`).
