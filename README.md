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
pnpm run build   # compile dist/ with .js declarations for publishing
```

## Publishing to PackRat (`https://packrat.quantelligent.ai/npm/main/`)

Configure your PackRat API key (`publish:npm:main`) in `~/.config/packrat/credentials.env` (or `~/.npmrc`), then publish in dependency order:

```bash
(
  . ~/.config/packrat/credentials.env
  pnpm config set --location project "//packrat.quantelligent.ai/npm/main/:_authToken" "$PACKRAT_API_KEY"
  trap 'git checkout -- .npmrc' EXIT
  pnpm run publish:packrat
)
```

In CI, tagging `v*` (for example `v1.0.1`) or running `.github/workflows/ci-and-publish.yaml` with `PACKRAT_API_KEY` configured in GitHub Actions secrets publishes all three packages to PackRat.
