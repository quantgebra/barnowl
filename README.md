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

## CI Publishing (`https://registry.npmjs.org/`)

Packages are published **exclusively by GitHub Actions** ([.github/workflows/ci-and-publish.yaml](./.github/workflows/ci-and-publish.yaml)) using [scripts/ci-publish-npm.mjs](./scripts/ci-publish-npm.mjs) (which refuses to run outside `GITHUB_ACTIONS=true`) with npm `--provenance` attestations:

- **Dev channel (`--tag dev`):** Pushes to `main` publish `${targetVersion}-dev.${revCount}.g${shortSha}` (automatically advancing patch if `v${baseVersion}` is already tagged, so dev snapshots always sort after released tags in SemVer).
- **Prerelease channels (`--tag beta`, `--tag rc`, etc.):** Pushing a prerelease git tag such as `v1.1.0-beta.1` or `v1.1.0-rc.1` publishes under the matching npm `dist-tag` (`beta`, `rc`, etc.).
- **Production channel (`--tag latest`):** Pushing a release git tag such as `v1.1.0` publishes `1.1.0` under `latest`.
- **Authentication:** Uses `NPM_TOKEN` when the GitHub Actions secret is set (needed for the first publish that creates each package on npm), and falls back automatically to zero-secret GitHub Actions OIDC Trusted Publishing once configured on npmjs.com.

## Agent Skill

Downstream consumers (`yarddog`, `packrat`, and sibling TypeScript services) can expose the bundled integration skill ([skills/barnowl-ts/SKILL.md](./skills/barnowl-ts/SKILL.md)) globally or per workspace.

## License

Apache-2.0 — see [LICENSE](./LICENSE).
