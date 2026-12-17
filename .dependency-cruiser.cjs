/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'barnowl-auth-knows-no-http',
      severity: 'error',
      comment:
        'barnowl-auth holds who someone is, whatever serves it; how it is used over http is barnowl-http, which builds on it.',
      from: { path: '^barnowl-auth/src' },
      to: { path: '^(barnowl-http/|node_modules/(\\.pnpm/)?express)' }
    },
    {
      name: 'barnowl-auth-knows-no-rbac',
      severity: 'error',
      comment:
        'barnowl-auth holds who someone is, and a server can use it without roles; barnowl-rbac builds on it, never the other way.',
      from: { path: '^(barnowl-auth|barnowl-http)/src' },
      to: { path: '^barnowl-rbac/' }
    },
    {
      name: 'barnowl-rbac-knows-no-http',
      severity: 'error',
      comment: 'barnowl-rbac holds the roles, whatever serves them; HTTP adaptation belongs to the consuming server.',
      from: { path: '^barnowl-rbac/src' },
      to: { path: '^(barnowl-http/|node_modules/(\\.pnpm/)?express)' }
    },
    {
      name: 'auth-core-does-not-know-the-login-methods',
      severity: 'error',
      comment:
        'The core of authentication (sessions, users, groups) serves every way of logging in and must not know any of them. AuthSchemas.ts is the exception.',
      from: {
        path: '^barnowl-auth/src/[^/]+[.]ts$',
        pathNot: '^barnowl-auth/src/AuthSchemas[.]ts$'
      },
      to: { path: '^barnowl-auth/src/(local|oidc|apikey)/' }
    },
    {
      name: 'login-methods-are-independent-local',
      severity: 'error',
      comment: 'Local authentication, OIDC and api keys are separate ways of getting in; none may use another.',
      from: { path: '^(barnowl-auth|barnowl-http)/src/local/' },
      to: { path: '^(barnowl-auth|barnowl-http)/src/(oidc|apikey)/' }
    },
    {
      name: 'login-methods-are-independent-oidc',
      severity: 'error',
      comment: 'Local authentication, OIDC and api keys are separate ways of getting in; none may use another.',
      from: { path: '^(barnowl-auth|barnowl-http)/src/oidc/' },
      to: { path: '^(barnowl-auth|barnowl-http)/src/(local|apikey)/' }
    },
    {
      name: 'login-methods-are-independent-apikey',
      severity: 'error',
      comment: 'Local authentication, OIDC and api keys are separate ways of getting in; none may use another.',
      from: { path: '^(barnowl-auth|barnowl-http)/src/apikey/' },
      to: { path: '^(barnowl-auth|barnowl-http)/src/(local|oidc)/' }
    },
    {
      name: 'no-circular',
      severity: 'error',
      from: {},
      to: { circular: true }
    },
    {
      name: 'not-to-test',
      severity: 'error',
      from: { pathNot: '^[^/]+/tests/' },
      to: { path: '^[^/]+/tests/' }
    }
  ],
  options: {
    doNotFollow: { path: 'node_modules' },
    tsPreCompilationDeps: true,
    tsConfig: { fileName: 'tsconfig.json' }
  }
};
