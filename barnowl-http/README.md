# auth-http

The http side of `@quantgebra/barnowl-auth`, for a server built on express: YardDog now, PackRat next. It finds out who makes
each request, keeps the cookie of a login, and runs the redirects of logging in through an OIDC provider. What a server
decides for itself is given to it: its paths, what it knows a person as (YardDog's actor), who may come in, and its
pages. It imports nothing of YardDog, which `pnpm exec depcruise` enforces, and `auth` imports nothing of it.

## What is in it

- `LoginSessionGate`: the handler that the server puts in front of its pages (`createRequestHandler`). It gets the
  `LoginSessionRecord` of the cookie's token, gets its `UserRecord`, and makes the server's own actor of both with the
  `actorOf` it was given, noting all three on the response. It sends someone who is not logged in to log in, refuses whoever
  `canEnter` says no to, and refuses a request that changes something when its Origin is not the server's or its form or
  header does not carry the login's CSRF secret. The server's choices come in `LoginSessionGateSettings`.
  `createAdministratorRequestHandler` makes the handler for what only administrators may use: it lets through whom the
  server's `isAdministrator` counts as administrators and refuses everyone else, which is the only place where that is
  checked.
- `ApiKeyGate`: the handler that the server puts in front of its api. It recognizes only the bearer key of the request,
  never a login cookie, and makes an actor of the key's user. Missing and invalid
  keys receive json 401, and whoever `canEnter` refuses receives 403. Its `actorOf` and `canEnter` choices come in
  `ApiKeyGateSettings`; changing requests keep the same Origin check as the session gate.
- `RequestEntityManagers`: the entity manager of each request, a fork of the server's, which the handler that
  `createRequestHandler` makes gives the request before the gate, and which the gate and the pages open their
  transactions on (`entityManagerOf(response)`). The records that a transaction read are handed back to it when the
  transaction commits, so the user whom the gate recognized is the same object in the page's transaction, and what
  the page changes in it is stored.
- `UserLoginSessionAndActors`: the request's identity. `UserAndActor` (the user and the server's actor) serves either
  gate and is read by the api with `userAndActorOf`; `UserLoginSessionAndActor` adds the required login session and is
  read by the pages with `userLoginSessionAndActorOf`. The gates attach the corresponding shape.
- `SessionCookie`: the cookie of a login, under the name that the server gives it: http only, `SameSite=Lax`, ending
  with the login, and secure when the request came over https.
- `RequestOrigin`: the origin that the person's browser reached the server at, from the proxy's `X-Forwarded-Proto` and
  `X-Forwarded-Host` or the request itself. Links, redirects and the secure flag of the cookie come from it, and a
  form that is submitted must come from it.
- `oidc/`: `OidcLoginFlow`, the steps of logging in through a provider without the pages: `begin` gives the address at
  the provider and stores its one-use pending login, and `finish` consumes that record, checks the provider's answer,
  makes the login session, sets its cookie, and says where to send the person or what to tell them. It finds providers
  with `@quantgebra/barnowl-auth`'s `OidcProviders`, reading each provider in a transaction on the request's entity manager and
  asking the provider after it. The server mounts the two addresses and shows the outcome.

## Using it

The server puts the handler of `RequestEntityManagers` in front of the gates, with its own entity manager, and opens
every transaction of a request on `entityManagerOf(response)`. It makes one `SessionCookie` with its name, an
`ApiKeyGate` for the api and a `LoginSessionGate` for everything else, selecting exactly one by the request's path. When
it lets people log in through providers, it makes an `OidcLoginFlow` with the path that it mounts the redirects under.
Its pages read who is asking with `userLoginSessionAndActorOf(response)`, and its login pages set and clear the cookie
with the same `SessionCookie`.

## Tests

`auth-http/tests`, run from the root of the repository: `pnpm exec vitest run auth-http/tests` runs them, on the test
database of `@quantgebra/barnowl-auth`, and `pnpm test` runs them with the rest. The gates, the cookie and the redirects are
tested through YardDog's server, in `yarddog-server/tests/auth`.
