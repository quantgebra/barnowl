import { test } from "vitest";
import * as assert from "node:assert/strict";
import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import type { ExternalIdentity } from "@quantgebra/barnowl-auth/oidc/ExternalIdentity.ts";
import { OidcAuthentication } from "@quantgebra/barnowl-auth/oidc/OidcAuthentication.ts";
import type { LoginStart, OidcProvider, PendingLogin } from "@quantgebra/barnowl-auth/oidc/OidcProvider.ts";
import type { OidcProviderSettings } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import type { OidcProviders } from "@quantgebra/barnowl-auth/oidc/OidcProviders.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import { OidcLoginFlow } from "@quantgebra/barnowl-http/OidcLoginFlow.ts";
import type { OidcLoginOutcome } from "@quantgebra/barnowl-http/OidcLoginFlow.ts";
import * as requestEntityManagersModule from "@quantgebra/barnowl-http/RequestEntityManagers.ts";
import { SessionCookie } from "@quantgebra/barnowl-http/SessionCookie.ts";

// =====================================================================================================================
// stub OidcProvider that simulates authorization redirect and callback token verification without network calls
function createStubProvider(
    settings: OidcProviderSettings,
    state: string,
    onFinish: (callbackUrl: string, pendingLogin: PendingLogin) => Promise<ExternalIdentity>,
): OidcProvider {
    const stub: Partial<OidcProvider> = {
        settings,
        async begin(redirectUri: string): Promise<LoginStart> {
            return {
                url: `${settings.issuer}authorize?redirect_uri=${encodeURIComponent(redirectUri)}&state=${state}`,
                pendingLogin: {
                    state,
                    nonce: "nonce-123",
                    verifier: "verifier-123",
                },
            };
        },
        finish: onFinish,
    };

    return stub as OidcProvider;
}

// =====================================================================================================================
function createResponseWithEntityManager(
    entityManager: EntityManager,
    cookiesOut: string[],
): express.Response {
    const handler: express.RequestHandler = requestEntityManagersModule.createRequestHandler(entityManager);
    const response: express.Response = {
        locals: {},
        cookie(name: string, value: string): express.Response {
            cookiesOut.push(`${name}=${value}`);

            return response;
        },
    } as unknown as express.Response;

    handler({} as express.Request, response, () => {});

    return response;
}

test("OidcLoginFlow sanitizes nextPath, consumes state once, preserves raw callback query, and supports inspect", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const entityManager: EntityManager = database.entityManager();
        const authService: AuthService = new AuthService(60);
        const oidcAuthentication: OidcAuthentication = new OidcAuthentication(authService);
        const sessionCookie: SessionCookie = new SessionCookie("barnowl_session");
        const providerSettings: OidcProviderSettings = {
            id: "provider-1",
            name: "okta",
            label: "Okta",
            issuer: "https://okta.example.test/",
            clientId: "client-1",
            clientSecret: "secret-1",
            scopes: ["openid", "profile", "email"],
            authorizeParameters: {},
            claims: {
                groups: "groups",
                username: "preferred_username",
                name: "name",
                email: "email",
            },
            logout: "none",
            isInsecureHttpAllowed: false,
        };
        let nextStateCounter: number = 0;
        let lastReceivedCallbackUrl: string = "";

        const stubProviders: Partial<OidcProviders> = {
            async find(_em: EntityManager, name: string): Promise<OidcProvider | undefined> {
                if (name !== "okta") {
                    return undefined;
                }

                nextStateCounter += 1;
                const generatedState: string = `state-${nextStateCounter}`;

                return createStubProvider(
                    providerSettings,
                    generatedState,
                    async (callbackUrl: string): Promise<ExternalIdentity> => {
                        lastReceivedCallbackUrl = callbackUrl;

                        return {
                            issuer: providerSettings.issuer,
                            subject: "sub-okta-1",
                            username: "sara",
                            displayName: "Sara S.",
                            email: "sara@example.test",
                            groupNames: ["ops"],
                        };
                    },
                );
            },
        };

        const flow: OidcLoginFlow = new OidcLoginFlow(
            stubProviders as OidcProviders,
            oidcAuthentication,
            sessionCookie,
            "/auth/oidc/",
        );

        const beginRequest: express.Request = {
            protocol: "https",
            host: "app.example.test",
            ip: "10.9.0.1",
            headers: {
                host: "app.example.test",
                "user-agent": "OIDCTest/1.0",
            },
        } as unknown as express.Request;
        const cookiesSet: string[] = [];

        // unknown provider returns null
        assert.equal(
            await flow.begin(
                beginRequest,
                createResponseWithEntityManager(entityManager, cookiesSet),
                "missing",
                "/projects",
            ),
            null,
        );

        // open-redirect nextPath ("//evil.example.test") is sanitized to "/"
        const authorizeUrl: string | null = await flow.begin(
            beginRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
            "//evil.example.test/steal",
        );

        assert.ok(authorizeUrl !== null);
        assert.match(authorizeUrl, /state=state-1/);

        const callbackRequest: express.Request = {
            protocol: "https",
            host: "app.example.test",
            ip: "10.9.0.1",
            originalUrl: "/auth/oidc/okta/callback?code=code%2B1&state=state-1",
            query: {
                code: "code+1",
                state: "state-1",
            },
            headers: {
                host: "app.example.test",
                "user-agent": "OIDCTest/1.0",
            },
        } as unknown as express.Request;

        const loginOutcome: OidcLoginOutcome = await flow.finish(
            callbackRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.deepEqual(loginOutcome, {
            kind: "logged-in",
            nextPath: "/",
        });
        assert.equal(
            lastReceivedCallbackUrl,
            "https://app.example.test/auth/oidc/okta/callback?code=code%2B1&state=state-1",
        );
        assert.equal(cookiesSet.length, 1);

        // replaying the same state is rejected
        const replayOutcome: OidcLoginOutcome = await flow.finish(
            callbackRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.equal(replayOutcome.kind, "failed");

        // dry-run beginInspect verifies claims without setting a session cookie
        const inspectUrl: string | null = await flow.beginInspect(
            beginRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.ok(inspectUrl !== null);
        const inspectState: string = new URL(inspectUrl).searchParams.get("state") ?? "";

        const inspectCallbackRequest: express.Request = {
            ...callbackRequest,
            originalUrl: `/auth/oidc/okta/callback?code=inspect-code&state=${inspectState}`,
            query: {
                code: "inspect-code",
                state: inspectState,
            },
        } as unknown as express.Request;

        const inspectOutcome: OidcLoginOutcome = await flow.finish(
            inspectCallbackRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.equal(inspectOutcome.kind, "inspected");
        assert.equal(cookiesSet.length, 1);
    }
    finally {
        await database.close();
    }
});
