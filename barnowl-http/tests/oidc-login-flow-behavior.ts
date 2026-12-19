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
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";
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
                    redirectUri,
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

test("OidcLoginFlow handles baseUrl, errorCodes (expired, cancelled, disabled), raw query, and inspect", async () => {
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
        let lastReceivedRedirectUri: string | undefined = undefined;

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
                    async (callbackUrl: string, pending: PendingLogin): Promise<ExternalIdentity> => {
                        lastReceivedCallbackUrl = callbackUrl;
                        lastReceivedRedirectUri = pending.redirectUri;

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
            "https://public.example.test",
        );

        const beginRequest: express.Request = {
            protocol: "http",
            host: "internal:8080",
            ip: "10.9.0.1",
            headers: {
                host: "internal:8080",
                "user-agent": "OIDCTest/1.0",
            },
        } as unknown as express.Request;
        const cookiesSet: string[] = [];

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
        const firstState: string = new URL(authorizeUrl).searchParams.get("state") ?? "";

        const callbackRequest: express.Request = {
            protocol: "http",
            host: "internal:8080",
            ip: "10.9.0.1",
            originalUrl: `/auth/oidc/okta/callback?code=code%2B1&state=${firstState}`,
            query: {
                code: "code+1",
                state: firstState,
            },
            headers: {
                host: "internal:8080",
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
            `https://public.example.test/auth/oidc/okta/callback?code=code%2B1&state=${firstState}`,
        );
        assert.equal(lastReceivedRedirectUri, "https://public.example.test/auth/oidc/okta/callback");
        assert.equal(cookiesSet.length, 1);

        // replaying the same state returns errorCode: "expired"
        const replayOutcome: OidcLoginOutcome = await flow.finish(
            callbackRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.equal(replayOutcome.kind, "failed");

        if (replayOutcome.kind === "failed") {
            assert.equal(replayOutcome.errorCode, "expired");
        }

        // provider error=access_denied returns errorCode: "cancelled" and preserves sanitized nextPath
        const cancelAuthorizeUrl: string | null = await flow.begin(
            beginRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
            "/deployments",
        );

        assert.ok(cancelAuthorizeUrl !== null);
        const cancelState: string = new URL(cancelAuthorizeUrl).searchParams.get("state") ?? "";
        const cancelOutcome: OidcLoginOutcome = await flow.finish(
            {
                ...callbackRequest,
                originalUrl: `/auth/oidc/okta/callback?error=access_denied&state=${cancelState}`,
                query: {
                    error: "access_denied",
                    state: cancelState,
                },
            } as unknown as express.Request,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.deepEqual(cancelOutcome, {
            kind: "failed",
            errorCode: "cancelled",
            message: "The provider did not log you in.",
            nextPath: "/deployments",
        });

        // disabled user account surfaces errorCode: "disabled"
        await entityManager.transactional(async (inner) => {
            const admin: UserRecord = await testUsersModule.createLocalUser(inner, "admin");
            const sara: UserRecord | null = await UserRecord.findByIssuerAndSubject(
                inner,
                providerSettings.issuer,
                "sub-okta-1",
            );

            assert.ok(sara !== null);
            await sara.disable(inner, admin);
        });

        const disabledAuthorizeUrl: string | null = await flow.begin(
            beginRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
            "/settings",
        );

        assert.ok(disabledAuthorizeUrl !== null);
        const disabledState: string = new URL(disabledAuthorizeUrl).searchParams.get("state") ?? "";
        const disabledOutcome: OidcLoginOutcome = await flow.finish(
            {
                ...callbackRequest,
                originalUrl: `/auth/oidc/okta/callback?code=code-2&state=${disabledState}`,
                query: {
                    code: "code-2",
                    state: disabledState,
                },
            } as unknown as express.Request,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.deepEqual(disabledOutcome, {
            kind: "failed",
            errorCode: "disabled",
            message: "This account has been disabled.",
            nextPath: "/settings",
        });

        // dry-run beginInspect verifies claims even when account is disabled, without setting cookie
        const inspectUrl: string | null = await flow.beginInspect(
            beginRequest,
            createResponseWithEntityManager(entityManager, cookiesSet),
            "okta",
        );

        assert.ok(inspectUrl !== null);
        const inspectState: string = new URL(inspectUrl).searchParams.get("state") ?? "";

        const inspectOutcome: OidcLoginOutcome = await flow.finish(
            {
                ...callbackRequest,
                originalUrl: `/auth/oidc/okta/callback?code=inspect-code&state=${inspectState}`,
                query: {
                    code: "inspect-code",
                    state: inspectState,
                },
            } as unknown as express.Request,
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
