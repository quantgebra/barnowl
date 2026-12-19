import { test } from "vitest";
import * as assert from "node:assert/strict";
import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";
import { LoginSessionGate } from "@quantgebra/barnowl-http/LoginSessionGate.ts";
import * as requestEntityManagersModule from "@quantgebra/barnowl-http/RequestEntityManagers.ts";
import { SessionCookie } from "@quantgebra/barnowl-http/SessionCookie.ts";
import * as userLoginSessionAndActorsModule from "@quantgebra/barnowl-http/UserLoginSessionAndActors.ts";

// =====================================================================================================================
type TestActor = {
    username: string;
    canEnter: boolean;
    isAdmin: boolean;
};

// =====================================================================================================================
type DispatchResult = {
    wasNextCalled: boolean;
    statusCode: number;
    redirectStatus: number | null;
    redirectLocation: string | null;
    jsonBody: unknown;
    htmlBody: string | null;
    response: express.Response;
};

// =====================================================================================================================
// runs a chain of Express handlers in memory without opening a network socket
async function runMiddlewareChain(
    handlers: express.RequestHandler[],
    request: express.Request,
): Promise<DispatchResult> {
    let statusCode: number = 200;
    let redirectStatus: number | null = null;
    let redirectLocation: string | null = null;
    let jsonBody: unknown = null;
    let htmlBody: string | null = null;
    let wasNextCalled: boolean = false;

    const response: express.Response = {
        locals: {},
        status(code: number): express.Response {
            statusCode = code;

            return response;
        },
        type(): express.Response {
            return response;
        },
        json(payload: unknown): express.Response {
            jsonBody = payload;

            return response;
        },
        send(payload: string): express.Response {
            htmlBody = payload;

            return response;
        },
        redirect(status: number, url: string): void {
            redirectStatus = status;
            redirectLocation = url;
        },
    } as unknown as express.Response;

    let currentIndex: number = 0;

    const invokeNext = async (): Promise<void> => {
        const handler: express.RequestHandler | undefined = handlers[currentIndex];
        currentIndex += 1;

        if (handler === undefined) {
            wasNextCalled = true;
        }
        else {
            await new Promise<void>((resolve, reject) => {
                let didSettle: boolean = false;
                const finish = (): void => {
                    if (!didSettle) {
                        didSettle = true;
                        resolve();
                    }
                };

                handler(request, response, (err?: unknown) => {
                    if (err !== undefined && err !== null) {
                        didSettle = true;
                        reject(err instanceof Error ? err : new Error(String(err)));
                    }
                    else {
                        invokeNext().then(finish, reject);
                    }
                });

                setImmediate(finish);
            });
        }
    };

    await invokeNext();

    return {
        wasNextCalled,
        statusCode,
        redirectStatus,
        redirectLocation,
        jsonBody,
        htmlBody,
        response,
    };
}

// =====================================================================================================================
function makeRequest(options: {
    method?: string;
    path: string;
    originalUrl?: string;
    cookie?: string;
    origin?: string;
    csrfHeader?: string;
    csrfBody?: string;
}): express.Request {
    const headers: Record<string, string> = {
        host: "app.example.test",
    };

    if (options.cookie !== undefined) {
        headers.cookie = options.cookie;
    }

    if (options.origin !== undefined) {
        headers.origin = options.origin;
    }

    if (options.csrfHeader !== undefined) {
        headers["x-csrf-token"] = options.csrfHeader;
    }

    const body: Record<string, unknown> = options.csrfBody !== undefined ? { _csrf: options.csrfBody } : {};

    return {
        method: options.method ?? "GET",
        path: options.path,
        originalUrl: options.originalUrl ?? options.path,
        protocol: "https",
        host: "app.example.test",
        headers,
        body,
    } as unknown as express.Request;
}

test("LoginSessionGate enforces segment-bounded public prefixes, redirects, CSRF, Origin, and admin checks", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const entityManager: EntityManager = database.entityManager();
        const authService: AuthService = new AuthService(60);
        const sessionCookie: SessionCookie = new SessionCookie("barnowl_session");
        const gate: LoginSessionGate<TestActor> = new LoginSessionGate<TestActor>(
            authService,
            sessionCookie,
            {
                publicPrefixes: ["/login", "/invite/"],
                loginPath: "/login",
                actorOf: async (_em, user): Promise<TestActor> => ({
                    username: user.username,
                    canEnter: user.username !== "outsider",
                    isAdmin: user.username === "admin",
                }),
                canEnter: (actor: TestActor): boolean => actor.canEnter,
                isAdministrator: (actor: TestActor): boolean => actor.isAdmin,
                renderRefusal: (status: number, error: string): string => `<p>${status}:${error}</p>`,
            },
        );

        const baseChain: express.RequestHandler[] = [
            requestEntityManagersModule.createRequestHandler(entityManager),
            gate.createRequestHandler(),
        ];
        const adminChain: express.RequestHandler[] = [
            ...baseChain,
            gate.createAdministratorRequestHandler(),
        ];

        // public prefixes match exact or "/" child segments, NOT sibling prefixes like "/login-admin"
        const loginPublic: DispatchResult = await runMiddlewareChain(baseChain, makeRequest({ path: "/login" }));
        const invitePublic: DispatchResult = await runMiddlewareChain(
            baseChain,
            makeRequest({ path: "/invite/token-123" }),
        );
        const loginSiblingBlocked: DispatchResult = await runMiddlewareChain(
            baseChain,
            makeRequest({
                path: "/login-admin",
                originalUrl: "/login-admin?tab=1",
            }),
        );

        assert.equal(loginPublic.wasNextCalled, true);
        assert.equal(invitePublic.wasNextCalled, true);
        assert.equal(loginSiblingBlocked.wasNextCalled, false);
        assert.equal(loginSiblingBlocked.redirectStatus, 303);
        assert.equal(loginSiblingBlocked.redirectLocation, "/login?next=%2Flogin-admin%3Ftab%3D1");

        // create users and sessions
        const memberSession: LoginSessionRecord = await entityManager.transactional(async (inner) => {
            const member: UserRecord = await testUsersModule.createLocalUser(inner, "member");

            return authService.createLoginSession(inner, member, "local", []);
        });
        const adminSession: LoginSessionRecord = await entityManager.transactional(async (inner) => {
            const admin: UserRecord = await testUsersModule.createLocalUser(inner, "admin");

            return authService.createLoginSession(inner, admin, "local", []);
        });
        const outsiderSession: LoginSessionRecord = await entityManager.transactional(async (inner) => {
            const outsider: UserRecord = await testUsersModule.createLocalUser(inner, "outsider");

            return authService.createLoginSession(inner, outsider, "local", []);
        });

        // authenticated GET succeeds and attaches UserLoginSessionAndActor
        const authedGet: DispatchResult = await runMiddlewareChain(
            baseChain,
            makeRequest({
                path: "/deployments",
                cookie: `barnowl_session=${memberSession.token}`,
            }),
        );

        assert.equal(authedGet.wasNextCalled, true);
        assert.equal(
            userLoginSessionAndActorsModule.userLoginSessionAndActorOf<TestActor>(authedGet.response)?.actor.username,
            "member",
        );

        // outsider fails canEnter with 403 no_access
        const outsiderGet: DispatchResult = await runMiddlewareChain(
            baseChain,
            makeRequest({
                path: "/deployments",
                cookie: `barnowl_session=${outsiderSession.token}`,
            }),
        );

        assert.equal(outsiderGet.wasNextCalled, false);
        assert.equal(outsiderGet.statusCode, 403);
        assert.equal(outsiderGet.htmlBody, "<p>403:no_access</p>");

        // mutating POST requires matching CSRF token and non-foreign Origin
        const missingCsrfPost: DispatchResult = await runMiddlewareChain(
            baseChain,
            makeRequest({
                method: "POST",
                path: "/deployments",
                cookie: `barnowl_session=${memberSession.token}`,
            }),
        );
        const validCsrfBodyPost: DispatchResult = await runMiddlewareChain(
            baseChain,
            makeRequest({
                method: "POST",
                path: "/deployments",
                cookie: `barnowl_session=${memberSession.token}`,
                origin: "https://app.example.test",
                csrfBody: memberSession.csrfToken,
            }),
        );
        const foreignOriginPost: DispatchResult = await runMiddlewareChain(
            baseChain,
            makeRequest({
                method: "POST",
                path: "/deployments",
                cookie: `barnowl_session=${memberSession.token}`,
                origin: "https://evil.example.test",
                csrfHeader: memberSession.csrfToken,
            }),
        );

        assert.equal(missingCsrfPost.wasNextCalled, false);
        assert.equal(missingCsrfPost.statusCode, 403);
        assert.equal(validCsrfBodyPost.wasNextCalled, true);
        assert.equal(foreignOriginPost.wasNextCalled, false);
        assert.equal(foreignOriginPost.statusCode, 403);

        // administrator handler refuses non-admin and permits admin
        const memberOnAdminRoute: DispatchResult = await runMiddlewareChain(
            adminChain,
            makeRequest({
                path: "/admin/users",
                cookie: `barnowl_session=${memberSession.token}`,
            }),
        );
        const adminOnAdminRoute: DispatchResult = await runMiddlewareChain(
            adminChain,
            makeRequest({
                path: "/admin/users",
                cookie: `barnowl_session=${adminSession.token}`,
            }),
        );

        assert.equal(memberOnAdminRoute.wasNextCalled, false);
        assert.equal(memberOnAdminRoute.statusCode, 403);
        assert.equal(adminOnAdminRoute.wasNextCalled, true);
    }
    finally {
        await database.close();
    }
});
