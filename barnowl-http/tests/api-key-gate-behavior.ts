import { test } from "vitest";
import * as assert from "node:assert/strict";
import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";
import { ApiKeyAuthentication } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import type { NewApiKey } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";
import { ApiKeyGate } from "@quantgebra/barnowl-http/ApiKeyGate.ts";
import * as requestEntityManagersModule from "@quantgebra/barnowl-http/RequestEntityManagers.ts";
import * as userLoginSessionAndActorsModule from "@quantgebra/barnowl-http/UserLoginSessionAndActors.ts";

// =====================================================================================================================
type ApiActor = {
    username: string;
    isReadOnly: boolean;
    canEnter: boolean;
};

// =====================================================================================================================
type ApiDispatchResult = {
    wasNextCalled: boolean;
    statusCode: number;
    jsonBody: unknown;
    response: express.Response;
};

// =====================================================================================================================
async function runApiChain(
    handlers: express.RequestHandler[],
    request: express.Request,
): Promise<ApiDispatchResult> {
    let statusCode: number = 200;
    let jsonBody: unknown = null;
    let wasNextCalled: boolean = false;

    const response: express.Response = {
        locals: {},
        status(code: number): express.Response {
            statusCode = code;

            return response;
        },
        json(payload: unknown): express.Response {
            jsonBody = payload;

            return response;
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
        jsonBody,
        response,
    };
}

// =====================================================================================================================
function makeApiRequest(options: {
    method?: string;
    authorization?: string;
    cookie?: string;
    origin?: string;
}): express.Request {
    const headers: Record<string, string> = {
        host: "api.example.test",
    };

    if (options.authorization !== undefined) {
        headers.authorization = options.authorization;
    }

    if (options.cookie !== undefined) {
        headers.cookie = options.cookie;
    }

    if (options.origin !== undefined) {
        headers.origin = options.origin;
    }

    return {
        method: options.method ?? "GET",
        protocol: "https",
        host: "api.example.test",
        headers,
    } as unknown as express.Request;
}

test("ApiKeyGate authenticates Bearer keys, ignores cookies, checks Origin, and propagates isReadOnly", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const entityManager: EntityManager = database.entityManager();
        const apiKeyAuthentication: ApiKeyAuthentication = new ApiKeyAuthentication("pr_");
        const gate: ApiKeyGate<ApiActor> = new ApiKeyGate<ApiActor>(
            apiKeyAuthentication,
            {
                actorOf: async (_em, user, key): Promise<ApiActor> => ({
                    username: user.username,
                    isReadOnly: key.isReadOnly,
                    canEnter: user.username !== "blocked-bot",
                }),
                canEnter: (actor: ApiActor): boolean => actor.canEnter,
            },
        );
        const chain: express.RequestHandler[] = [
            requestEntityManagersModule.createRequestHandler(entityManager),
            gate.createRequestHandler(),
        ];

        const admin: UserRecord = await entityManager.transactional(
            (inner) => testUsersModule.createLocalUser(inner, "admin"),
        );
        const ciKey: NewApiKey = await entityManager.transactional(async (inner) => {
            const ciBot: UserRecord = await UserRecord.createServiceAccount(
                inner,
                {
                    username: "ci-bot",
                    displayName: "CI Bot",
                },
            );

            return apiKeyAuthentication.create(
                inner,
                admin,
                ciBot,
                {
                    name: "read-only-check",
                    expiresInDays: 7,
                    isReadOnly: true,
                },
            );
        });
        const blockedKey: NewApiKey = await entityManager.transactional(async (inner) => {
            const blockedBot: UserRecord = await UserRecord.createServiceAccount(
                inner,
                {
                    username: "blocked-bot",
                    displayName: "Blocked Bot",
                },
            );

            return apiKeyAuthentication.create(
                inner,
                admin,
                blockedBot,
                {
                    name: "blocked",
                    expiresInDays: null,
                },
            );
        });

        // session cookie without Authorization header is rejected with 401 JSON
        const cookieOnly: ApiDispatchResult = await runApiChain(
            chain,
            makeApiRequest({ cookie: "barnowl_session=anything" }),
        );

        assert.equal(cookieOnly.wasNextCalled, false);
        assert.equal(cookieOnly.statusCode, 401);
        assert.deepEqual(cookieOnly.jsonBody, { error: "unauthenticated" });

        // valid Bearer key passes and attaches actor with isReadOnly=true and no loginSession
        const validGet: ApiDispatchResult = await runApiChain(
            chain,
            makeApiRequest({ authorization: `Bearer ${ciKey.token}` }),
        );

        assert.equal(validGet.wasNextCalled, true);
        assert.deepEqual(
            userLoginSessionAndActorsModule.userAndActorOf<ApiActor>(validGet.response)?.actor,
            {
                username: "ci-bot",
                isReadOnly: true,
                canEnter: true,
            },
        );
        assert.equal(userLoginSessionAndActorsModule.userLoginSessionAndActorOf(validGet.response), null);

        // foreign Origin on mutating POST is refused with 403 forbidden
        const foreignPost: ApiDispatchResult = await runApiChain(
            chain,
            makeApiRequest({
                method: "POST",
                authorization: `Bearer ${ciKey.token}`,
                origin: "https://evil.example.test",
            }),
        );

        assert.equal(foreignPost.wasNextCalled, false);
        assert.equal(foreignPost.statusCode, 403);
        assert.deepEqual(foreignPost.jsonBody, { error: "forbidden" });

        // valid key whose actor fails canEnter receives 403 no_access
        const blockedGet: ApiDispatchResult = await runApiChain(
            chain,
            makeApiRequest({ authorization: `Bearer ${blockedKey.token}` }),
        );

        assert.equal(blockedGet.wasNextCalled, false);
        assert.equal(blockedGet.statusCode, 403);
        assert.deepEqual(blockedGet.jsonBody, { error: "no_access" });
    }
    finally {
        await database.close();
    }
});
