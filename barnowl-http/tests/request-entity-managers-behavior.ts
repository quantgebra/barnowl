import { test } from "vitest";
import * as assert from "node:assert/strict";
import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";
import * as requestEntityManagersModule from "@quantgebra/barnowl-http/RequestEntityManagers.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";

// =====================================================================================================================
// a response as express hands it to a handler, with only what the handlers of RequestEntityManagers use
function newResponse(): express.Response {
    const result: express.Response = { locals: {} } as express.Response;

    return result;
}

// =====================================================================================================================
// the response after the handler that createRequestHandler made has seen it, as the gate and the pages get it
function responseWithEntityManager(entityManager: EntityManager): express.Response {
    const result: express.Response = newResponse();
    const handler: express.RequestHandler = requestEntityManagersModule.createRequestHandler(entityManager);
    let wasPassedOn: boolean = false;

    handler(
        {} as express.Request,
        result,
        () => {
            wasPassedOn = true;
        },
    );
    assert.equal(wasPassedOn, true);

    return result;
}

// =====================================================================================================================
async function runScenarios(): Promise<void> {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const entityManager: EntityManager = database.entityManager();
        const user: UserRecord = await entityManager.transactional(
            (inner: EntityManager) => testUsersModule.createLocalUser(inner, "jack"),
        );

        await aRecordOfOneTransactionIsTheSameObjectInTheNext(entityManager, user.id);
        await eachRequestHasAnEntityManagerOfItsOwn(entityManager, user.id);
        await aResponseWithoutOneIsAMistakeOfTheServer();
    }
    finally {
        await database.close();
    }

    console.log("All request entity manager scenarios passed.");
}

// =====================================================================================================================
async function aRecordOfOneTransactionIsTheSameObjectInTheNext(
    entityManager: EntityManager,
    userId: string,
): Promise<void> {
    console.log("1. a user read in the gate's transaction is the same object in the page's, which can change it");

    const response: express.Response = responseWithEntityManager(entityManager);
    const requestEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(response);
    const gateUser: UserRecord | null = await requestEntityManager.transactional(
        (inner: EntityManager) => UserRecord.findById(inner, userId),
    );
    const pageUser: UserRecord | null = await requestEntityManager.transactional(
        async (inner: EntityManager): Promise<UserRecord | null> => {
            const foundUser: UserRecord | null = await UserRecord.findById(inner, userId);

            assert.ok(foundUser !== null);
            foundUser.displayName = "Jack Changed";

            return foundUser;
        },
    );
    const storedUser: UserRecord | null = await entityManager.fork().transactional(
        (inner: EntityManager) => UserRecord.findById(inner, userId),
    );

    assert.ok(gateUser !== null);
    assert.equal(pageUser, gateUser);
    assert.equal(gateUser.displayName, "Jack Changed");
    assert.equal(storedUser?.displayName, "Jack Changed");
    console.log("PASS\n");
}

// =====================================================================================================================
async function eachRequestHasAnEntityManagerOfItsOwn(entityManager: EntityManager, userId: string): Promise<void> {
    console.log("2. two requests do not share their records");

    const firstEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(
        responseWithEntityManager(entityManager),
    );
    const secondEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(
        responseWithEntityManager(entityManager),
    );
    const firstUser: UserRecord | null = await firstEntityManager.transactional(
        (inner: EntityManager) => UserRecord.findById(inner, userId),
    );
    const secondUser: UserRecord | null = await secondEntityManager.transactional(
        (inner: EntityManager) => UserRecord.findById(inner, userId),
    );

    assert.notEqual(firstEntityManager, secondEntityManager);
    assert.notEqual(firstEntityManager, entityManager);
    assert.ok(firstUser !== null);
    assert.ok(secondUser !== null);
    assert.notEqual(firstUser, secondUser);
    console.log("PASS\n");
}

// =====================================================================================================================
async function aResponseWithoutOneIsAMistakeOfTheServer(): Promise<void> {
    console.log("3. a request that the handler did not see has no entity manager, which is an error");

    assert.throws(
        () => requestEntityManagersModule.entityManagerOf(newResponse()),
        /The request has no entity manager/,
    );
    console.log("PASS\n");
}

// =====================================================================================================================
// the whole run of the package's behaviors is one test until its scenarios are split
// into tests of their own
test("all scenarios", async () => {
    await runScenarios();
});
