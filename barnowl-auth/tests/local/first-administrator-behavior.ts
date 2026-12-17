import { test } from "vitest";
import * as assert from "node:assert/strict";
import type { EntityManager } from "@mikro-orm/core";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import { LocalAuthentication } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { FirstAdministratorOutcome } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import { LoginThrottle } from "@quantgebra/barnowl-auth/local/LoginThrottle.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import { OidcAuthentication } from "@quantgebra/barnowl-auth/oidc/OidcAuthentication.ts";
import { AuthEntryPoints } from "@quantgebra/barnowl-auth/tests/support/AuthEntryPoints.ts";

const PASSWORD: string = "correct horse battery staple";

// =====================================================================================================================
async function runScenarios(): Promise<void> {
    await aServerWithoutAccountsMakesAnAdministratorWithALink();

    console.log("All first administrator scenarios passed.");
}

// =====================================================================================================================
type Server = {
    entry: AuthEntryPoints;
    database: TestDatabase;
};

// =====================================================================================================================
// a service on a database of its own, with the given policy
async function serviceWith(): Promise<Server> {
    const database: TestDatabase = await TestDatabase.open();
    const entityManager: EntityManager = database.entityManager();
    const authService: AuthService = new AuthService(480);
    const localAuthentication: LocalAuthentication = new LocalAuthentication(authService, new LoginThrottle());

    return {
        entry: new AuthEntryPoints(
            entityManager,
            authService,
            localAuthentication,
            new OidcAuthentication(authService),
        ),
        database,
    };
}

// =====================================================================================================================
async function aServerWithoutAccountsMakesAnAdministratorWithALink(): Promise<void> {
    console.log("1. a server with no accounts makes the account of its administrator with a link, until it is used");

    const { entry, database } = await serviceWith();

    try {
        const firstAdministratorOutcome: FirstAdministratorOutcome = await entry.ensureFirstAdministrator();

        assert.equal(firstAdministratorOutcome.kind, "link");

        if (firstAdministratorOutcome.kind !== "link") {
            throw new Error("expected a link");
        }

        assert.equal(firstAdministratorOutcome.user.username, "admin");
        assert.match(firstAdministratorOutcome.link.path, /^\/invite\/[A-Za-z0-9_-]{43}$/);

        // the account cannot log in yet, and started again before the link was used it gets a new link
        await assert.rejects(entry.login("admin", PASSWORD, "10.0.0.1"), /not right/);

        const firstAdministratorOutcomeAgain: FirstAdministratorOutcome = await entry.ensureFirstAdministrator();

        assert.equal(firstAdministratorOutcomeAgain.kind, "link");

        if (firstAdministratorOutcomeAgain.kind !== "link") {
            throw new Error("expected a link");
        }

        assert.notEqual(firstAdministratorOutcomeAgain.link.path, firstAdministratorOutcome.link.path);

        // whoever has the link chooses the password, and logs in as the account
        const token: string = firstAdministratorOutcomeAgain.link.path.split("/invite/")[1] ?? "";
        const loginSession: LoginSessionRecord = await entry.acceptInvite(token, PASSWORD);
        const authenticatedUser: UserRecord | null = await entry.authenticate(loginSession.token);

        assert.equal(authenticatedUser?.username, "admin");

        // once there is an account, starting again changes nothing and makes no link
        const firstAdministratorOutcomeAfter: FirstAdministratorOutcome = await entry.ensureFirstAdministrator();

        assert.equal(firstAdministratorOutcomeAfter.kind, "not_needed");
        const again2: LoginSessionRecord = await entry.login("admin", PASSWORD, "10.0.0.1");

        assert.equal((await entry.authenticate(again2.token))?.username, "admin");
        console.log("PASS\n");
    }
    finally {
        await database.close();
    }
}

// the whole run of the package's behaviors is one test until its scenarios are split
// into tests of their own
test("all scenarios", async () => {
    await runScenarios();
});
