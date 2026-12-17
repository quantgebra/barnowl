import { test } from "vitest";
import * as assert from "node:assert/strict";
import type { EntityManager } from "@mikro-orm/core";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { LocalAuthentication } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { FirstAdministratorOutcome, InviteLink } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import { LoginThrottle } from "@quantgebra/barnowl-auth/local/LoginThrottle.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { ExternalIdentity } from "@quantgebra/barnowl-auth/oidc/ExternalIdentity.ts";
import { OidcAuthentication } from "@quantgebra/barnowl-auth/oidc/OidcAuthentication.ts";
import { OidcProviderJsonSchema } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import type { OidcProviderJsonType, OidcProviderSettings } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import { AuthEntryPoints } from "@quantgebra/barnowl-auth/tests/support/AuthEntryPoints.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import * as rbacSchemasModule from "@quantgebra/barnowl-rbac/RbacSchemas.ts";
import { RoleMappingRecord } from "@quantgebra/barnowl-rbac/RoleMappingRecord.ts";
import { RoleRecord } from "@quantgebra/barnowl-rbac/RoleRecord.ts";
import { RoleEntryPoints } from "@quantgebra/barnowl-rbac/tests/support/RoleEntryPoints.ts";

const PASSWORD: string = "correct horse battery staple";

// =====================================================================================================================
// the accounts and the roles on one database, as a server has them, with what its entry points do with each
type Fixture = {
    database: TestDatabase;
    entityManager: EntityManager;
    authEntry: AuthEntryPoints;
    roleEntry: RoleEntryPoints;
    // the administrator that the tests act as
    administrator: UserRecord;
};

// =====================================================================================================================
async function runScenarios(): Promise<void> {
    const database: TestDatabase = await TestDatabase.open(rbacSchemasModule.RBAC_SCHEMAS);

    try {
        const fixture: Fixture = await fixtureOn(database);

        await anInvitedAccountIsInItsRoles(fixture);
        await rolesThatAreSetApplyAtOnce(fixture);
        await theGroupsOfAProviderGiveTheRolesThatTheyAreMappedTo(fixture);
    }
    finally {
        await database.close();
    }

    await theFirstAdministratorIsInTheRoleOfTheAdministrators();

    console.log("All role service scenarios passed.");
}

// =====================================================================================================================
// the accounts and the roles on the database, with the roles that the tests give people, and logins that last an hour
async function fixtureOn(database: TestDatabase): Promise<Fixture> {
    const entityManager: EntityManager = database.entityManager();
    const authService: AuthService = new AuthService(60);
    const localAuthentication: LocalAuthentication = new LocalAuthentication(authService, new LoginThrottle());

    await entityManager.transactional(async (inner: EntityManager): Promise<void> => {
        await RoleRecord.createMissing(inner, ["administrators", "global-deployers", "ops", "global-viewers"]);
    });

    return {
        database,
        entityManager,
        authEntry: new AuthEntryPoints(
            entityManager,
            authService,
            localAuthentication,
            new OidcAuthentication(authService),
        ),
        roleEntry: new RoleEntryPoints(entityManager, authService, localAuthentication),
        administrator: await entityManager.transactional(
            (inner: EntityManager) => testUsersModule.createLocalUser(inner, "root"),
        ),
    };
}

// =====================================================================================================================
// makes an account in the roles through an invitation, and returns its first login
async function makeAccount(fixture: Fixture, username: string, roleNames: string[]): Promise<LoginSessionRecord> {
    const link: InviteLink = await fixture.roleEntry.invite(
        fixture.administrator,
        {
            username,
            displayName: `${username} the user`,
        },
        roleNames,
    );

    return fixture.authEntry.acceptInvite(link.path.split("/invite/")[1] ?? "", PASSWORD);
}

// =====================================================================================================================
async function anInvitedAccountIsInItsRoles(fixture: Fixture): Promise<void> {
    console.log("1. an account that an invitation makes is in the roles that it was made for, once each");

    const loginSession: LoginSessionRecord = await makeAccount(
        fixture,
        "alice",
        ["global-deployers", "global-viewers", "global-deployers"],
    );

    assert.deepEqual(
        await fixture.roleEntry.roleNamesOfLogin(loginSession.token),
        ["global-deployers", "global-viewers"],
    );

    // a role that is not there, or a name that is not one, is refused, and no account is made
    await assert.rejects(makeAccount(fixture, "bob", ["typo"]), /no role named "typo"/);
    await assert.rejects(makeAccount(fixture, "bob", ["no spaces"]), /is not a role name/);
    assert.equal(await fixture.authEntry.localUserId("bob"), null);
    console.log("PASS\n");
}

// =====================================================================================================================
async function rolesThatAreSetApplyAtOnce(fixture: Fixture): Promise<void> {
    console.log("2. the roles that an administrator sets apply at once, to the login that someone already has");

    const loginSession: LoginSessionRecord = await makeAccount(fixture, "hank", ["global-viewers"]);
    const hank: UserRecord | null = (await fixture.authEntry.authenticate(loginSession.token));

    assert.ok(hank !== null);

    await fixture.roleEntry.setRoles(hank.id, ["administrators", "global-viewers"]);
    assert.deepEqual(
        await fixture.roleEntry.roleNamesOfLogin(loginSession.token),
        ["administrators", "global-viewers"],
    );
    await assert.rejects(fixture.roleEntry.setRoles(hank.id, ["not allowed!"]), /is not a role name/);
    await assert.rejects(fixture.roleEntry.setRoles("no-such-user", []), /no such user/);

    const users: UserRecord[] = await fixture.authEntry.listUsers();
    const listedUser: UserRecord | undefined = users.find((user) => user.username === "hank");
    const roleNamesByUser: Map<string, string[]> = await fixture.roleEntry.roleNamesByUsers([listedUser?.id ?? ""]);

    assert.deepEqual(roleNamesByUser.get(listedUser?.id ?? ""), ["administrators", "global-viewers"]);
    console.log("PASS\n");
}

// =====================================================================================================================
async function theGroupsOfAProviderGiveTheRolesThatTheyAreMappedTo(fixture: Fixture): Promise<void> {
    console.log("3. the groups that a provider sends at each login give the roles that they are mapped to");

    const providerJson: OidcProviderJsonType = OidcProviderJsonSchema.parse({
        name: "idp",
        label: "The provider",
        issuer: "https://idp.example.test/",
        clientId: "id",
    });
    const provider: OidcProviderSettings = {
        ...providerJson,
        id: "provider-1",
        clientSecret: null,
    };
    const identity: ExternalIdentity = {
        issuer: "https://idp.example.test/",
        subject: "sub-1",
        username: "ivy",
        displayName: "Ivy I.",
        email: "ivy@example.test",
        groupNames: ["global-deployers"],
    };

    // what the provider calls its groups is mapped to roles of the server: a group that is not mapped gives nothing
    await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        const roles: RoleRecord[] = await RoleRecord.listByNames(
            entityManager,
            ["global-deployers", "ops", "global-viewers"],
        );

        for (const role of roles) {
            RoleMappingRecord.create(entityManager, provider.id, role.name, role.id);
        }
    });

    const firstLoginSession: LoginSessionRecord = await fixture.authEntry.oidcLogin(provider, identity);
    const firstIvy: UserRecord | null = await fixture.authEntry.authenticate(firstLoginSession.token);
    const ivyId: string = firstIvy?.id ?? "";

    assert.deepEqual(await fixture.roleEntry.roleNamesOfLogin(firstLoginSession.token), ["global-deployers"]);
    assert.deepEqual(await fixture.roleEntry.roleNamesOfUser(ivyId), ["global-deployers"]);

    const secondLoginSession: LoginSessionRecord = await fixture.authEntry.oidcLogin(
        provider,
        {
            ...identity,
            groupNames: ["global-viewers", "not-mapped"],
        },
    );

    assert.deepEqual(await fixture.roleEntry.roleNamesOfLogin(secondLoginSession.token), ["global-viewers"]);
    assert.deepEqual(await fixture.roleEntry.roleNamesOfUser(ivyId), ["global-viewers"]);

    // roles that an administrator gave are added to the ones that the provider's groups give, both for logins and for
    // personal api keys
    await fixture.roleEntry.setRoles(ivyId, ["administrators"]);
    assert.deepEqual(
        await fixture.roleEntry.roleNamesOfLogin(secondLoginSession.token),
        ["administrators", "global-viewers"],
    );
    assert.deepEqual(
        await fixture.roleEntry.roleNamesOfUser(ivyId),
        ["administrators", "global-viewers"],
    );
    console.log("PASS\n");
}

// =====================================================================================================================
async function theFirstAdministratorIsInTheRoleOfTheAdministrators(): Promise<void> {
    console.log("4. the first administrator that a new server makes is in the role of the administrators");

    const database: TestDatabase = await TestDatabase.open(rbacSchemasModule.RBAC_SCHEMAS);

    try {
        const entityManager: EntityManager = database.entityManager();
        const authService: AuthService = new AuthService(480);
        const localAuthentication: LocalAuthentication = new LocalAuthentication(authService, new LoginThrottle());
        const authEntry: AuthEntryPoints = new AuthEntryPoints(
            entityManager,
            authService,
            localAuthentication,
            new OidcAuthentication(authService),
        );
        const roleEntry: RoleEntryPoints = new RoleEntryPoints(entityManager, authService, localAuthentication);
        const firstAdministratorOutcome: FirstAdministratorOutcome = await roleEntry.ensureFirstAdministrator();

        if (firstAdministratorOutcome.kind !== "link") {
            throw new Error("expected a link");
        }

        const token: string = firstAdministratorOutcome.link.path.split("/invite/")[1] ?? "";
        const loginSession: LoginSessionRecord = await authEntry.acceptInvite(token, PASSWORD);

        assert.deepEqual(await roleEntry.roleNamesOfLogin(loginSession.token), ["administrators"]);
    }
    finally {
        await database.close();
    }

    console.log("PASS\n");
}

// the whole run of the package's behaviors is one test until its scenarios are split
// into tests of their own
test("all scenarios", async () => {
    await runScenarios();
});
