import { test } from "vitest";
import * as assert from "node:assert/strict";
import type { EntityManager } from "@mikro-orm/core";
import { UserRoleRecord } from "@quantgebra/barnowl-rbac/UserRoleRecord.ts";
import { ProviderGroupRecord } from "@quantgebra/barnowl-auth/ProviderGroupRecord.ts";
import { RoleMappingRecord } from "@quantgebra/barnowl-rbac/RoleMappingRecord.ts";
import { AdministratorsRolePolicy } from "@quantgebra/barnowl-rbac/AdministratorsRolePolicy.ts";
import { ApiKeyAuthentication } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import type { NewApiKey } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import { RoleRecord } from "@quantgebra/barnowl-rbac/RoleRecord.ts";
import { OidcProviderRecord } from "@quantgebra/barnowl-auth/oidc/OidcProviderRecord.ts";
import { RoleService } from "@quantgebra/barnowl-rbac/RoleService.ts";
import type { RoleView, ProviderGroupView } from "@quantgebra/barnowl-rbac/RoleService.ts";
import type { OidcProviderJsonType } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";
import * as rbacSchemasModule from "@quantgebra/barnowl-rbac/RbacSchemas.ts";


// =====================================================================================================================
// the package on one database beside @quantgebra/barnowl-auth, as a server opens them
type World = {
    database: TestDatabase;
    entityManager: EntityManager;
    roleService: RoleService;
};

// =====================================================================================================================
// runs the work in a transaction of its own, as an entry point of a server does
async function inTransaction<T>(world: World, work: (entityManager: EntityManager) => Promise<T>): Promise<T> {
    const result: T = await world.entityManager.transactional(work);

    return result;
}

// =====================================================================================================================
// removes the provider with the name and the mappings of its groups, as the server's page does
async function removeProvider(entityManager: EntityManager, name: string): Promise<void> {
    const provider: OidcProviderRecord | null = await OidcProviderRecord.findByName(entityManager, name);

    if (provider === null) {
        throw new Error(`There is no provider named "${name}".`);
    }

    await provider.delete(entityManager);
    await RoleMappingRecord.deleteByProvider(entityManager, provider);
}

// =====================================================================================================================
// the id of the provider with the name, which must be there
async function providerIdOf(entityManager: EntityManager, name: string): Promise<string> {
    const provider: OidcProviderRecord | null = await OidcProviderRecord.findByName(entityManager, name);

    assert.ok(provider !== null);

    return provider.id;
}

// =====================================================================================================================
async function runScenarios(): Promise<void> {
    const database: TestDatabase = await TestDatabase.open(rbacSchemasModule.RBAC_SCHEMAS);

    try {
        await mappingsGoWithTheirProvider(database);
        await groupsAndMappingsAreKeptRenamedAndRemoved(database);
        await serviceAccountsAreInTheirRoles(database);
    }
    finally {
        await database.close();
    }

    console.log("All store scenarios passed.");
}

// =====================================================================================================================
// opens the package on the database as a server does, with logins that last an hour
function openOn(database: TestDatabase): World {
    const entityManager: EntityManager = database.entityManager();
    const roleService: RoleService = new RoleService(new AdministratorsRolePolicy());

    return {
        database,
        entityManager,
        roleService,
    };
}

// =====================================================================================================================
// the settings of a provider, without its secret
function providerJson(name: string): OidcProviderJsonType {
    return {
        name,
        label: `Login with ${name}`,
        issuer: `https://${name}.example.test/`,
        clientId: `${name}-client`,
        scopes: ["openid", "profile"],
        authorizeParameters: { prompt: "login" },
        claims: {
            groups: "roles",
            username: "preferred_username",
            name: "name",
            email: "email",
        },
        logout: "standard",
        isInsecureHttpAllowed: false,
    };
}

// =====================================================================================================================
// a user of the server, which the package keeps as any server's
async function savedUser(world: World, username: string, roles: string[]): Promise<UserRecord> {
    const result: UserRecord = await world.entityManager.transactional(
        async (entityManager: EntityManager): Promise<UserRecord> => {
            const result: UserRecord = UserRecord.create(
                entityManager,
                {
                    id: `id-${username}`,
                    issuer: "local",
                    subject: `id-${username}`,
                    username,
                    displayName: username,
                    email: null,
                    isDisabled: false,
                    createdAt: new Date(),
                },
            );

            await RoleRecord.createMissing(entityManager, roles);
            const roleRecords: RoleRecord[] = await RoleRecord.listByNames(entityManager, roles);

            await UserRoleRecord.setUserRoles(entityManager, result, roleRecords);

            return result;
        },
    );

    return result;
}

// =====================================================================================================================
async function mappingsGoWithTheirProvider(database: TestDatabase): Promise<void> {
    console.log("1. a provider that the server removes takes the mappings of its groups with it");

    const worldAgain: World = openOn(database);

    await inTransaction(worldAgain, async (entityManager: EntityManager): Promise<void> => {
        OidcProviderRecord.create(entityManager, providerJson("idp")).keepSecret("s3cret-of-the-provider");
    });
    await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => worldAgain.roleService.create(
            entityManager,
            {
                name: "staff",
                description: "",
            },
        ),
    );
    await worldAgain.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        await ProviderGroupRecord.recordSeen(
            entityManager,
            await providerIdOf(entityManager, "idp"),
            ["employees"],
            new Date(),
        );
    });
    await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => worldAgain.roleService.addMapping(
            entityManager,
            {
                providerName: "idp",
                providerGroup: "employees",
                roleName: "staff",
            },
        ),
    );
    await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => removeProvider(entityManager, "idp"),
    );

    const seenProviderGroupViews: ProviderGroupView[] = await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => worldAgain.roleService.listProviderGroups(entityManager),
    );

    assert.deepEqual(seenProviderGroupViews, []);
    assert.deepEqual(await RoleMappingRecord.listAll(worldAgain.entityManager.fork()), []);
    await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => worldAgain.roleService.remove(entityManager, "staff"),
    );
    console.log("PASS\n");
}

// =====================================================================================================================
async function groupsAndMappingsAreKeptRenamedAndRemoved(database: TestDatabase): Promise<void> {
    console.log("2. roles and mappings are kept and counted, a role made for something is renamed with its people");

    const world: World = openOn(database);

    await inTransaction(world, async (entityManager: EntityManager): Promise<void> => {
        OidcProviderRecord.create(entityManager, providerJson("sso")).keepSecret("s3cret-of-the-provider");
    });
    await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.create(
            entityManager,
            {
                name: "ops",
                description: "the people on call",
            },
        ),
    );
    await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.changeDescription(
            entityManager,
            "ops",
            "  the people who are on call  ",
        ),
    );
    await world.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        await ProviderGroupRecord.recordSeen(
            entityManager,
            await providerIdOf(entityManager, "sso"),
            ["oncall", "everyone"],
            new Date(),
        );
    });
    await world.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        await ProviderGroupRecord.recordSeen(
            entityManager,
            await providerIdOf(entityManager, "sso"),
            ["oncall"],
            new Date(),
        );
    });
    await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.addMapping(
            entityManager,
            {
                providerName: "sso",
                providerGroup: "oncall",
                roleName: "ops",
            },
        ),
    );
    await savedUser(world, "olga", ["ops"]);

    const roles: RoleView[] = await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.list(entityManager),
    );
    const ops: RoleView | undefined = roles.find((role) => role.name === "ops");
    const seenProviderGroupViews: ProviderGroupView[] = await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.listProviderGroups(entityManager),
    );

    assert.equal(ops?.description, "the people who are on call");
    assert.equal(ops?.memberCount, 1);
    assert.deepEqual(ops?.mappedFrom, [{ providerName: "sso", providerGroup: "oncall" }]);
    assert.deepEqual(
        seenProviderGroupViews.map((role) => [role.name, role.mappedTo]),
        [["everyone", []], ["oncall", ["ops"]]],
    );
    assert.deepEqual(
        await RoleMappingRecord.mappedRoleNames(
            world.entityManager.fork(),
            await providerIdOf(world.entityManager.fork(), "sso"),
            ["oncall", "everyone"],
        ),
        ["ops"],
    );

    // a role that a server made for something keeps what it was made for, and keeps its people and mappings when it is
    // renamed
    await world.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        RoleRecord.create(entityManager, "project:shop", "", new Date(), "project", "proj-1");
        const roles: RoleRecord[] = await RoleRecord.listByNames(entityManager, ["ops", "project:shop"]);
        const olga: UserRecord | null = await UserRecord.findById(entityManager, "id-olga");

        assert.ok(olga !== null);
        await UserRoleRecord.setUserRoles(entityManager, olga, roles);
    });
    await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.addMapping(
            entityManager,
            {
                providerName: "sso",
                providerGroup: "everyone",
                roleName: "project:shop",
            },
        ),
    );

    await world.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        const madeRole: RoleRecord | null = await RoleRecord.findByName(entityManager, "project:shop");

        assert.ok(madeRole !== null);
        madeRole.rename("project:online-shop");
    });

    const renamedRoles: RoleRecord[] = await RoleRecord.listGenerated(
        world.entityManager.fork(),
        ["ops", "project:online-shop"],
    );

    assert.deepEqual(renamedRoles.map((role) => [role.name, role.generatedKind, role.generatedSubject]), [
        ["project:online-shop", "project", "proj-1"],
    ]);
    assert.equal(await RoleRecord.findByName(world.entityManager.fork(), "project:shop"), null);
    assert.deepEqual(
        await UserRoleRecord.roleNamesByUser(world.entityManager.fork(), "id-olga"),
        ["ops", "project:online-shop"],
    );
    assert.deepEqual(
        await RoleMappingRecord.mappedRoleNames(
            world.entityManager.fork(),
            await providerIdOf(world.entityManager.fork(), "sso"),
            ["everyone"],
        ),
        ["project:online-shop"],
    );

    // a role that is in use is not removed, and one that is not is
    const removeOps: () => Promise<void> = async () => inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.remove(entityManager, "ops"),
    );

    await assert.rejects(removeOps(), /user\(s\) are in "ops"/);
    await world.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        const olga: UserRecord | null = await UserRecord.findById(entityManager, "id-olga");

        assert.ok(olga !== null);
        await UserRoleRecord.setUserRoles(entityManager, olga, []);
    });
    await assert.rejects(removeOps(), /provider group\(s\) are mapped to "ops"/);
    await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.removeMapping(
            entityManager,
            {
                providerName: "  sso  ",
                providerGroup: "  oncall  ",
                roleName: "  ops  ",
            },
        ),
    );
    await inTransaction(
        world,
        (entityManager: EntityManager) => world.roleService.remove(entityManager, "  ops  "),
    );
    assert.equal(await RoleRecord.findByName(world.entityManager.fork(), "ops"), null);
    console.log("PASS\n");
}

// =====================================================================================================================
async function serviceAccountsAreInTheirRoles(database: TestDatabase): Promise<void> {
    console.log("3. a service account is in the roles that the server puts it in, and so is whoever uses its key");

    const world: World = openOn(database);
    const apiKeyAuthentication: ApiKeyAuthentication = new ApiKeyAuthentication("yd_");
    const recognize: (token: string) => Promise<UserRecord | null> = async (token: string) => inTransaction(
        world,
        (entityManager: EntityManager) => apiKeyAuthentication.authenticate(entityManager, token),
    );

    await world.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        await RoleRecord.createMissing(entityManager, ["deployers"]);
    });

    const account: UserRecord = await inTransaction(
        world,
        (entityManager: EntityManager) => UserRecord.createServiceAccount(
            entityManager,
            {
                username: "ci",
                displayName: "The CI",
            },
        ),
    );

    // the server puts the service account in its roles, as its page does
    await inTransaction(
        world,
        async (entityManager: EntityManager): Promise<void> => {
            const roles: RoleRecord[] = await RoleRecord.listByNamesOrRefuse(entityManager, ["deployers"]);

            await UserRoleRecord.setUserRoles(entityManager, account, roles);
        },
    );
    const administrator: UserRecord = await inTransaction(
        world,
        (entityManager: EntityManager) => testUsersModule.createLocalUser(entityManager, "root"),
    );
    const madeNewApiKey: NewApiKey = await inTransaction(
        world,
        async (entityManager: EntityManager): Promise<NewApiKey> => apiKeyAuthentication.create(
            entityManager,
            administrator,
            account,
            {
                name: "pipeline",
                expiresInDays: 30,
            },
        ),
    );
    const recognizedUser: UserRecord | null = await recognize(madeNewApiKey.token);

    assert.ok(recognizedUser !== null);
    // someone who uses a key has no login session, and is in the roles that they were given
    assert.deepEqual(
        await RoleService.roleNamesOfUser(world.entityManager.fork(), recognizedUser),
        ["deployers"],
    );
    console.log("PASS\n");
}

// the whole run of the package's behaviors is one test until its scenarios are split
// into tests of their own
test("all scenarios", async () => {
    await runScenarios();
});
