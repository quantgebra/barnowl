import { test } from "vitest";
import * as assert from "node:assert/strict";
import type { EntityManager } from "@mikro-orm/core";
import { ProviderGroupRecord } from "@quantgebra/barnowl-auth/ProviderGroupRecord.ts";
import { ApiKeyAuthentication } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import { ApiKeyRecord } from "@quantgebra/barnowl-auth/apikey/ApiKeyRecord.ts";
import type { NewApiKey } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import { OidcProviderRecord } from "@quantgebra/barnowl-auth/oidc/OidcProviderRecord.ts";
import { PendingLoginRecord } from "@quantgebra/barnowl-auth/oidc/PendingLoginRecord.ts";
import type { OidcProviderJsonType, OidcProviderSettings } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";


// =====================================================================================================================
// the package on one database, as a server opens it
type World = {
    database: TestDatabase;
    entityManager: EntityManager;
};

// =====================================================================================================================
// runs the work in a transaction of its own, as an entry point of a server does
async function inTransaction<T>(world: World, work: (entityManager: EntityManager) => Promise<T>): Promise<T> {
    const result: T = await world.entityManager.transactional(work);

    return result;
}

// =====================================================================================================================
// removes the provider with the name, as the server's page does
async function removeProvider(entityManager: EntityManager, name: string): Promise<void> {
    const provider: OidcProviderRecord | null = await OidcProviderRecord.findByName(entityManager, name);

    if (provider === null) {
        throw new Error(`There is no provider named "${name}".`);
    }

    await provider.delete(entityManager);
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
    const database: TestDatabase = await TestDatabase.open();

    try {
        await settingsAreKeptAndReadBackAsTheyWere(database);
        await pendingLoginsAreStoredConsumedAndExpired(database);
        await apiKeysAreKeptRecognizedAndRevoked(database);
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

    return {
        database,
        entityManager,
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
async function settingsAreKeptAndReadBackAsTheyWere(database: TestDatabase): Promise<void> {
    console.log("1. a provider and its secret are kept, and a server that opens the database again reads them");

    const firstWorld: World = openOn(database);

    await inTransaction(firstWorld, async (entityManager: EntityManager): Promise<void> => {
        OidcProviderRecord.create(entityManager, providerJson("idp")).keepSecret("s3cret-of-the-provider");
    });

    // a server that opens the database again has what was kept
    const worldAgain: World = openOn(database);
    const keptOidcProviderRecord: OidcProviderRecord | null = await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => OidcProviderRecord.findByName(entityManager, "idp"),
    );
    const keptOidcProviderSettings: OidcProviderSettings | undefined = keptOidcProviderRecord?.toSettings();

    assert.deepEqual(keptOidcProviderSettings?.scopes, ["openid", "profile"]);
    assert.equal(keptOidcProviderSettings?.claims.groups, "roles");
    assert.equal(keptOidcProviderSettings?.clientSecret, "s3cret-of-the-provider");

    // a provider that is removed takes the groups that it sent and its pending logins with it
    const providerId: string = await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => providerIdOf(entityManager, "idp"),
    );
    const now: Date = new Date();

    await worldAgain.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        await ProviderGroupRecord.recordSeen(entityManager, providerId, ["employees"], now);
        const providerUser: UserRecord = UserRecord.create(
            entityManager,
            {
                id: "oidc-user-1",
                issuer: "https://idp.example.test/",
                subject: "sub-1",
                username: "alice",
                displayName: "Alice",
                email: null,
                isDisabled: false,
                createdAt: now,
            },
        );

        providerUser.recordLogin(now, providerId, ["employees"]);
        PendingLoginRecord.create(
            entityManager,
            {
                providerId,
                pendingLogin: {
                    state: "removed-provider-state",
                    nonce: "removed-provider-nonce",
                    verifier: "removed-provider-verifier",
                },
                nextPath: "/projects",
                expiresAt: new Date(now.getTime() + 60_000),
            },
        );
    });
    await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => removeProvider(entityManager, "idp"),
    );

    const removedOidcProviderRecord: OidcProviderRecord | null = await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => OidcProviderRecord.findByName(entityManager, "idp"),
    );
    const removedOidcProviderSettings: OidcProviderSettings | undefined = removedOidcProviderRecord?.toSettings();
    const removedPendingLogin: PendingLoginRecord | null = await inTransaction(
        worldAgain,
        (entityManager: EntityManager) => PendingLoginRecord.take(
            entityManager,
            "removed-provider-state",
            providerId,
            now,
        ),
    );
    const clearedUser: UserRecord | null = await UserRecord.findById(worldAgain.entityManager.fork(), "oidc-user-1");

    assert.equal(removedOidcProviderSettings, undefined);
    assert.equal(removedPendingLogin, null);
    assert.deepEqual(await ProviderGroupRecord.listAll(worldAgain.entityManager.fork()), []);
    assert.equal(clearedUser?.providerId, null);
    assert.equal(clearedUser?.providerGroupNames, null);
    console.log("PASS\n");
}

// =====================================================================================================================
async function pendingLoginsAreStoredConsumedAndExpired(database: TestDatabase): Promise<void> {
    console.log("2. a pending OIDC login is stored, expires, and can be consumed only once for its own provider");

    const world: World = openOn(database);
    const now: Date = new Date();

    await inTransaction(world, async (entityManager: EntityManager): Promise<void> => {
        PendingLoginRecord.create(
            entityManager,
            {
                providerId: "provider-1",
                pendingLogin: {
                    state: "stored-state",
                    nonce: "stored-nonce",
                    verifier: "stored-verifier",
                },
                nextPath: "/projects",
                expiresAt: new Date(now.getTime() + 60_000),
            },
        );
        PendingLoginRecord.create(
            entityManager,
            {
                providerId: "provider-1",
                pendingLogin: {
                    state: "expired-state",
                    nonce: "expired-nonce",
                    verifier: "expired-verifier",
                },
                nextPath: "/projects",
                expiresAt: new Date(now.getTime() - 1),
            },
        );
        await PendingLoginRecord.deleteExpired(entityManager, now);
    });

    const taken: PendingLoginRecord | null = await inTransaction(
        world,
        (entityManager: EntityManager) => PendingLoginRecord.take(
            entityManager,
            "stored-state",
            "provider-1",
            now,
        ),
    );

    assert.deepEqual(taken?.toPendingLogin(), {
        state: "stored-state",
        nonce: "stored-nonce",
        verifier: "stored-verifier",
    });
    const replayed: PendingLoginRecord | null = await inTransaction(
        world,
        (entityManager: EntityManager) => PendingLoginRecord.take(entityManager, "stored-state", "provider-1", now),
    );
    const expired: PendingLoginRecord | null = await inTransaction(
        world,
        (entityManager: EntityManager) => PendingLoginRecord.take(entityManager, "expired-state", "provider-1", now),
    );

    assert.equal(taken?.nextPath, "/projects");
    assert.equal(replayed, null);
    assert.equal(expired, null);

    await inTransaction(world, async (entityManager: EntityManager): Promise<void> => {
        PendingLoginRecord.create(
            entityManager,
            {
                providerId: "provider-1",
                pendingLogin: {
                    state: "other-provider-state",
                    nonce: "other-provider-nonce",
                    verifier: "other-provider-verifier",
                },
                nextPath: "/projects",
                expiresAt: new Date(now.getTime() + 60_000),
            },
        );
    });

    const wrongProvider: PendingLoginRecord | null = await inTransaction(
        world,
        (entityManager: EntityManager) => PendingLoginRecord.take(
            entityManager,
            "other-provider-state",
            "provider-2",
            now,
        ),
    );
    const consumedOtherProvider: PendingLoginRecord | null = await inTransaction(
        world,
        (entityManager: EntityManager) => PendingLoginRecord.take(
            entityManager,
            "other-provider-state",
            "provider-1",
            now,
        ),
    );

    assert.equal(wrongProvider, null);
    assert.equal(consumedOtherProvider, null);
    console.log("PASS\n");
}

// =====================================================================================================================
async function apiKeysAreKeptRecognizedAndRevoked(database: TestDatabase): Promise<void> {
    console.log("3. an api key of a service account is kept as a hash, recognizes its account, and stops when revoked");

    const world: World = openOn(database);
    const apiKeyAuthentication: ApiKeyAuthentication = new ApiKeyAuthentication();
    const listAll: () => Promise<ApiKeyRecord[]> = async () => inTransaction(
        world,
        (entityManager: EntityManager) => ApiKeyRecord.listAll(entityManager),
    );
    const recognize: (token: string) => Promise<UserRecord | null> = async (token: string) => inTransaction(
        world,
        (entityManager: EntityManager) => apiKeyAuthentication.authenticate(entityManager, token),
    );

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

    assert.equal(recognizedUser?.username, "ci");
    assert.equal(recognizedUser?.issuer, "service");
    const listedApiKeys: ApiKeyRecord[] = await listAll();

    assert.deepEqual(listedApiKeys.map((key) => [key.name, key.userId]), [["pipeline", account.id]]);
    assert.equal((await listAll())[0]?.lastUsedAt instanceof Date, true);
    assert.equal(await recognize(`${madeNewApiKey.token}x`), null);

    await inTransaction(
        world,
        async (entityManager: EntityManager): Promise<void> => {
            madeNewApiKey.key.delete(entityManager);
        },
    );
    assert.equal(await recognize(madeNewApiKey.token), null);
    assert.deepEqual(await listAll(), []);
    console.log("PASS\n");
}

// the whole run of the package's behaviors is one test until its scenarios are split
// into tests of their own
test("all scenarios", async () => {
    await runScenarios();
});
