import { test } from "vitest";
import * as assert from "node:assert/strict";
import type { EntityManager } from "@mikro-orm/core";
import { AuthEventRecord } from "@quantgebra/barnowl-auth/AuthEventRecord.ts";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import { ProviderGroupRecord } from "@quantgebra/barnowl-auth/ProviderGroupRecord.ts";
import { ApiKeyAuthentication } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import { ApiKeyRecord } from "@quantgebra/barnowl-auth/apikey/ApiKeyRecord.ts";
import type { NewApiKey } from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import { OidcProviderRecord } from "@quantgebra/barnowl-auth/oidc/OidcProviderRecord.ts";
import { OidcProviders } from "@quantgebra/barnowl-auth/oidc/OidcProviders.ts";
import { OidcSettings } from "@quantgebra/barnowl-auth/oidc/OidcSettings.ts";
import { PendingLoginRecord } from "@quantgebra/barnowl-auth/oidc/PendingLoginRecord.ts";
import type {
    OidcProviderJsonType,
    OidcProviderOption,
    OidcProviderSettings,
} from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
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
// opens the package on the database as a server does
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

test("a provider, its secret, and its sessions are cleaned up when removed", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const firstWorld: World = openOn(database);
        const authService: AuthService = new AuthService(60);
        const providers: OidcProviders = new OidcProviders();
        const oidcSettings: OidcSettings = new OidcSettings(providers);

        await assert.rejects(
            inTransaction(
                firstWorld,
                (entityManager: EntityManager) => oidcSettings.addProvider(entityManager, providerJson("idp"), "   "),
            ),
            /Enter the client secret/,
        );
        await inTransaction(firstWorld, async (entityManager: EntityManager): Promise<void> => {
            await oidcSettings.addProvider(entityManager, providerJson("idp"), "s3cret-of-the-provider");
        });
        await assert.rejects(
            inTransaction(
                firstWorld,
                (entityManager: EntityManager) => oidcSettings.addProvider(entityManager, providerJson("idp"), "other"),
            ),
            /already a provider named "idp"/,
        );

        const options: OidcProviderOption[] = await inTransaction(
            firstWorld,
            (entityManager: EntityManager) => OidcProviderRecord.listOptions(entityManager),
        );

        assert.equal(options.length, 1);
        assert.equal(options[0]?.name, "idp");
        assert.equal(options[0]?.label, "Login with idp");
        assert.equal("clientSecret" in (options[0] ?? {}), false);

        const worldAgain: World = openOn(database);
        const keptOidcProviderRecord: OidcProviderRecord | null = await inTransaction(
            worldAgain,
            (entityManager: EntityManager) => OidcProviderRecord.findByName(entityManager, "idp"),
        );
        const keptOidcProviderSettings: OidcProviderSettings | undefined = keptOidcProviderRecord?.toSettings();

        assert.deepEqual(keptOidcProviderSettings?.scopes, ["openid", "profile"]);
        assert.equal(keptOidcProviderSettings?.claims.groups, "roles");
        assert.equal(keptOidcProviderSettings?.clientSecret, "s3cret-of-the-provider");

        const providerId: string = await inTransaction(
            worldAgain,
            (entityManager: EntityManager) => providerIdOf(entityManager, "idp"),
        );
        const now: Date = new Date();
        let providerSessionToken: string = "";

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
            const providerSession: LoginSessionRecord = await authService.createLoginSession(
                entityManager,
                providerUser,
                providerId,
                ["employees"],
            );

            providerSessionToken = providerSession.token;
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

        assert.notEqual(
            await authService.getLoginSessionForToken(worldAgain.entityManager.fork(), providerSessionToken),
            null,
        );

        await inTransaction(
            worldAgain,
            (entityManager: EntityManager) => removeProvider(entityManager, "idp"),
        );

        const removedOidcProviderRecord: OidcProviderRecord | null = await inTransaction(
            worldAgain,
            (entityManager: EntityManager) => OidcProviderRecord.findByName(entityManager, "idp"),
        );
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

        assert.equal(removedOidcProviderRecord, null);
        assert.equal(removedPendingLogin, null);
        assert.deepEqual(await ProviderGroupRecord.listAll(worldAgain.entityManager.fork()), []);
        assert.equal(
            await authService.getLoginSessionForToken(worldAgain.entityManager.fork(), providerSessionToken),
            null,
        );
        assert.equal(clearedUser?.providerId, null);
        assert.equal(clearedUser?.providerGroupNames, null);
    }
    finally {
        await database.close();
    }
});

test("pending OIDC logins are stored, expire, and can be consumed only once for their own provider", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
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
            (entityManager: EntityManager) => PendingLoginRecord.take(
                entityManager,
                "expired-state",
                "provider-1",
                now,
            ),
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
    }
    finally {
        await database.close();
    }
});

test("api keys use the configured product prefix, recognize accounts, record events, and revoke cleanly", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
        assert.throws(() => new ApiKeyAuthentication(""), /Invalid API key prefix/);
        assert.throws(() => new ApiKeyAuthentication("BAD"), /Invalid API key prefix/);

        const world: World = openOn(database);
        const packratKeys: ApiKeyAuthentication = new ApiKeyAuthentication("pr_");
        const yarddogKeys: ApiKeyAuthentication = new ApiKeyAuthentication("yd_");
        const listAll: () => Promise<ApiKeyRecord[]> = async () => inTransaction(
            world,
            (entityManager: EntityManager) => ApiKeyRecord.listAll(entityManager),
        );
        const recognizePackrat: (token: string) => Promise<UserRecord | null> = async (token: string) => inTransaction(
            world,
            (entityManager: EntityManager) => packratKeys.authenticate(entityManager, token),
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
            async (entityManager: EntityManager): Promise<NewApiKey> => packratKeys.create(
                entityManager,
                administrator,
                account,
                {
                    name: "pipeline",
                    expiresInDays: 30,
                    isReadOnly: true,
                },
            ),
        );

        assert.equal(madeNewApiKey.token.startsWith("pr_"), true);
        assert.equal(madeNewApiKey.key.isReadOnly, true);

        // an instance configured with another product's prefix does not accept this token
        assert.equal(
            await inTransaction(
                world,
                (entityManager: EntityManager) => yarddogKeys.authenticate(entityManager, madeNewApiKey.token),
            ),
            null,
        );

        const recognizedUser: UserRecord | null = await recognizePackrat(madeNewApiKey.token);

        assert.equal(recognizedUser?.username, "ci");
        assert.equal(recognizedUser?.issuer, "service");

        const listedApiKeys: ApiKeyRecord[] = await listAll();

        assert.deepEqual(listedApiKeys.map((key) => [key.name, key.userId]), [["pipeline", account.id]]);
        assert.equal((await listAll())[0]?.lastUsedAt instanceof Date, true);
        assert.equal(await recognizePackrat(`${madeNewApiKey.token}x`), null);

        await inTransaction(
            world,
            async (entityManager: EntityManager): Promise<void> => {
                const storedKey: ApiKeyRecord | null = await ApiKeyRecord.findById(
                    entityManager,
                    madeNewApiKey.key.id,
                );

                storedKey?.delete(entityManager, administrator);
            },
        );
        assert.equal(await recognizePackrat(madeNewApiKey.token), null);
        assert.deepEqual(await listAll(), []);

        const events: AuthEventRecord[] = await AuthEventRecord.listRecent(world.entityManager.fork());
        const eventKinds: string[] = events.map((event) => event.kind);

        assert.equal(eventKinds.includes("service-account-created"), true);
        assert.equal(eventKinds.includes("key-created"), true);
        assert.equal(eventKinds.includes("key-revoked"), true);
    }
    finally {
        await database.close();
    }
});
