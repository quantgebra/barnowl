import { test } from "vitest";
import * as assert from "node:assert/strict";
import type { ExternalIdentity } from "@quantgebra/barnowl-auth/oidc/ExternalIdentity.ts";
import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "@quantgebra/barnowl-auth/AuthError.ts";
import { AuthEventRecord } from "@quantgebra/barnowl-auth/AuthEventRecord.ts";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { LocalAuthentication } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { InviteLink, InviteRequest, LocalLoginOutcome } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import { LocalCredentialRecord } from "@quantgebra/barnowl-auth/local/LocalCredentialRecord.ts";
import { ARGON2_PARAMETERS, PasswordHasher } from "@quantgebra/barnowl-auth/local/PasswordHasher.ts";
import { OidcAuthentication } from "@quantgebra/barnowl-auth/oidc/OidcAuthentication.ts";
import { OidcProviderJsonSchema } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import type { OidcProviderJsonType, OidcProviderSettings } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import { InviteRecord } from "@quantgebra/barnowl-auth/local/InviteRecord.ts";
import { LoginThrottle } from "@quantgebra/barnowl-auth/local/LoginThrottle.ts";
import { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import * as tokenSecretsModule from "@quantgebra/barnowl-auth/TokenSecrets.ts";
import { AuthEntryPoints } from "@quantgebra/barnowl-auth/tests/support/AuthEntryPoints.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";
import * as testUsersModule from "@quantgebra/barnowl-auth/tests/support/TestUsers.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";

const PASSWORD: string = "correct horse battery staple";

// =====================================================================================================================
// what to make an account of: the user name
function inviteFor(username: string): InviteRequest {
    return {
        username,
        displayName: "",
    };
}

// =====================================================================================================================
type Fixture = {
    database: TestDatabase;
    entityManager: EntityManager;
    authService: AuthService;
    entry: AuthEntryPoints;
    // the administrator that the tests act as
    administrator: UserRecord;
};

// =====================================================================================================================
async function createFixture(): Promise<Fixture> {
    const database: TestDatabase = await TestDatabase.open();
    const entityManager: EntityManager = database.entityManager();
    const authService: AuthService = new AuthService(60);
    const entry: AuthEntryPoints = new AuthEntryPoints(
        entityManager,
        authService,
        new LocalAuthentication(authService, new LoginThrottle()),
        new OidcAuthentication(authService),
    );
    const administrator: UserRecord = await entityManager.transactional(
        (inner: EntityManager) => testUsersModule.createLocalUser(inner, "root"),
    );

    return {
        database,
        entityManager,
        authService,
        entry,
        administrator,
    };
}

// =====================================================================================================================
// makes an account through an invitation and returns its first login session
async function makeAccount(fixture: Fixture, username: string): Promise<LoginSessionRecord> {
    const link: InviteLink = await fixture.entry.invite(
        fixture.administrator,
        {
            username,
            displayName: `${username} the user`,
        },
    );
    const result: LoginSessionRecord = await fixture.entry.acceptInvite(
        link.path.split("/invite/")[1] ?? "",
        PASSWORD,
    );

    return result;
}

test("an invitation makes an account with no password until accepted, and then logs in and out", async () => {
    const fixture: Fixture = await createFixture();

    try {
        const link: InviteLink = await fixture.entry.invite(
            fixture.administrator,
            {
                username: "Alice",
                displayName: "Alice A.",
            },
        );
        const token: string = link.path.split("/invite/")[1] ?? "";

        assert.match(link.path, /^\/invite\/[A-Za-z0-9_-]{43}$/);
        assert.deepEqual(await fixture.entry.inviteInfo(token), {
            username: "alice",
            displayName: "Alice A.",
            purpose: "invite",
        });

        await assert.rejects(
            fixture.entry.login("alice", PASSWORD, "10.0.0.1"),
            /user name or the password is not right/,
        );

        const loginSession: LoginSessionRecord = await fixture.entry.acceptInvite(
            token,
            PASSWORD,
            {
                address: "10.0.0.1",
                userAgent: "TestBrowser/1.0",
            },
        );
        const authenticatedUser: UserRecord | null = await fixture.entry.authenticate(loginSession.token);

        assert.equal(authenticatedUser?.username, "alice");
        assert.equal(authenticatedUser?.displayName, "Alice A.");
        assert.equal(authenticatedUser?.issuer, "local");
        assert.equal(loginSession.providerId, "local");
        assert.equal(loginSession.address, "10.0.0.1");
        assert.equal(loginSession.userAgent, "TestBrowser/1.0");
        assert.notEqual(loginSession.id, "");
        assert.notEqual(loginSession.tokenHash, loginSession.token);

        const readBack: LoginSessionRecord | null = await LoginSessionRecord.findByToken(
            fixture.entityManager.fork(),
            loginSession.token,
        );

        assert.equal(readBack?.id, loginSession.id);
        assert.equal(readBack?.tokenHash, loginSession.tokenHash);
        assert.equal(readBack?.token, loginSession.token);
        assert.equal(await fixture.entry.authenticate("not a login"), null);

        const aliceId: string = authenticatedUser?.id ?? "";
        const alice: UserRecord | null = await UserRecord.findById(fixture.entityManager.fork(), aliceId);

        assert.equal(alice?.lastLoginAt?.getTime(), loginSession.createdAt.getTime());
        assert.equal(alice?.providerId, null);
        assert.equal(alice?.providerGroupNames, null);

        assert.equal(await fixture.entry.inviteInfo(token), null);
        await assert.rejects(
            fixture.entry.acceptInvite(token, PASSWORD),
            /used, has expired, or is not right/,
        );

        const loginSessionAgain: LoginSessionRecord = await fixture.entry.login(
            " ALICE ",
            PASSWORD,
            "10.0.0.2",
            "CLI/2.0",
        );

        assert.equal(loginSessionAgain.address, "10.0.0.2");
        assert.equal(loginSessionAgain.userAgent, "CLI/2.0");
        assert.notEqual(await fixture.entry.authenticate(loginSessionAgain.token), null);
        await fixture.entry.logout(loginSessionAgain.token);
        assert.equal(await fixture.entry.authenticate(loginSessionAgain.token), null);

        const mailedInviteLink: InviteLink = await fixture.entry.invite(
            fixture.administrator,
            inviteFor("Frank.Doe+yd@Example.com"),
        );
        const mailedToken: string = mailedInviteLink.path.split("/invite/")[1] ?? "";

        assert.equal((await fixture.entry.inviteInfo(mailedToken))?.username, "frank.doe+yd@example.com");
        await fixture.entry.acceptInvite(mailedToken, PASSWORD);

        const byMail: LoginSessionRecord = await fixture.entry.login("FRANK.DOE+yd@example.com", PASSWORD, "10.0.0.1");

        assert.equal((await fixture.entry.authenticate(byMail.token))?.username, "frank.doe+yd@example.com");
    }
    finally {
        await fixture.database.close();
    }
});

test("invitations are refused for bad names, duplicates, weak passwords, and expired links", async () => {
    const fixture: Fixture = await createFixture();

    try {
        await makeAccount(fixture, "alice");

        const reason: (promise: Promise<unknown>) => Promise<string> = async (promise: Promise<unknown>) => {
            let result: string = "none";

            try {
                await promise;
            }
            catch (error) {
                result = error instanceof AuthError ? error.reason : "other";
            }

            return result;
        };

        assert.equal(await reason(fixture.entry.invite(fixture.administrator, inviteFor("a"))), "invalid_request");
        assert.equal(
            await reason(fixture.entry.invite(fixture.administrator, inviteFor("Bad Name"))),
            "invalid_request",
        );
        assert.equal(await reason(fixture.entry.invite(fixture.administrator, inviteFor("alice"))), "invalid_request");

        const link: InviteLink = await fixture.entry.invite(fixture.administrator, inviteFor("dave"));
        const token: string = link.path.split("/invite/")[1] ?? "";

        assert.equal(await reason(fixture.entry.acceptInvite(token, "short")), "weak_password");
        assert.notEqual(await fixture.entry.inviteInfo(token), null);

        const dave: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            fixture.entityManager.fork(),
            "local",
            "dave",
        );

        await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
            InviteRecord.create(
                entityManager,
                {
                    tokenHash: tokenSecretsModule.hashToken("expired-link"),
                    userId: dave?.id ?? "",
                    purpose: "invite",
                    createdBy: "test",
                    createdAt: new Date("2020-01-01T00:00:00.000Z"),
                    expiresAt: new Date("2020-01-02T00:00:00.000Z"),
                },
            );
        });
        assert.equal(await fixture.entry.inviteInfo("expired-link"), null);
        assert.equal(await reason(fixture.entry.acceptInvite("expired-link", PASSWORD)), "invalid_invite");
    }
    finally {
        await fixture.database.close();
    }
});

test("failed logins commit audit events without rollback and throttled attempts skip DB writes", async () => {
    const fixture: Fixture = await createFixture();

    try {
        await makeAccount(fixture, "erin");
        const erin: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            fixture.entityManager.fork(),
            "local",
            "erin",
        );
        const erinId: string = erin?.id ?? "";

        const firstFailure: LocalLoginOutcome = await fixture.entry.attemptLogin(
            "erin",
            "wrong wrong wrong",
            "10.0.0.2",
        );
        const unknownFailure: LocalLoginOutcome = await fixture.entry.attemptLogin(
            "nobody-by-this-name",
            "wrong wrong wrong",
            "10.0.0.3",
        );

        assert.deepEqual(firstFailure, {
            kind: "failed",
            message: "The user name or the password is not right.",
        });
        assert.deepEqual(unknownFailure, {
            kind: "failed",
            message: "The user name or the password is not right.",
        });

        for (let attempt = 0; attempt < 4; attempt++) {
            await fixture.entry.attemptLogin("erin", "wrong wrong wrong", "10.0.0.2");
        }

        // 5 failed attempts recorded 5 login-failed events plus 1 login-throttled transition event
        const eventsAfterLock: AuthEventRecord[] = await AuthEventRecord.listByUser(
            fixture.entityManager.fork(),
            erinId,
        );
        const failedCount: number = eventsAfterLock.filter((event) => event.kind === "login-failed").length;
        const throttledCount: number = eventsAfterLock.filter((event) => event.kind === "login-throttled").length;

        assert.equal(failedCount, 5);
        assert.equal(throttledCount, 1);

        // subsequent attempts while locked return throttled immediately and do NOT insert additional audit rows
        const whileLockedFirst: LocalLoginOutcome = await fixture.entry.attemptLogin("erin", PASSWORD, "10.0.0.2");
        const whileLockedSecond: LocalLoginOutcome = await fixture.entry.attemptLogin("erin", PASSWORD, "10.0.0.99");
        const eventsAfterBlockedAttempts: AuthEventRecord[] = await AuthEventRecord.listByUser(
            fixture.entityManager.fork(),
            erinId,
        );

        assert.equal(whileLockedFirst.kind, "throttled");
        assert.equal(whileLockedSecond.kind, "throttled");
        assert.equal(eventsAfterBlockedAttempts.length, eventsAfterLock.length);

        await makeAccount(fixture, "frank");
        const frankOutcome: LocalLoginOutcome = await fixture.entry.attemptLogin("frank", PASSWORD, "10.0.0.50");

        assert.equal(frankOutcome.kind, "logged-in");
    }
    finally {
        await fixture.database.close();
    }
});

test("older argon2 hashes are rehashed transparently on successful login", async () => {
    const fixture: Fixture = await createFixture();

    try {
        await makeAccount(fixture, "rehash-user");

        const user: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            fixture.entityManager.fork(),
            "local",
            "rehash-user",
        );

        assert.ok(user !== null);

        const olderHash: string = await PasswordHasher.hash(
            PASSWORD,
            {
                ...ARGON2_PARAMETERS,
                memoryCost: 8_192,
                timeCost: 1,
            },
        );

        await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
            await LocalCredentialRecord.setPassword(entityManager, user, olderHash, new Date());
        });

        assert.equal(PasswordHasher.doesNeedRehash(olderHash), true);

        await fixture.entry.login("rehash-user", PASSWORD, "10.0.0.9");

        const upgradedCredential: LocalCredentialRecord | null = await LocalCredentialRecord.findByUser(
            fixture.entityManager.fork(),
            user.id,
        );

        assert.ok(upgradedCredential !== null);
        assert.notEqual(upgradedCredential.passwordHash, olderHash);
        assert.equal(PasswordHasher.doesNeedRehash(upgradedCredential.passwordHash), false);
    }
    finally {
        await fixture.database.close();
    }
});

test("users can list active sessions, revoke one session by id, or end all other sessions", async () => {
    const fixture: Fixture = await createFixture();

    try {
        const firstSession: LoginSessionRecord = await makeAccount(fixture, "maya");
        const secondSession: LoginSessionRecord = await fixture.entry.login("maya", PASSWORD, "10.0.5.2", "Laptop");
        const thirdSession: LoginSessionRecord = await fixture.entry.login("maya", PASSWORD, "10.0.5.3", "Phone");
        const otherSession: LoginSessionRecord = await makeAccount(fixture, "noah");
        const maya: UserRecord | null = await fixture.entry.authenticate(firstSession.token);

        assert.ok(maya !== null);

        const activeSessions: LoginSessionRecord[] = await fixture.entry.listActiveSessions(maya);

        assert.deepEqual(
            activeSessions.map((session) => session.id),
            [thirdSession.id, secondSession.id, firstSession.id],
        );

        // cannot revoke another user's session id
        await assert.rejects(fixture.entry.endSessionById(maya, otherSession.id), /no such login session/);

        // revoking one specific session leaves the other two intact
        await fixture.entry.endSessionById(maya, secondSession.id);
        assert.equal(await fixture.entry.authenticate(secondSession.token), null);
        assert.notEqual(await fixture.entry.authenticate(firstSession.token), null);
        assert.notEqual(await fixture.entry.authenticate(thirdSession.token), null);

        // ending all other sessions keeps only the current session alive
        await fixture.entry.endOtherSessions(thirdSession);
        assert.equal(await fixture.entry.authenticate(firstSession.token), null);
        assert.notEqual(await fixture.entry.authenticate(thirdSession.token), null);
        assert.equal((await fixture.entry.listActiveSessions(maya)).length, 1);
    }
    finally {
        await fixture.database.close();
    }
});

test("logins end on expiry or disablement, nobody disables themselves, and old events prune cleanly", async () => {
    assert.throws(() => new AuthService(0), /positive finite number/);
    assert.throws(() => new AuthService(-10), /positive finite number/);

    const fixture: Fixture = await createFixture();

    try {
        const loginSession: LoginSessionRecord = await makeAccount(fixture, "gina");
        const gina: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            fixture.entityManager.fork(),
            "local",
            "gina",
        );

        assert.ok(gina !== null);
        await assert.rejects(fixture.entry.disableUser(gina, gina.id), /cannot disable your own account/);

        const oldToken: string = tokenSecretsModule.newToken();

        await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
            LoginSessionRecord.create(
                entityManager,
                {
                    token: oldToken,
                    userId: gina.id,
                    providerId: "local",
                    providerGroupNames: [],
                    csrfToken: "x",
                    createdAt: new Date("2020-01-01T00:00:00.000Z"),
                    expiresAt: new Date("2020-01-01T08:00:00.000Z"),
                },
            );
        });
        assert.equal(await fixture.entry.authenticate(oldToken), null);

        await fixture.entry.disableUser(fixture.administrator, gina.id);
        assert.equal(await fixture.entry.authenticate(loginSession.token), null);
        assert.equal(await LoginSessionRecord.findByToken(fixture.entityManager.fork(), loginSession.token), null);
        await assert.rejects(
            fixture.entry.login("gina", PASSWORD, "10.0.1.1"),
            /user name or the password is not right/,
        );

        await fixture.entry.enableUser(gina.id, fixture.administrator);
        assert.notEqual((await fixture.entry.login("gina", PASSWORD, "10.0.1.1")).token, "");

        const users: UserRecord[] = await fixture.entry.listUsers();

        assert.equal((await fixture.entry.withPasswords([])).size, 0);
        assert.equal((await fixture.entry.withPasswords([gina.id])).has(gina.id), true);
        assert.deepEqual(users.map((user) => user.username), [...users.map((user) => user.username)].sort());

        // old audit events can be pruned by cutoff date while keeping recent events
        await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
            AuthEventRecord.create(
                entityManager,
                {
                    occurredAt: new Date("2020-01-01T00:00:00.000Z"),
                    kind: "login-failed",
                    detail: { username: "ancient" },
                },
            );
            await AuthEventRecord.deleteOlderThan(entityManager, new Date("2021-01-01T00:00:00.000Z"));
        });

        const recentEvents: AuthEventRecord[] = await AuthEventRecord.listRecent(fixture.entityManager.fork());

        assert.equal(recentEvents.some((event) => event.detail.username === "ancient"), false);
        assert.equal(recentEvents.some((event) => event.kind === "account-disabled"), true);
        assert.equal(recentEvents.some((event) => event.kind === "account-enabled"), true);
    }
    finally {
        await fixture.database.close();
    }
});

test("OIDC users are identified by issuer + subject and passwords can be changed and reset", async () => {
    const fixture: Fixture = await createFixture();

    try {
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

        const firstOidcSession: LoginSessionRecord = await fixture.entry.oidcLogin(
            provider,
            identity,
            {
                address: "10.0.9.1",
                userAgent: "SSO-Browser",
            },
        );
        const firstUser: UserRecord | null = await fixture.entry.authenticate(firstOidcSession.token);

        assert.equal(firstUser?.issuer, "https://idp.example.test/");
        assert.equal(firstUser?.providerId, "provider-1");
        assert.equal(firstOidcSession.address, "10.0.9.1");
        assert.deepEqual(firstUser?.providerGroupNames, ["global-deployers"]);

        const secondOidcSession: LoginSessionRecord = await fixture.entry.oidcLogin(
            provider,
            {
                ...identity,
                username: "ivy.renamed",
                displayName: "Ivy Renamed",
                email: "other@example.test",
                groupNames: [],
            },
        );
        const secondUser: UserRecord | null = await fixture.entry.authenticate(secondOidcSession.token);

        assert.equal(secondUser?.id, firstUser?.id);
        assert.deepEqual(secondOidcSession.providerGroupNames, []);

        const ivyId: string = secondUser?.id ?? "";

        await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
            const storedIvy: UserRecord = await UserRecord.findByIdOrRefuse(entityManager, ivyId);

            storedIvy.providerId = null;
            storedIvy.providerGroupNames = null;
        });
        await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
            await AuthService.startUp(entityManager);
        });

        const backfilledIvy: UserRecord | null = await UserRecord.findById(fixture.entityManager.fork(), ivyId);

        assert.equal(backfilledIvy?.providerId, "provider-1");

        await fixture.entry.disableUser(fixture.administrator, ivyId);
        await assert.rejects(fixture.entry.oidcLogin(provider, identity), /account has been disabled/);

        // local password change and reset link
        const firstLocalSession: LoginSessionRecord = await makeAccount(fixture, "jack");
        const secondLocalSession: LoginSessionRecord = await fixture.entry.login("jack", PASSWORD, "10.0.2.1");
        const jack: UserRecord | null = await fixture.entry.authenticate(firstLocalSession.token);

        assert.ok(jack !== null);
        await assert.rejects(
            fixture.entry.changePassword(firstLocalSession, "wrong password here", "a brand new password"),
            /present password is not right/,
        );
        await fixture.entry.changePassword(firstLocalSession, PASSWORD, "a brand new password");
        assert.notEqual(await fixture.entry.authenticate(firstLocalSession.token), null);
        assert.equal(await fixture.entry.authenticate(secondLocalSession.token), null);

        const reset: InviteLink = await fixture.entry.resetLink(fixture.administrator, jack.id);
        const resetToken: string = reset.path.split("/invite/")[1] ?? "";

        assert.equal((await fixture.entry.inviteInfo(resetToken))?.purpose, "reset");
        await fixture.entry.acceptInvite(resetToken, "yet another long password");
        assert.equal(await fixture.entry.authenticate(firstLocalSession.token), null);
    }
    finally {
        await fixture.database.close();
    }
});
