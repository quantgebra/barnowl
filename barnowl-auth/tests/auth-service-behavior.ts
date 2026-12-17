import { test } from "vitest";
import * as assert from "node:assert/strict";
import type { ExternalIdentity } from "@quantgebra/barnowl-auth/oidc/ExternalIdentity.ts";
import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "@quantgebra/barnowl-auth/AuthError.ts";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { LocalAuthentication } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { InviteLink, InviteRequest } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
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
async function runScenarios(): Promise<void> {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const entityManager: EntityManager = database.entityManager();

        // logins last an hour
        const authService: AuthService = new AuthService(60);
        const fixture: Fixture = {
            database,
            entityManager,
            authService,
            entry: new AuthEntryPoints(
                entityManager,
                authService,
                new LocalAuthentication(authService, new LoginThrottle()),
                new OidcAuthentication(authService),
            ),
            administrator: await entityManager.transactional(
                (inner: EntityManager) => testUsersModule.createLocalUser(inner, "root"),
            ),
        };

        await invitationMakesAnAccountThatLogsIn(fixture);
        await invitationsAreRefusedForBadRequestsAndUsedUp(fixture);
        await wrongPasswordsAllSayTheSameAndAreThrottled(fixture);
        await loginsEndAndAccountsCanBeDisabled(fixture);
        await administratorsListAccountsAndNobodyDisablesTheirOwn(fixture);
        await peopleFromAProviderAreKnownByIssuerAndSubject(fixture);
        await passwordsCanBeChangedAndReset(fixture);
    }
    finally {
        await database.close();
    }

    console.log("All auth service scenarios passed.");
}

// =====================================================================================================================
// makes an account through an invitation and returns the token of its first login
async function makeAccount(fixture: Fixture, username: string): Promise<LoginSessionRecord> {
    const link: InviteLink = await fixture.entry.invite(
        fixture.administrator,
        {
            username,
            displayName: `${username} the user`,
        },
    );

    return fixture.entry.acceptInvite(link.path.split("/invite/")[1] ?? "", PASSWORD);
}

// =====================================================================================================================
async function invitationMakesAnAccountThatLogsIn(fixture: Fixture): Promise<void> {
    console.log("1. an invitation makes an account with no password until the person chooses one, and then it logs in");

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

    // the account cannot be logged in to before the person has chosen a password
    await assert.rejects(
        fixture.entry.login("alice", PASSWORD, "10.0.0.1"),
        /user name or the password is not right/,
    );

    const loginSession: LoginSessionRecord = await fixture.entry.acceptInvite(token, PASSWORD);
    const authenticatedUser: UserRecord | null = await fixture.entry.authenticate(loginSession.token);

    assert.equal(authenticatedUser?.username, "alice");
    assert.equal(authenticatedUser?.displayName, "Alice A.");
    assert.equal(authenticatedUser?.issuer, "local");
    assert.equal(loginSession.providerId, "local");
    assert.notEqual(loginSession.tokenHash, loginSession.token);

    // the database keeps only the hash of the secret, and a login that is found by its secret has it again
    const readBack: LoginSessionRecord | null = await LoginSessionRecord.findByToken(
        fixture.entityManager.fork(),
        loginSession.token,
    );

    assert.equal(readBack?.tokenHash, loginSession.tokenHash);
    assert.equal(readBack?.token, loginSession.token);
    assert.equal(await fixture.entry.authenticate("not a login"), null);

    // the login is noted on the user, which the transaction that made the login stored with it
    const aliceId: string = authenticatedUser?.id ?? "";
    const alice: UserRecord | null = await UserRecord.findById(fixture.entityManager.fork(), aliceId);

    assert.equal(alice?.lastLoginAt?.getTime(), loginSession.createdAt.getTime());
    assert.equal(alice?.providerId, null);
    assert.equal(alice?.providerGroupNames, null);

    // the same link cannot be used again
    assert.equal(await fixture.entry.inviteInfo(token), null);
    await assert.rejects(
        fixture.entry.acceptInvite(token, PASSWORD),
        /used, has expired, or is not right/,
    );

    // the account logs in with its password now, and the login ends with logging out
    const loginSessionAgain: LoginSessionRecord = await fixture.entry.login(" ALICE ", PASSWORD, "10.0.0.1");

    assert.notEqual(await fixture.entry.authenticate(loginSessionAgain.token), null);
    await fixture.entry.logout(loginSessionAgain.token);
    assert.equal(await fixture.entry.authenticate(loginSessionAgain.token), null);

    // an email address is a user name too, kept in lower case, and logs in however it is written
    const mailedInviteLink: InviteLink = await fixture.entry.invite(
        fixture.administrator,
        inviteFor("Frank.Doe+yd@Example.com"),
    );
    const mailedToken: string = mailedInviteLink.path.split("/invite/")[1] ?? "";

    assert.equal((await fixture.entry.inviteInfo(mailedToken))?.username, "frank.doe+yd@example.com");
    await fixture.entry.acceptInvite(mailedToken, PASSWORD);

    const byMail: LoginSessionRecord = await fixture.entry.login("FRANK.DOE+yd@example.com", PASSWORD, "10.0.0.1");

    assert.equal((await fixture.entry.authenticate(byMail.token))?.username, "frank.doe+yd@example.com");
    console.log("PASS\n");
}

// =====================================================================================================================
async function invitationsAreRefusedForBadRequestsAndUsedUp(fixture: Fixture): Promise<void> {
    console.log("2. invitations are refused for bad names, doubles, weak passwords and old links");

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
    assert.equal(await reason(fixture.entry.invite(fixture.administrator, inviteFor("Bad Name"))), "invalid_request");
    assert.equal(await reason(fixture.entry.invite(fixture.administrator, inviteFor("alice"))), "invalid_request");

    // a password that is too weak is refused, and the link stays usable for a better one
    const link: InviteLink = await fixture.entry.invite(fixture.administrator, inviteFor("dave"));
    const token: string = link.path.split("/invite/")[1] ?? "";

    assert.equal(await reason(fixture.entry.acceptInvite(token, "short")), "weak_password");
    assert.notEqual(await fixture.entry.inviteInfo(token), null);

    // a link that has run out is refused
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
    console.log("PASS\n");
}

// =====================================================================================================================
async function wrongPasswordsAllSayTheSameAndAreThrottled(fixture: Fixture): Promise<void> {
    console.log("3. every wrong login says the same, and after five wrong passwords the name is locked");

    await makeAccount(fixture, "erin");

    const message: (username: string, password: string, address: string) => Promise<string> =
        async (username: string, password: string, address: string) => {
            let result: string = "logged in";

            try {
                await fixture.entry.login(username, password, address);
            }
            catch (error) {
                result = error instanceof Error ? error.message : "other";
            }

            return result;
        };

    assert.equal(await message("erin", "wrong wrong wrong", "10.0.0.2"), "The user name or the password is not right.");
    assert.equal(
        await message("nobody-by-this-name", "wrong wrong wrong", "10.0.0.3"),
        "The user name or the password is not right.",
    );

    for (let attempt = 0; attempt < 3; attempt++) {
        await message("erin", "wrong wrong wrong", "10.0.0.2");
    }

    // the fifth failure locks the name: even the right password is refused for a while, from anywhere
    await message("erin", "wrong wrong wrong", "10.0.0.2");
    assert.match(await message("erin", PASSWORD, "10.0.0.2"), /Too many attempts\. Try again in 15 minute/);
    assert.match(await message("erin", PASSWORD, "10.0.0.99"), /Too many attempts/);

    // another account is not affected
    await makeAccount(fixture, "frank");
    assert.equal(await message("frank", PASSWORD, "10.0.0.50"), "logged in");
    console.log("PASS\n");
}

// =====================================================================================================================
async function loginsEndAndAccountsCanBeDisabled(fixture: Fixture): Promise<void> {
    console.log("4. a login ends when it expires or its account is disabled, and a disabled account cannot log in");

    const loginSession: LoginSessionRecord = await makeAccount(fixture, "gina");
    const gina: UserRecord | null = await UserRecord.findByIssuerAndUsername(
        fixture.entityManager.fork(),
        "local",
        "gina",
    );
    const user: { id: string } = { id: gina?.id ?? "" };

    // a login whose time has run out is no login
    const oldToken: string = tokenSecretsModule.newToken();

    await fixture.entityManager.transactional(async (entityManager: EntityManager): Promise<void> => {
        LoginSessionRecord.create(
            entityManager,
            {
                token: oldToken,
                userId: user.id,
                providerId: "local",
                providerGroupNames: [],
                csrfToken: "x",
                createdAt: new Date("2020-01-01T00:00:00.000Z"),
                expiresAt: new Date("2020-01-01T08:00:00.000Z"),
            },
        );
    });
    assert.equal(await fixture.entry.authenticate(oldToken), null);

    await fixture.entry.disableUser(fixture.administrator, user.id);
    assert.equal(await fixture.entry.authenticate(loginSession.token), null);
    assert.equal(await LoginSessionRecord.findByToken(fixture.entityManager.fork(), loginSession.token), null);
    await assert.rejects(
        fixture.entry.login("gina", PASSWORD, "10.0.1.1"),
        /user name or the password is not right/,
    );

    await fixture.entry.enableUser(user.id);
    assert.notEqual((await fixture.entry.login("gina", PASSWORD, "10.0.1.1")).token, "");
    console.log("PASS\n");
}

// =====================================================================================================================
async function administratorsListAccountsAndNobodyDisablesTheirOwn(fixture: Fixture): Promise<void> {
    console.log("5. the accounts are listed with whether they have a password, and nobody can disable their own");

    const loginSession: LoginSessionRecord = await makeAccount(fixture, "hank");
    const hank: UserRecord | null = await fixture.entry.authenticate(loginSession.token);

    assert.ok(hank !== null);

    await assert.rejects(fixture.entry.disableUser(hank, hank.id), /cannot disable your own account/);

    const users: UserRecord[] = await fixture.entry.listUsers();
    const listedUser: UserRecord | undefined = users.find((user) => user.username === "hank");

    assert.equal((await fixture.entry.withPasswords([listedUser?.id ?? ""])).has(listedUser?.id ?? ""), true);
    assert.equal(listedUser?.isDisabled, false);
    assert.deepEqual(users.map((user) => user.username), [...users.map((user) => user.username)].sort());
    console.log("PASS\n");
}

// =====================================================================================================================
async function peopleFromAProviderAreKnownByIssuerAndSubject(fixture: Fixture): Promise<void> {
    console.log("6. a person from a provider is known by issuer and subject, with name and groups taken at each login");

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

    const firstLoginSession: LoginSessionRecord = await fixture.entry.oidcLogin(provider, identity);
    const firstUser: UserRecord | null = (await fixture.entry.authenticate(firstLoginSession.token));

    assert.equal(firstUser?.issuer, "https://idp.example.test/");
    assert.equal(firstUser?.providerId, "provider-1");
    assert.deepEqual(firstUser?.providerGroupNames, ["global-deployers"]);
    assert.deepEqual(firstLoginSession.providerGroupNames, ["global-deployers"]);

    // the same person later, renamed, with other groups and another email, is the same user, with the new groups only
    const secondLoginSession: LoginSessionRecord = await fixture.entry.oidcLogin(provider, {
        ...identity,
        username: "ivy.renamed",
        displayName: "Ivy Renamed",
        email: "other@example.test",
        groupNames: ["global-viewers"],
    });
    const secondUser: UserRecord | null = (await fixture.entry.authenticate(secondLoginSession.token));

    assert.equal(secondUser?.id, firstUser?.id);
    assert.equal(secondUser?.displayName, "Ivy Renamed");
    assert.deepEqual(secondLoginSession.providerGroupNames, ["global-viewers"]);

    // what the provider said is stored on the user, with the time of the login
    const ivyId: string = secondUser?.id ?? "";
    const ivy: UserRecord | null = await UserRecord.findById(fixture.entityManager.fork(), ivyId);

    assert.equal(ivy?.username, "ivy.renamed");
    assert.equal(ivy?.email, "other@example.test");
    assert.equal(ivy?.lastLoginAt?.getTime(), secondLoginSession.createdAt.getTime());
    assert.equal(ivy?.providerId, "provider-1");
    assert.deepEqual(ivy?.providerGroupNames, ["global-viewers"]);

    // an existing provider user from before provider groups were kept on the user is filled in at startup from their
    // newest login session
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
    assert.deepEqual(backfilledIvy?.providerGroupNames, ["global-viewers"]);

    // the same subject from another issuer, or the same email under another subject, is another person
    const stranger: LoginSessionRecord = await fixture.entry.oidcLogin(
        provider,
        {
            ...identity,
            issuer: "https://other.example.test/",
        },
    );
    const sameEmail: LoginSessionRecord = await fixture.entry.oidcLogin(
        provider,
        {
            ...identity,
            subject: "sub-2",
        },
    );

    assert.notEqual((await fixture.entry.authenticate(stranger.token))?.id, firstUser?.id);
    assert.notEqual((await fixture.entry.authenticate(sameEmail.token))?.id, firstUser?.id);

    // a disabled person cannot log in
    await fixture.entry.disableUser(fixture.administrator, firstUser?.id ?? "");
    await assert.rejects(fixture.entry.oidcLogin(provider, identity), /account has been disabled/);
    console.log("PASS\n");
}

// =====================================================================================================================
async function passwordsCanBeChangedAndReset(fixture: Fixture): Promise<void> {
    console.log("7. a password is changed with the present one, ending other logins, and reset with a link");

    const firstLoginSession: LoginSessionRecord = await makeAccount(fixture, "jack");
    const secondLoginSession: LoginSessionRecord = await fixture.entry.login("jack", PASSWORD, "10.0.2.1");
    const jack: UserRecord | null = (await fixture.entry.authenticate(firstLoginSession.token));

    assert.ok(jack !== null);

    await assert.rejects(
        fixture.entry.changePassword(firstLoginSession, "wrong password here", "a brand new password"),
        /present password is not right/,
    );
    await assert.rejects(
        fixture.entry.changePassword(firstLoginSession, PASSWORD, "short"),
        /at least 12 characters/,
    );
    await fixture.entry.changePassword(firstLoginSession, PASSWORD, "a brand new password");

    // the login that changed it goes on and the other one ends; only the new password works
    assert.notEqual(await fixture.entry.authenticate(firstLoginSession.token), null);
    assert.equal(await fixture.entry.authenticate(secondLoginSession.token), null);
    await assert.rejects(fixture.entry.login("jack", PASSWORD, "10.0.2.1"), /not right/);
    assert.notEqual((await fixture.entry.login("jack", "a brand new password", "10.0.2.1")).token, "");

    const reset: InviteLink = await fixture.entry.resetLink(fixture.administrator, jack.id);
    const token: string = reset.path.split("/invite/")[1] ?? "";

    assert.equal((await fixture.entry.inviteInfo(token))?.purpose, "reset");
    await fixture.entry.acceptInvite(token, "yet another long password");
    assert.equal(await fixture.entry.authenticate(firstLoginSession.token), null);
    const thirdLoginSession: LoginSessionRecord = await fixture.entry.login(
        "jack",
        "yet another long password",
        "10.0.2.2",
    );

    assert.notEqual(thirdLoginSession.token, "");
    console.log("PASS\n");
}

// the whole run of the package's behaviors is one test until its scenarios are split
// into tests of their own
test("all scenarios", async () => {
    await runScenarios();
});
