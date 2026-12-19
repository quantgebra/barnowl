import * as crypto from "node:crypto";
import type { EntityManager, EntityName } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import { AuthError } from "./AuthError.ts";
import { AuthEventRecord } from "./AuthEventRecord.ts";

// =====================================================================================================================
// a user name of an account of this server or of a service account: lower case letters, digits and . _ - + @, which is
// enough for an email address, starting with a letter or a digit
const USER_NAME_REGEXP: RegExp = /^[a-z0-9][a-z0-9._+@-]{1,253}$/;

// =====================================================================================================================
// what a new user is made of
export type UserRecordInput = {
    id: string;
    issuer: string;
    subject: string;
    username: string;
    displayName: string;
    email: string | null;
    isDisabled: boolean;
    createdAt: Date;
};

// =====================================================================================================================
// what to make of a new service account: the user name and the name shown
export type ServiceAccountInput = {
    username: string;
    displayName: string;
};

// =====================================================================================================================
// the stored record of a person who uses the server. A person is known by who vouches for them and what that one
// calls them (issuer and subject), never by their email address. Accounts of this server have the issuer "local" and
// their own id as the subject (their password is kept by the local login, not here); people who log in through a
// provider have the provider's issuer and subject.
export class UserRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // the issuer of accounts of this server
    public static readonly LOCAL_ISSUER: string = "local";
    // the issuer of service accounts, which are for programs and have no password
    public static readonly SERVICE_ISSUER: string = "service";

    // -----------------------------------------------------------------------------------------------------------------
    // the user name that a person entered, trimmed and in lower case, as an account is known by it; a name that is not
    // one is an error that says what one is
    public static sanitizeUserName(username: string): string {
        const result: string = username.trim().toLowerCase();

        if (!USER_NAME_REGEXP.test(result)) {
            throw new AuthError(
                "invalid_request",
                "A user name is 2 to 254 characters, such as an email address: lower case letters, digits and "
                + ". _ - + @ only, starting with a letter or a digit.",
            );
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes a user in the transaction, which inserts it when it commits
    public static create(entityManager: EntityManager, input: UserRecordInput): UserRecord {
        const result: UserRecord = new UserRecord(input);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes a service account: a user for a program, which has no password and cannot log in, only be reached with its
    // credentials. It is in no role: the server puts it in the ones it is meant for.
    public static async createServiceAccount(
        entityManager: EntityManager,
        input: ServiceAccountInput,
        actingUser: UserRecord | null = null,
    ): Promise<UserRecord> {
        const username: string = UserRecord.sanitizeUserName(input.username);
        const existingUser: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            entityManager,
            UserRecord.SERVICE_ISSUER,
            username,
        );

        if (existingUser !== null) {
            throw new AuthError("conflict", `There is already a service account named "${username}".`);
        }

        const id: string = crypto.randomUUID();
        const now: Date = new Date();
        const result: UserRecord = UserRecord.create(
            entityManager,
            {
                id,
                issuer: UserRecord.SERVICE_ISSUER,
                subject: id,
                username,
                displayName: input.displayName.trim() || username,
                email: null,
                isDisabled: false,
                createdAt: now,
            },
        );

        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: now,
                kind: "service-account-created",
                userId: result.id,
                actingUserId: actingUser?.id ?? null,
                detail: { username },
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user with the id, null when there is none
    public static async findById(entityManager: EntityManager, id: string): Promise<UserRecord | null> {
        const result: UserRecord | null = await entityManager.findOne(UserRecord, { id });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user with the id, for an entry point that was handed the id: an id that no user has is refused with an error
    // that the person can read
    public static async findByIdOrRefuse(entityManager: EntityManager, id: string): Promise<UserRecord> {
        const result: UserRecord | null = await UserRecord.findById(entityManager, id);

        if (result === null) {
            throw new AuthError("invalid_request", "There is no such user.");
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user that an issuer vouches for under a subject, null when there is none
    public static async findByIssuerAndSubject(
        entityManager: EntityManager,
        issuer: string,
        subject: string,
    ): Promise<UserRecord | null> {
        const result: UserRecord | null = await entityManager.findOne(
            UserRecord,
            {
                issuer,
                subject,
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the users with the ids, by id, read in one query; an id that no user has is left out
    public static async listByIds(entityManager: EntityManager, ids: string[]): Promise<Map<string, UserRecord>> {
        let records: UserRecord[] = [];
        const uniqueIds: string[] = [...new Set(ids)];

        if (uniqueIds.length > 0) {
            records = await entityManager.find(UserRecord, { id: { $in: uniqueIds } });
        }

        const result: Map<string, UserRecord> = new Map(records.map((record) => [record.id, record]));

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every user, sorted by user name
    public static async listAll(entityManager: EntityManager): Promise<UserRecord[]> {
        const result: UserRecord[] = await entityManager.find(UserRecord, {}, { orderBy: { username: "asc" } });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // how many users there are
    public static async count(entityManager: EntityManager): Promise<number> {
        const result: number = await entityManager.count(UserRecord, {});

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // how many users that an issuer vouches for are not disabled
    public static async countActiveByIssuer(entityManager: EntityManager, issuer: string): Promise<number> {
        const result: number = await entityManager.count(
            UserRecord,
            {
                issuer,
                isDisabled: false,
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user that an issuer knows by the user name, null when there is none; user names are compared in lower case
    public static async findByIssuerAndUsername(
        entityManager: EntityManager,
        issuer: string,
        username: string,
    ): Promise<UserRecord | null> {
        const result: UserRecord | null = await entityManager.findOne(
            UserRecord,
            {
                issuer,
                username: username.toLowerCase(),
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every user from an OIDC provider whose provider id has not been recorded on the user yet
    public static async listProviderUsersWithoutGroups(entityManager: EntityManager): Promise<UserRecord[]> {
        const result: UserRecord[] = await entityManager.find(
            UserRecord,
            {
                providerId: null,
                issuer: { $nin: [UserRecord.LOCAL_ISSUER, UserRecord.SERVICE_ISSUER] },
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the provider and the groups that it sent on every user who last logged in through it
    public static async clearProvider(entityManager: EntityManager, providerId: string): Promise<void> {
        const users: UserRecord[] = await entityManager.find(UserRecord, { providerId });

        for (const user of users) {
            user.clearProviderGroups();
        }
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // identifier of the user, which never changes and is what records of who did something refer to
    public readonly id: string;
    // who vouches for the user: "local", "service", or the issuer of an OIDC provider
    public readonly issuer: string;
    // what the issuer calls the user, which does not change
    public readonly subject: string;
    // the name the user logs in with, which is lower case for accounts of this server
    public username: string;
    // the name shown for the user
    public displayName: string;
    // the email address that the issuer gave, null when it gave none; never used to tell users apart
    public email: string | null;
    // whether the user may not log in
    public isDisabled: boolean;
    // when the user was first recorded
    public readonly createdAt: Date;
    // when the user last logged in, null before the first time
    public lastLoginAt: Date | null;
    // the id of the OIDC provider that the user last logged in through, null when there is no provider login
    public providerId: string | null;
    // the groups that the provider said the user was in when they last logged in, null when there is no provider login
    public providerGroupNames: string[] | null;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(input: UserRecordInput) {
        this.id = input.id;
        this.issuer = input.issuer;
        this.subject = input.subject;
        this.username = input.username;
        this.displayName = input.displayName;
        this.email = input.email;
        this.isDisabled = input.isDisabled;
        this.createdAt = input.createdAt;
        this.lastLoginAt = null;
        this.providerId = null;
        this.providerGroupNames = null;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // notes that the user logged in now, keeping the provider and the groups that it sent for a provider login
    public recordLogin(at: Date, providerId: string, providerGroupNames: string[]): void {
        this.lastLoginAt = at;

        if (providerId === UserRecord.LOCAL_ISSUER) {
            this.clearProviderGroups();
        }
        else {
            this.recordProviderGroups(providerId, providerGroupNames);
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // keeps the provider and the groups that it sent on the user
    public recordProviderGroups(providerId: string, providerGroupNames: string[]): void {
        this.providerId = providerId;
        this.providerGroupNames = [...providerGroupNames];
    }

    // -----------------------------------------------------------------------------------------------------------------
    // stops the user from logging in and ends all their logins. Administrators cannot disable themselves, so that there
    // is always one who can undo it.
    public async disable(entityManager: EntityManager, actingUser: UserRecord): Promise<void> {
        if (this.id === actingUser.id) {
            throw new AuthError("invalid_request", "You cannot disable your own account.");
        }

        this.isDisabled = true;

        // the registered entity keeps this record and LoginSessionRecord from importing each other in a cycle
        const loginSessionClass: EntityName<{ userId: string }> = entityManager
            .getMetadata()
            .getByClassName("LoginSessionRecord")
            .class;
        const activeSessions: Array<{ userId: string }> = await entityManager.find(
            loginSessionClass,
            { userId: this.id },
        );

        entityManager.remove(activeSessions);
        AuthEventRecord.create(
            entityManager,
            {
                kind: "account-disabled",
                userId: this.id,
                actingUserId: actingUser.id,
                detail: { username: this.username },
            },
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // lets the user log in again, after they were disabled, recording the change in the caller's transaction
    public enable(entityManager: EntityManager, actingUser: UserRecord | null = null): void {
        this.isDisabled = false;
        AuthEventRecord.create(
            entityManager,
            {
                kind: "account-enabled",
                userId: this.id,
                actingUserId: actingUser?.id ?? null,
                detail: { username: this.username },
            },
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the provider and the groups that it sent on the user
    private clearProviderGroups(): void {
        this.providerId = null;
        this.providerGroupNames = null;
    }
}

// =====================================================================================================================
// how a user is stored: one row for each person, told apart by who vouches for them and what that one calls them
export const UserRecordSchema: EntitySchema<UserRecord> =
    new EntitySchema<UserRecord>({
        class: UserRecord,
        tableName: "app_user",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            issuer: { type: "string" },
            subject: { type: "string" },
            username: { type: "string" },
            displayName: { type: "string" },
            email: {
                type: "string",
                nullable: true,
            },
            isDisabled: {
                type: "boolean",
                default: false,
            },
            createdAt: { type: "Date" },
            lastLoginAt: {
                type: "Date",
                nullable: true,
            },
            providerId: {
                type: "string",
                fieldName: "provider",
                nullable: true,
            },
            providerGroupNames: {
                type: "json",
                fieldName: "groups",
                nullable: true,
            },
        },
        uniques: [{ properties: ["issuer", "subject"] }],
        indexes: [{ properties: ["issuer", "username"] }],
    });
