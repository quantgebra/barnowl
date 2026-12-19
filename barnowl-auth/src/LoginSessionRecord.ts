import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import * as tokenSecretsModule from "./TokenSecrets.ts";
import { UserRecord } from "./UserRecord.ts";

// =====================================================================================================================
// optional client metadata recorded on a login session so a person can tell their active sessions apart
export type LoginSessionContext = {
    address?: string | null;
    userAgent?: string | null;
};

// =====================================================================================================================
// what a new login is made of: the secret that its cookie carries, which is stored only as a hash, and the rest
export type LoginSessionRecordInput = {
    id?: string;
    token: string;
    userId: string;
    providerId: string;
    providerGroupNames: string[];
    csrfToken: string;
    createdAt: Date;
    expiresAt: Date;
    address?: string | null;
    userAgent?: string | null;
};

// =====================================================================================================================
// the stored record of a login: what the browser's cookie stands for. Only a hash of the secret in the cookie is
// stored, so the database cannot be used to take over a login, and each row has a generated id of its own so a person
// can view and end individual sessions without exposing the token hash. The record keeps the secret itself in memory:
// `create` is given it, and `findByToken` finds the record by it and gives it back to the record.
export class LoginSessionRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // makes a login in the transaction, which inserts it when it commits
    public static create(entityManager: EntityManager, input: LoginSessionRecordInput): LoginSessionRecord {
        const result: LoginSessionRecord = new LoginSessionRecord(input);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the login with the id, null when there is none
    public static async findById(entityManager: EntityManager, id: string): Promise<LoginSessionRecord | null> {
        const result: LoginSessionRecord | null = await entityManager.findOne(LoginSessionRecord, { id });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the login whose cookie carries the secret, with the secret, null when there is none
    public static async findByToken(entityManager: EntityManager, token: string): Promise<LoginSessionRecord | null> {
        const tokenHash: string = tokenSecretsModule.hashToken(token);
        const result: LoginSessionRecord | null = await entityManager.findOne(LoginSessionRecord, { tokenHash });

        result?.restoreToken(token);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the unexpired logins of the user, newest first
    public static async listActiveByUser(
        entityManager: EntityManager,
        userId: string,
        now: Date = new Date(),
    ): Promise<LoginSessionRecord[]> {
        const records: LoginSessionRecord[] = await entityManager.find(
            LoginSessionRecord,
            {
                userId,
                expiresAt: { $gt: now },
            },
        );
        const reversedRecords: LoginSessionRecord[] = [...records].reverse();
        const result: LoginSessionRecord[] = reversedRecords.sort(
            (left, right) => right.createdAt.getTime() - left.createdAt.getTime(),
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // ends the login whose cookie carries the secret
    public static async deleteByToken(entityManager: EntityManager, token: string): Promise<void> {
        const tokenHash: string = tokenSecretsModule.hashToken(token);
        const matchingSessions: LoginSessionRecord[] = await entityManager.find(LoginSessionRecord, { tokenHash });

        entityManager.remove(matchingSessions);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // ends every login of the user, except the one with the hash when there is one to keep
    public static async deleteByUser(
        entityManager: EntityManager,
        userId: string,
        keepTokenHash: string | null,
    ): Promise<void> {
        let loginSessions: LoginSessionRecord[];

        if (keepTokenHash === null) {
            loginSessions = await entityManager.find(LoginSessionRecord, { userId });
        }
        else {
            loginSessions = await entityManager.find(
                LoginSessionRecord,
                {
                    userId,
                    tokenHash: { $ne: keepTokenHash },
                },
            );
        }

        entityManager.remove(loginSessions);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // ends every login that was created through an OIDC provider that is being removed
    public static async deleteByProvider(entityManager: EntityManager, providerId: string): Promise<void> {
        const providerSessions: LoginSessionRecord[] = await entityManager.find(LoginSessionRecord, { providerId });

        entityManager.remove(providerSessions);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the logins that have run out
    public static async deleteExpired(entityManager: EntityManager, now: Date): Promise<void> {
        const expiredSessions: LoginSessionRecord[] = await entityManager.find(
            LoginSessionRecord,
            { expiresAt: { $lt: now } },
        );

        entityManager.remove(expiredSessions);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every login that has not been removed, from newest to oldest (breaking same-millisecond ties by insertion order)
    public static async listNewestFirst(entityManager: EntityManager): Promise<LoginSessionRecord[]> {
        const records: LoginSessionRecord[] = await entityManager.find(LoginSessionRecord, {});
        const reversedRecords: LoginSessionRecord[] = [...records].reverse();
        const result: LoginSessionRecord[] = reversedRecords.sort(
            (left, right) => right.createdAt.getTime() - left.createdAt.getTime(),
        );

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // generated identifier of the login session, safe to display on a session-management page
    public readonly id: string;
    // the hash of the secret in the cookie
    public readonly tokenHash: string;
    // the secret in the cookie, which is never stored: create is given it, and findByToken gives it back to the record
    // that it finds. The logins that are found only to be listed or removed do not have it.
    private _token: string;
    // id of the user who is logged in
    public readonly userId: string;
    // how the user logged in: "local", or the id of the OIDC provider
    public readonly providerId: string;
    // the groups that the provider said the user was in when they logged in; none for an account of this server
    public readonly providerGroupNames: string[];
    // the secret that forms of this login must carry, so that another site cannot make the browser submit them
    public readonly csrfToken: string;
    // when the user logged in
    public readonly createdAt: Date;
    // when the login stops working
    public readonly expiresAt: Date;
    // network address from which the login was created, null when not recorded
    public readonly address: string | null;
    // browser or client user-agent recorded when the login was created, null when not recorded
    public readonly userAgent: string | null;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(input: LoginSessionRecordInput) {
        this.id = input.id ?? crypto.randomUUID();
        this.tokenHash = tokenSecretsModule.hashToken(input.token);
        this._token = input.token;
        this.userId = input.userId;
        this.providerId = input.providerId;
        this.providerGroupNames = [...input.providerGroupNames];
        this.csrfToken = input.csrfToken;
        this.createdAt = input.createdAt;
        this.expiresAt = input.expiresAt;
        this.address = input.address ?? null;
        this.userAgent = input.userAgent ?? null;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the secret that the cookie of the login carries
    public get token(): string {
        return this._token;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user that this login belongs to, null when that user no longer exists
    public async getUser(entityManager: EntityManager): Promise<UserRecord | null> {
        const result: UserRecord | null = await UserRecord.findById(entityManager, this.userId);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // ends this login session in the caller's transaction
    public delete(entityManager: EntityManager): void {
        entityManager.remove(this);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // gives the record that was read from the database the secret that it was found by, which is not stored; a secret
    // whose hash is not the record's is refused, so that a record never carries a secret that is not its own
    private restoreToken(token: string): void {
        const tokenHash: string = tokenSecretsModule.hashToken(token);

        if (tokenHash !== this.tokenHash) {
            throw new Error("The token is not the one whose hash the login keeps.");
        }

        this._token = token;
    }
}

// =====================================================================================================================
// how logins are stored: one row for each login that has not ended, without the secret of its cookie
export const LoginSessionRecordSchema: EntitySchema<LoginSessionRecord> =
    new EntitySchema<LoginSessionRecord>({
        class: LoginSessionRecord,
        tableName: "app_login_session",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            tokenHash: {
                type: "string",
                unique: true,
            },
            token: {
                type: "string",
                persist: false,
                getter: true,
            },
            userId: {
                type: "string",
                index: true,
            },
            providerId: {
                type: "string",
                fieldName: "provider",
            },
            providerGroupNames: {
                type: "json",
                fieldName: "groups",
            },
            csrfToken: { type: "string" },
            createdAt: { type: "Date" },
            expiresAt: {
                type: "Date",
                index: true,
            },
            address: {
                type: "string",
                nullable: true,
            },
            userAgent: {
                type: "string",
                nullable: true,
            },
        },
    });
