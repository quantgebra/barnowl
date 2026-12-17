import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import * as tokenSecretsModule from "./TokenSecrets.ts";
import { UserRecord } from "./UserRecord.ts";

// =====================================================================================================================
// what a new login is made of: the secret that its cookie carries, which is stored only as a hash, and the rest
export type LoginSessionRecordInput = {
    token: string;
    userId: string;
    providerId: string;
    providerGroupNames: string[];
    csrfToken: string;
    createdAt: Date;
    expiresAt: Date;
};

// =====================================================================================================================
// the stored record of a login: what the browser's cookie stands for. Only a hash of the secret in the cookie is
// stored, so the database cannot be used to take over a login. The record keeps the secret itself in memory: `create`
// is given it, and `findByToken` finds the record by it and gives it back to the record.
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
    // the login whose cookie carries the secret, with the secret, null when there is none
    public static async findByToken(entityManager: EntityManager, token: string): Promise<LoginSessionRecord | null> {
        const tokenHash: string = tokenSecretsModule.hashToken(token);
        const result: LoginSessionRecord | null = await entityManager.findOne(LoginSessionRecord, { tokenHash });

        result?.restoreToken(token);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // ends the login whose cookie carries the secret
    public static async deleteByToken(entityManager: EntityManager, token: string): Promise<void> {
        const tokenHash: string = tokenSecretsModule.hashToken(token);

        entityManager.remove(await entityManager.find(LoginSessionRecord, { tokenHash }));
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
    // forgets the logins that have run out
    public static async deleteExpired(entityManager: EntityManager, now: Date): Promise<void> {
        entityManager.remove(await entityManager.find(LoginSessionRecord, { expiresAt: { $lt: now } }));
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every login that has not been removed, from newest to oldest (breaking same-millisecond ties by insertion order)
    public static async listNewestFirst(entityManager: EntityManager): Promise<LoginSessionRecord[]> {
        const records: LoginSessionRecord[] = await entityManager.find(LoginSessionRecord, {});
        const result: LoginSessionRecord[] = [...records]
            .reverse()
            .sort((left, right) => right.createdAt.getTime() - left.createdAt.getTime());

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the hash of the secret in the cookie
    public readonly tokenHash: string;
    // the secret in the cookie, which is never stored: create is given it, and findByToken gives it back to the record
    // that it finds. The logins that are found only to be removed do not have it.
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

    // -----------------------------------------------------------------------------------------------------------------
    constructor(input: LoginSessionRecordInput) {
        this.tokenHash = tokenSecretsModule.hashToken(input.token);
        this._token = input.token;
        this.userId = input.userId;
        this.providerId = input.providerId;
        this.providerGroupNames = input.providerGroupNames;
        this.csrfToken = input.csrfToken;
        this.createdAt = input.createdAt;
        this.expiresAt = input.expiresAt;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the secret that the cookie of the login carries
    public get token(): string {
        return this._token;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user that this login belongs to, null when that user no longer exists
    public async getUser(entityManager: EntityManager): Promise<UserRecord | null> {
        return UserRecord.findById(entityManager, this.userId);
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
            tokenHash: {
                type: "string",
                primary: true,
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
            expiresAt: { type: "Date" },
        },
    });
