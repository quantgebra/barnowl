import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import { AuthEventRecord } from "../AuthEventRecord.ts";
import type { UserRecord } from "../UserRecord.ts";

// =====================================================================================================================
// what a new key is made of
export type ApiKeyRecordInput = {
    id: string;
    tokenHash: string;
    prefix: string;
    name: string;
    userId: string;
    createdBy: string;
    createdAt: Date;
    expiresAt: Date | null;
    isReadOnly?: boolean;
};

// =====================================================================================================================
// the stored record of an api key: the secret that a script or CI sends instead of logging in, which stands for the
// user that it was made for. Only a hash of the secret is stored, so the database cannot be used to act as the user.
export class ApiKeyRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // makes a key in the transaction, which inserts it when it commits
    public static create(entityManager: EntityManager, input: ApiKeyRecordInput): ApiKeyRecord {
        const result: ApiKeyRecord = new ApiKeyRecord(input);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the key with the id, null when there is none
    public static async findById(entityManager: EntityManager, id: string): Promise<ApiKeyRecord | null> {
        const result: ApiKeyRecord | null = await entityManager.findOne(ApiKeyRecord, { id });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the key with the hash of the secret, null when there is none
    public static async findByTokenHash(entityManager: EntityManager, tokenHash: string): Promise<ApiKeyRecord | null> {
        const result: ApiKeyRecord | null = await entityManager.findOne(ApiKeyRecord, { tokenHash });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the keys that act as the user, newest first
    public static async listByUser(entityManager: EntityManager, userId: string): Promise<ApiKeyRecord[]> {
        const result: ApiKeyRecord[] = await entityManager.find(
            ApiKeyRecord,
            { userId },
            { orderBy: { createdAt: "desc" } },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every key, newest first
    public static async listAll(entityManager: EntityManager): Promise<ApiKeyRecord[]> {
        const result: ApiKeyRecord[] = await entityManager.find(ApiKeyRecord, {}, { orderBy: { createdAt: "desc" } });

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // identifier of the key, which is what the pages revoke it by; the secret is never in it
    public readonly id: string;
    // the hash of the secret
    public readonly tokenHash: string;
    // the first characters of the secret, which are all that is shown of it after it was made
    public readonly prefix: string;
    // what the key is for, which the person who made it chose, such as "ci-main"
    public readonly name: string;
    // id of the user that the key acts as
    public readonly userId: string;
    // id of the user who made the key
    public readonly createdBy: string;
    // when the key was made
    public readonly createdAt: Date;
    // when the key stops working, null for a key that does not
    public readonly expiresAt: Date | null;
    // when the key was last used, to within a few minutes, null before the first time
    public lastUsedAt: Date | null;
    // whether the key is capped to read-only (view) access regardless of the user's higher roles
    public readonly isReadOnly: boolean;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(input: ApiKeyRecordInput) {
        this.id = input.id;
        this.tokenHash = input.tokenHash;
        this.prefix = input.prefix;
        this.name = input.name;
        this.userId = input.userId;
        this.createdBy = input.createdBy;
        this.createdAt = input.createdAt;
        this.expiresAt = input.expiresAt;
        this.lastUsedAt = null;
        this.isReadOnly = input.isReadOnly === true;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether the key has run out at the given time
    public isExpired(now: Date): boolean {
        const result: boolean = this.expiresAt !== null && this.expiresAt.getTime() <= now.getTime();

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // stores when the key was last used
    public markUsed(at: Date): void {
        this.lastUsedAt = at;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // removes the key, which revokes it for good, and records the revocation in the caller's transaction
    public delete(entityManager: EntityManager, actingUser: UserRecord | null = null): void {
        entityManager.remove(this);
        AuthEventRecord.create(
            entityManager,
            {
                kind: "key-revoked",
                userId: this.userId,
                actingUserId: actingUser?.id ?? null,
                detail: {
                    keyId: this.id,
                    keyName: this.name,
                    keyPrefix: this.prefix,
                },
            },
        );
    }
}

// =====================================================================================================================
// how api keys are stored: one row for each key that has not been revoked
export const ApiKeyRecordSchema: EntitySchema<ApiKeyRecord> =
    new EntitySchema<ApiKeyRecord>({
        class: ApiKeyRecord,
        tableName: "app_api_key",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            tokenHash: {
                type: "string",
                unique: true,
            },
            prefix: { type: "string" },
            name: { type: "string" },
            userId: {
                type: "string",
                index: true,
            },
            createdBy: { type: "string" },
            createdAt: { type: "Date" },
            expiresAt: {
                type: "Date",
                nullable: true,
            },
            lastUsedAt: {
                type: "Date",
                nullable: true,
            },
            isReadOnly: {
                type: "boolean",
                default: false,
            },
        },
    });
