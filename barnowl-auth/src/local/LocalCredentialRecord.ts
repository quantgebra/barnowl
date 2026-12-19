import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import type { UserRecord } from "../UserRecord.ts";

// =====================================================================================================================
// the stored password of an account of this server: the hash of it, and when it was last set. It is kept apart from the
// user, since only accounts of this server have a password and nothing else needs to know that there is one.
export class LocalCredentialRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // creates a stored password record in the caller's transaction
    public static create(
        entityManager: EntityManager,
        userId: string,
        passwordHash: string,
        changedAt: Date,
    ): LocalCredentialRecord {
        const result: LocalCredentialRecord = new LocalCredentialRecord(userId, passwordHash, changedAt);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // sets the password of the user, replacing the one it had
    public static async setPassword(
        entityManager: EntityManager,
        user: UserRecord,
        passwordHash: string,
        changedAt: Date,
    ): Promise<LocalCredentialRecord> {
        let result: LocalCredentialRecord | null = await LocalCredentialRecord.findByUser(entityManager, user.id);

        if (result === null) {
            result = LocalCredentialRecord.create(entityManager, user.id, passwordHash, changedAt);
        }
        else {
            result.passwordHash = passwordHash;
            result.changedAt = changedAt;
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the password of the user, null when the user has none yet
    public static async findByUser(
        entityManager: EntityManager,
        userId: string,
    ): Promise<LocalCredentialRecord | null> {
        const result: LocalCredentialRecord | null = await entityManager.findOne(LocalCredentialRecord, { userId });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the ids among the given ones of the users who have a password
    public static async userIdsWithPassword(entityManager: EntityManager, userIds: string[]): Promise<Set<string>> {
        let records: LocalCredentialRecord[] = [];
        const uniqueUserIds: string[] = [...new Set(userIds)];

        if (uniqueUserIds.length > 0) {
            records = await entityManager.find(
                LocalCredentialRecord,
                { userId: { $in: uniqueUserIds } },
            );
        }

        const result: Set<string> = new Set(records.map((record) => record.userId));

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // id of the user whose password it is
    public readonly userId: string;
    // the hash of the password, which the password cannot be worked out from
    public passwordHash: string;
    // when the password was last set
    public changedAt: Date;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(userId: string, passwordHash: string, changedAt: Date) {
        this.userId = userId;
        this.passwordHash = passwordHash;
        this.changedAt = changedAt;
    }
}

// =====================================================================================================================
// how the password of an account of this server is stored: one row for each account that has one
export const LocalCredentialRecordSchema: EntitySchema<LocalCredentialRecord> =
    new EntitySchema<LocalCredentialRecord>({
        class: LocalCredentialRecord,
        tableName: "local_credential",
        properties: {
            userId: {
                type: "string",
                primary: true,
            },
            passwordHash: { type: "text" },
            changedAt: { type: "Date" },
        },
    });
