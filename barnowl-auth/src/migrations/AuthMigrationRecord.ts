import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";

// =====================================================================================================================
// records that one BarnOwl authentication schema migration has already run on this database. Keeping its EntitySchema in
// AUTH_SCHEMAS ensures MikroORM recognizes app_auth_migration and never drops it during schema.update.
export class AuthMigrationRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // lists every recorded migration row in the caller's transaction
    public static async listAll(entityManager: EntityManager): Promise<AuthMigrationRecord[]> {
        const result: AuthMigrationRecord[] = await entityManager.find(AuthMigrationRecord, {});

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // unique migration identifier, such as "0001-recreate-login-session-with-id"
    public readonly id: string;
    // ISO-8601 UTC timestamp when the migration completed
    public readonly appliedAt: string;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(id: string, appliedAt: string) {
        this.id = id;
        this.appliedAt = appliedAt;
    }
}

// =====================================================================================================================
// how applied BarnOwl authentication migrations are stored
export const AuthMigrationRecordSchema: EntitySchema<AuthMigrationRecord> =
    new EntitySchema<AuthMigrationRecord>({
        class: AuthMigrationRecord,
        tableName: "app_auth_migration",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            appliedAt: {
                type: "text",
                fieldName: "applied_at",
            },
        },
    });
