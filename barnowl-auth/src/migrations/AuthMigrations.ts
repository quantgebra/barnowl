import type {
    AuthMigration,
    AuthMigrationConnection,
    AuthMigrationContext,
    AuthMigrationDialect,
} from "./AuthMigration.ts";
import * as m0001Module from "./m0001RecreateLoginSessionWithId.ts";

const SAFE_SCHEMA_NAME_REGEXP: RegExp = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SAFE_MIGRATION_ID_REGEXP: RegExp = /^[0-9]{4}-[a-z0-9-]+$/;

// =====================================================================================================================
// one migration id row read from app_auth_migration
type MigrationIdRow = {
    id?: unknown;
};

// =====================================================================================================================
// runs ordered BarnOwl authentication schema transitions once per database before MikroORM's schema.update executes,
// tracking applied migration ids in app_auth_migration so consuming servers (such as YardDog and PackRat) do not
// duplicate BarnOwl table-upgrade SQL
export class AuthMigrations {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // ordered registry of BarnOwl authentication migrations
    public static readonly ALL: readonly AuthMigration[] = [
        m0001Module.M0001_RECREATE_LOGIN_SESSION_WITH_ID,
    ];

    // -----------------------------------------------------------------------------------------------------------------
    // ensures app_auth_migration exists and runs every migration not yet recorded on this database
    public static async run(
        connection: AuthMigrationConnection,
        dialect: AuthMigrationDialect,
        targetSchema: string | null = null,
    ): Promise<string[]> {
        const result: string[] = [];

        if (targetSchema !== null && !SAFE_SCHEMA_NAME_REGEXP.test(targetSchema)) {
            throw new Error(`Unsafe PostgreSQL schema identifier: "${targetSchema}".`);
        }

        const tableReference: string = AuthMigrations.migrationTableReference(dialect, targetSchema);
        await AuthMigrations.ensureMigrationTable(connection, dialect, tableReference);

        const appliedIds: Set<string> = await AuthMigrations.readAppliedIds(connection, tableReference);
        const context: AuthMigrationContext = {
            connection,
            dialect,
            targetSchema,
        };

        for (const migration of AuthMigrations.ALL) {
            if (!SAFE_MIGRATION_ID_REGEXP.test(migration.id)) {
                throw new Error(`Invalid BarnOwl migration identifier: "${migration.id}".`);
            }

            if (!appliedIds.has(migration.id)) {
                await migration.up(context);
                const appliedAt: string = new Date().toISOString();
                await connection.execute(
                    `INSERT INTO ${tableReference} ("id", "applied_at") VALUES ('${migration.id}', '${appliedAt}')`,
                );
                result.push(migration.id);
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // returns the quoted app_auth_migration table reference for the active dialect and optional PostgreSQL schema
    private static migrationTableReference(dialect: AuthMigrationDialect, targetSchema: string | null): string {
        let result: string = "\"app_auth_migration\"";

        if (dialect === "postgresql" && targetSchema !== null) {
            result = `"${targetSchema}"."app_auth_migration"`;
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // creates app_auth_migration with column types matching AuthMigrationRecordSchema when not yet present
    private static async ensureMigrationTable(
        connection: AuthMigrationConnection,
        dialect: AuthMigrationDialect,
        tableReference: string,
    ): Promise<void> {
        const idColumnType: string = dialect === "postgresql" ? "varchar(255)" : "text";
        await connection.execute(
            `CREATE TABLE IF NOT EXISTS ${tableReference} (`
            + `"id" ${idColumnType} NOT NULL PRIMARY KEY, `
            + "\"applied_at\" text NOT NULL"
            + ")",
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // loads the set of migration ids already recorded in app_auth_migration
    private static async readAppliedIds(
        connection: AuthMigrationConnection,
        tableReference: string,
    ): Promise<Set<string>> {
        const result: Set<string> = new Set<string>();
        const rawRows: unknown = await connection.execute(`SELECT "id" FROM ${tableReference}`);

        if (Array.isArray(rawRows)) {
            for (const row of rawRows as MigrationIdRow[]) {
                if (typeof row.id === "string") {
                    result.add(row.id);
                }
            }
        }

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
}
