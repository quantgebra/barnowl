import type { AuthMigration, AuthMigrationContext } from "./AuthMigration.ts";

// =====================================================================================================================
// one column metadata row returned by SQLite's PRAGMA table_info(...)
type SqliteColumnRow = {
    name?: unknown;
};

// =====================================================================================================================
// one column metadata row returned by PostgreSQL's information_schema.columns
type PostgresColumnRow = {
    column_name?: unknown;
};

// =====================================================================================================================
// BarnOwl 0.1.0 changed app_login_session's primary key from token_hash to a generated UUID id. When upgrading a
// pre-0.1.0 database that already has app_login_session without an id column (and possibly a leftover __temp_alter
// table from an interrupted SQLite rebuild), drop that ephemeral browser-session table so MikroORM's schema.update
// recreates it cleanly with the new primary key.
class RecreateLoginSessionWithIdMigration implements AuthMigration {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // stable identifier stored in app_auth_migration once executed
    public readonly id: string = "0001-recreate-login-session-with-id";

    // -----------------------------------------------------------------------------------------------------------------
    public async up(context: AuthMigrationContext): Promise<void> {
        if (context.dialect === "sqlite") {
            await this.upSqlite(context);
        }
        else {
            await this.upPostgres(context);
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // drops a pre-0.1.0 SQLite app_login_session table lacking id (plus any leftover __temp_alter table)
    private async upSqlite(context: AuthMigrationContext): Promise<void> {
        await context.connection.execute("DROP TABLE IF EXISTS \"app_login_session__temp_alter\"");

        const rawColumns: unknown = await context.connection.execute("PRAGMA table_info('app_login_session')");
        let columns: SqliteColumnRow[] = [];

        if (Array.isArray(rawColumns)) {
            columns = rawColumns as SqliteColumnRow[];
        }

        const hasLegacyTable: boolean = columns.length > 0;
        const hasIdColumn: boolean = columns.some((column: SqliteColumnRow) => column.name === "id");

        if (hasLegacyTable && !hasIdColumn) {
            await context.connection.execute("DROP TABLE IF EXISTS \"app_login_session\"");
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // drops a pre-0.1.0 PostgreSQL app_login_session table lacking id in the active or target schema
    private async upPostgres(context: AuthMigrationContext): Promise<void> {
        const schemaPredicate: string = context.targetSchema !== null
            ? `table_schema = '${context.targetSchema}'`
            : "table_schema = current_schema()";
        const rawColumns: unknown = await context.connection.execute(
            `SELECT column_name FROM information_schema.columns WHERE ${schemaPredicate} `
            + "AND table_name = 'app_login_session'",
        );
        let columns: PostgresColumnRow[] = [];

        if (Array.isArray(rawColumns)) {
            columns = rawColumns as PostgresColumnRow[];
        }

        const hasLegacyTable: boolean = columns.length > 0;
        const hasIdColumn: boolean = columns.some((column: PostgresColumnRow) => column.column_name === "id");

        if (hasLegacyTable && !hasIdColumn) {
            const qualifiedTable: string = context.targetSchema !== null
                ? `"${context.targetSchema}"."app_login_session"`
                : "\"app_login_session\"";
            await context.connection.execute(`DROP TABLE IF EXISTS ${qualifiedTable}`);
        }
    }
}

export const M0001_RECREATE_LOGIN_SESSION_WITH_ID: AuthMigration = new RecreateLoginSessionWithIdMigration();
