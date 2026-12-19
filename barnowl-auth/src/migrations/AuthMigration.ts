// =====================================================================================================================
// the SQL dialect spoken by the host server's MikroORM database connection
export type AuthMigrationDialect = "sqlite" | "postgresql";

// =====================================================================================================================
// minimal structural database connection required to run BarnOwl authentication schema migrations across MikroORM
// SQLite (@mikro-orm/sqlite and @mikro-orm/sql NodeSqliteDialect) and PostgreSQL (@mikro-orm/postgresql) drivers
export interface AuthMigrationConnection {

    // -----------------------------------------------------------------------------------------------------------------
    // executes a raw SQL statement against the underlying database connection
    execute(query: string): Promise<unknown>;
}

// =====================================================================================================================
// dialect and schema context passed to each migration step
export type AuthMigrationContext = {
    connection: AuthMigrationConnection;
    dialect: AuthMigrationDialect;
    targetSchema: string | null;
};

// =====================================================================================================================
// one idempotent pre-schema-update migration owned by @quantgebra/barnowl-auth
export interface AuthMigration {

    // stable, ordered identifier recorded in app_auth_migration once applied (for example "0001-...")
    readonly id: string;

    // -----------------------------------------------------------------------------------------------------------------
    // applies the schema transition prior to MikroORM's schema.update
    up(context: AuthMigrationContext): Promise<void>;
}
