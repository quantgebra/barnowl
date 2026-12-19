import type { EntityManager, EntitySchema, MikroORM } from "@mikro-orm/core";
import { MikroORM as PostgreSqlMikroORM } from "@mikro-orm/postgresql";
import { MikroORM as SqliteMikroORM } from "@mikro-orm/sqlite";
import * as authSchemasModule from "@quantgebra/barnowl-auth/AuthSchemas.ts";
import { AuthMigrations } from "@quantgebra/barnowl-auth/migrations/AuthMigrations.ts";

// =====================================================================================================================
// the Postgres database to test against, when one is named, as PackRat's tests name theirs; never a database that
// holds anything worth keeping, since every test starts it again from an empty schema
const TEST_DATABASE_URL: string | null = process.env.TEST_DATABASE_URL?.trim() || null;

// =====================================================================================================================
// a database with the tables of this package, and those of a package that builds on it when its tests ask for them, as
// a server that uses the package would have them beside its own: SQLite in memory, or the Postgres database that
// TEST_DATABASE_URL names, so that the same tests show that the package works on both
export class TestDatabase {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // a database with empty tables: those of this package, and the other schemas that are given
    public static async open(otherSchemas: EntitySchema[] = []): Promise<TestDatabase> {
        let orm: MikroORM;
        const schemas: EntitySchema[] = [
            ...authSchemasModule.AUTH_SCHEMAS,
            ...otherSchemas,
        ];

        if (TEST_DATABASE_URL === null) {
            const sqlite: SqliteMikroORM = await SqliteMikroORM.init({
                dbName: ":memory:",
                entities: schemas,
            });

            await AuthMigrations.run(sqlite.em.getConnection(), "sqlite");
            await sqlite.schema.update();
            orm = sqlite;
        }
        else {
            const postgres: PostgreSqlMikroORM = await PostgreSqlMikroORM.init({
                clientUrl: TEST_DATABASE_URL,
                entities: schemas,
            });

            await postgres.em.getConnection().execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
            await AuthMigrations.run(postgres.em.getConnection(), "postgresql");
            await postgres.schema.update();
            orm = postgres;
        }

        return new TestDatabase(orm);
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the ORM instance, which owns the connection
    private readonly orm: MikroORM;

    // -----------------------------------------------------------------------------------------------------------------
    private constructor(orm: MikroORM) {
        this.orm = orm;
    }

    // -----------------------------------------------------------------------------------------------------------------
    public entityManager(): EntityManager {
        return this.orm.em;
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async close(): Promise<void> {
        await this.orm.close();
    }
}
