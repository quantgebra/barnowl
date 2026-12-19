import { test } from "vitest";
import * as assert from "node:assert/strict";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { EntityManager } from "@mikro-orm/core";
import { MikroORM as SqliteMikroORM } from "@mikro-orm/sqlite";
import * as authSchemasModule from "@quantgebra/barnowl-auth/AuthSchemas.ts";
import { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import { AuthMigrationRecord } from "@quantgebra/barnowl-auth/migrations/AuthMigrationRecord.ts";
import type { AuthMigrationConnection } from "@quantgebra/barnowl-auth/migrations/AuthMigration.ts";
import { AuthMigrations } from "@quantgebra/barnowl-auth/migrations/AuthMigrations.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";

test(
    "AuthMigrations upgrades pre-0.1.0 app_login_session tables once, records applied migrations, and preserves data",
    upgradesLegacyLoginSessionTableOnceAndPreservesData,
);
test(
    "AuthMigrations refuses unsafe PostgreSQL schema identifiers",
    refusesUnsafePostgresSchemaIdentifier,
);

// =====================================================================================================================
async function upgradesLegacyLoginSessionTableOnceAndPreservesData(): Promise<void> {
    const tempDirectory: string = await fs.mkdtemp(path.join(os.tmpdir(), "barnowl-auth-migrations-"));
    const sqlitePath: string = path.join(tempDirectory, "auth.sqlite");

    try {
        const seedDatabase: DatabaseSync = new DatabaseSync(sqlitePath);

        seedDatabase.exec(`
            CREATE TABLE app_user (
                id TEXT NOT NULL PRIMARY KEY,
                issuer TEXT NOT NULL,
                subject TEXT NOT NULL,
                username TEXT NOT NULL,
                display_name TEXT NOT NULL,
                email TEXT NULL,
                is_disabled INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME NOT NULL,
                last_login_at DATETIME NULL,
                provider TEXT NULL,
                groups TEXT NULL
            );
            INSERT INTO app_user (id, issuer, subject, username, display_name, is_disabled, created_at)
            VALUES ('u-1', 'local', 'u-1', 'admin', 'Administrator', 0, '2026-12-15T00:00:00.000Z');

            CREATE TABLE app_login_session (
                token_hash TEXT NOT NULL PRIMARY KEY,
                user_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                groups TEXT NOT NULL,
                csrf_token TEXT NOT NULL,
                created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL
            );
            INSERT INTO app_login_session (token_hash, user_id, provider, groups, csrf_token, created_at, expires_at)
            VALUES ('legacy-hash', 'u-1', 'local', '[]', 'csrf-1', '2026-12-18T00:00:00.000Z', '2026-12-19T00:00:00.000Z');

            CREATE TABLE app_login_session__temp_alter (
                id TEXT NOT NULL PRIMARY KEY
            );
        `);
        seedDatabase.close();

        const firstOrm: SqliteMikroORM = await SqliteMikroORM.init({
            dbName: sqlitePath,
            entities: authSchemasModule.AUTH_SCHEMAS,
        });

        try {
            const firstApplied: string[] = await AuthMigrations.run(firstOrm.em.getConnection(), "sqlite");

            assert.deepEqual(firstApplied, ["0001-recreate-login-session-with-id"]);
            await firstOrm.schema.update({ safe: true });

            const preservedUser: UserRecord | null = await firstOrm.em.transactional(
                (entityManager: EntityManager) => UserRecord.findById(entityManager, "u-1"),
            );
            const recordedMigrations: AuthMigrationRecord[] = await firstOrm.em.transactional(
                (entityManager: EntityManager) => AuthMigrationRecord.listAll(entityManager),
            );

            assert.equal(preservedUser?.username, "admin");
            assert.equal(recordedMigrations.length, 1);
            assert.equal(recordedMigrations[0]?.id, "0001-recreate-login-session-with-id");

            await firstOrm.em.transactional(async (entityManager: EntityManager): Promise<void> => {
                LoginSessionRecord.create(
                    entityManager,
                    {
                        token: "fresh-session-secret",
                        userId: "u-1",
                        providerId: "local",
                        providerGroupNames: [],
                        csrfToken: "fresh-csrf",
                        createdAt: new Date("2026-12-18T12:00:00.000Z"),
                        expiresAt: new Date("2026-12-18T20:00:00.000Z"),
                    },
                );
            });
        }
        finally {
            await firstOrm.close();
        }

        // a subsequent boot sees the recorded migration, executes zero migrations, and keeps the new session row
        const secondOrm: SqliteMikroORM = await SqliteMikroORM.init({
            dbName: sqlitePath,
            entities: authSchemasModule.AUTH_SCHEMAS,
        });

        try {
            const secondApplied: string[] = await AuthMigrations.run(secondOrm.em.getConnection(), "sqlite");

            assert.deepEqual(secondApplied, []);
            await secondOrm.schema.update();

            const sessions: LoginSessionRecord[] = await secondOrm.em.transactional(
                (entityManager: EntityManager) => LoginSessionRecord.listNewestFirst(entityManager),
            );

            assert.equal(sessions.length, 1);
            assert.equal(sessions[0]?.userId, "u-1");
        }
        finally {
            await secondOrm.close();
        }
    }
    finally {
        await fs.rm(
            tempDirectory,
            {
                recursive: true,
                force: true,
            },
        );
    }
}

// =====================================================================================================================
async function refusesUnsafePostgresSchemaIdentifier(): Promise<void> {
    const noopConnection: AuthMigrationConnection = {
        execute: async (_query: string): Promise<unknown> => [],
    };

    await assert.rejects(
        AuthMigrations.run(noopConnection, "postgresql", "public\"; DROP SCHEMA public;--"),
        /Unsafe PostgreSQL schema identifier/,
    );
}
