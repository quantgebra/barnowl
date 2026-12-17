import * as vitest from "vitest/config";

// =====================================================================================================================
// the behavior tests of every package in the workspace; Postgres runs sequentially when TEST_DATABASE_URL is set
export default vitest.defineConfig({
    test: {
        include: ["*/tests/**/*-behavior.ts"],
        fileParallelism: process.env.TEST_DATABASE_URL === undefined,
        testTimeout: 120_000,
        hookTimeout: 120_000,
    },
});
