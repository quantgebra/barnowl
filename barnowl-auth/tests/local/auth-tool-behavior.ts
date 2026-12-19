import { test } from "vitest";
import * as assert from "node:assert/strict";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { AuthTool } from "@quantgebra/barnowl-auth/local/AuthTool.ts";
import type { OpenedAuth, ToolOutput } from "@quantgebra/barnowl-auth/local/AuthTool.ts";
import { LocalAuthentication } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import { TestDatabase } from "@quantgebra/barnowl-auth/tests/support/TestDatabase.ts";

// =====================================================================================================================
// captures info and error lines emitted by AuthTool
type CapturedToolRun = {
    exitCode: number;
    infoLines: string[];
    errorLines: string[];
};

// =====================================================================================================================
// runs AuthTool against a TestDatabase without closing the shared test database until the test ends
async function runTool(database: TestDatabase, args: string[]): Promise<CapturedToolRun> {
    const infoLines: string[] = [];
    const errorLines: string[] = [];
    const output: ToolOutput = {
        info(line: string): void {
            infoLines.push(line);
        },
        error(line: string): void {
            errorLines.push(line);
        },
    };
    const authService: AuthService = new AuthService(60);
    const localAuthentication: LocalAuthentication = new LocalAuthentication(authService);
    const open: () => Promise<OpenedAuth> = async (): Promise<OpenedAuth> => ({
        entityManager: database.entityManager().fork(),
        localAuthentication,
        address: "https://server.example.test",
        close: async (): Promise<void> => {},
    });
    const tool: AuthTool = new AuthTool(output, open, "Database: in-memory test");
    const exitCode: number = await tool.run(args);

    return {
        exitCode,
        infoLines,
        errorLines,
    };
}

test("auth-tool prints usage on help or invalid flags", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const helpRun: CapturedToolRun = await runTool(database, ["help"]);
        const emptyRun: CapturedToolRun = await runTool(database, []);
        const badOptionRun: CapturedToolRun = await runTool(database, ["create-invite", "alice", "--unknown"]);
        const missingNameValueRun: CapturedToolRun = await runTool(database, ["create-invite", "alice", "--name"]);

        assert.equal(helpRun.exitCode, 0);
        assert.equal(emptyRun.exitCode, 0);
        assert.equal(helpRun.infoLines.some((line) => line.includes("Usage: auth-tool")), true);
        assert.equal(badOptionRun.exitCode, 2);
        assert.equal(missingNameValueRun.exitCode, 2);
    }
    finally {
        await database.close();
    }
});

test("auth-tool creates an invitation link and a password reset link", async () => {
    const database: TestDatabase = await TestDatabase.open();

    try {
        const authService: AuthService = new AuthService(60);
        const localAuthentication: LocalAuthentication = new LocalAuthentication(authService);
        const createRun: CapturedToolRun = await runTool(
            database,
            ["create-invite", "alice", "--name", "Alice Operator"],
        );

        assert.equal(createRun.exitCode, 0);
        const inviteUrlLine: string = createRun.infoLines.find((line) => line.includes("/invite/")) ?? "";

        assert.match(inviteUrlLine, /^https:\/\/server\.example\.test\/invite\/[A-Za-z0-9_-]{43}$/);

        const inviteToken: string = inviteUrlLine.split("/invite/")[1] ?? "";
        const firstSession: LoginSessionRecord = await database.entityManager().fork().transactional(
            (entityManager) => localAuthentication.acceptInvite(
                entityManager,
                inviteToken,
                "correct horse battery staple",
            ),
        );

        assert.notEqual(firstSession.token, "");

        const resetRun: CapturedToolRun = await runTool(database, ["reset-link", "alice"]);

        assert.equal(resetRun.exitCode, 0);
        const resetUrlLine: string = resetRun.infoLines.find((line) => line.includes("/invite/")) ?? "";

        assert.match(resetUrlLine, /^https:\/\/server\.example\.test\/invite\/[A-Za-z0-9_-]{43}$/);

        const unknownResetRun: CapturedToolRun = await runTool(database, ["reset-link", "no-such-user"]);

        assert.equal(unknownResetRun.exitCode, 1);
        assert.match(unknownResetRun.errorLines.join("\n"), /There is no account named "no-such-user"/);
    }
    finally {
        await database.close();
    }
});
