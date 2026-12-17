import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "../AuthError.ts";
import type { InviteLink, LocalAuthentication, UserAndInviteLink } from "./LocalAuthentication.ts";

// =====================================================================================================================
// where the tool says what it did
export interface ToolOutput {

    // -----------------------------------------------------------------------------------------------------------------
    info(line: string): void;

    // -----------------------------------------------------------------------------------------------------------------
    error(line: string): void;
}

// =====================================================================================================================
// what a command was given: the name of the account, and the display name of a new one
type ToolArguments = {
    operands: string[];
    name: string | null;
};

// =====================================================================================================================
// what the tool works with once the server's database is open: the database, which each command opens its
// transaction on, the accounts of the server, the address that this machine reaches the server at, which links are
// shown with, and how to close the database again
export type OpenedAuth = {
    entityManager: EntityManager;
    localAuthentication: LocalAuthentication;
    address: string;
    close: () => Promise<void>;
};

// =====================================================================================================================
// the program for the person who runs the server, for what cannot be done in the user interface because nobody can log
// in: inviting a person to make an account of the server, and a link to choose a new password. It knows nothing of
// roles: an account that it makes is in none. It works on the same database and the same settings as the server and,
// like the server, is run on the machine that it is on. The server opens its database for it, since only the server
// knows where that is and what else is in it.
export class AuthTool {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // the commands that make something, which take one user name
    private static readonly COMMANDS: string[] = ["create-invite", "reset-link"];

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // where the tool says what it did
    private readonly output: ToolOutput;
    // opens the server's database and the accounts in it
    private readonly open: () => Promise<OpenedAuth>;
    // what the help says about where the database and the settings are found, which the server knows
    private readonly whereText: string;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(output: ToolOutput, open: () => Promise<OpenedAuth>, whereText: string) {
        this.output = output;
        this.open = open;
        this.whereText = whereText;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // runs one command
    public async run(args: string[]): Promise<number> {
        let result: number = 0;
        const [command, ...rest] = args;
        const parsedArguments: ToolArguments | null = this.parse(rest);
        const operandCount: number = parsedArguments?.operands.length ?? 0;
        const isKnownCommand: boolean = command !== undefined && AuthTool.COMMANDS.includes(command);

        if (command === undefined || command === "help") {
            this.usage().forEach((line) => this.output.info(line));
        }
        else if (parsedArguments === null || operandCount !== 1 || !isKnownCommand) {
            this.usage().forEach((line) => this.output.error(line));
            result = 2;
        }
        else {
            const username: string = parsedArguments.operands[0] ?? "";
            const openedAuth: OpenedAuth = await this.open();

            try {
                // the command is the entry point: it makes the link in one transaction, and shows it after it
                const link: InviteLink = await openedAuth.entityManager.transactional(
                    (entityManager: EntityManager) => this.linkOf(
                        entityManager,
                        openedAuth,
                        command,
                        username,
                        parsedArguments,
                    ),
                );

                this.show(link, username, openedAuth.address);
            }
            catch (error) {
                this.output.error(error instanceof Error ? error.message : String(error));
                result = 1;
            }
            finally {
                await openedAuth.close();
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the options and operands of a command; null when an option is not one the command has
    private parse(rest: string[]): ToolArguments | null {
        let result: ToolArguments | null = null;
        const operands: string[] = [];
        let name: string | null = null;
        let isValid: boolean = true;

        for (let index = 0; index < rest.length; index++) {
            const argument: string = rest[index] ?? "";

            if (argument === "--name") {
                const value: string | undefined = rest[index + 1];

                if (value === undefined) {
                    isValid = false;
                }
                else {
                    name = value;
                }

                index += 1;
            }
            else if (argument.startsWith("--")) {
                isValid = false;
            }
            else {
                operands.push(argument);
            }
        }

        if (isValid) {
            result = {
                operands,
                name,
            };
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    private usage(): string[] {
        return [
            "Usage: auth-tool <command>",
            "",
            "Commands:",
            "  create-invite <user name> [--name <display name>]",
            "                       make an account of the server, and a link for the person to choose a password",
            "                       with",
            "  reset-link <user name>",
            "                       make a link to choose a new password for an account of the server",
            "  help                 show this text",
            "",
            this.whereText,
        ];
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the link that the command makes for the account, in the command's transaction: an invitation of a new account,
    // or a link to choose a new password for one that there is
    private async linkOf(
        entityManager: EntityManager,
        openedAuth: OpenedAuth,
        command: string,
        username: string,
        parsedArguments: ToolArguments,
    ): Promise<InviteLink> {
        let result: InviteLink;

        if (command === "create-invite") {
            const userAndInviteLink: UserAndInviteLink = await openedAuth.localAuthentication.invite(
                entityManager,
                null,
                {
                    username,
                    displayName: parsedArguments.name ?? "",
                },
            );

            result = userAndInviteLink.link;
        }
        else {
            const userId: string | null = await openedAuth.localAuthentication.localUserId(entityManager, username);

            if (userId === null) {
                throw new AuthError("invalid_request", `There is no account named "${username}".`);
            }

            result = await openedAuth.localAuthentication.resetLink(entityManager, null, userId);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // shows a link that was made, at the address of the server on this machine; the same path works at whatever
    // address people reach the server at
    private show(link: InviteLink, username: string, address: string): void {
        this.output.info(`Give this link to ${username}. It works once, and until ${link.expiresAt.toISOString()}:`);
        this.output.info(`${address}${link.path}`);
        this.output.info("Where the server is reached at another address, use that address with the same path.");
    }
}
