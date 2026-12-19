import * as crypto from "node:crypto";
import * as argon2 from "@node-rs/argon2";

// =====================================================================================================================
// the shortest password that is accepted. Length is what makes a password hard to guess, so there is no rule about what
// characters it must have.
const MINIMUM_PASSWORD_LENGTH: number = 12;

// =====================================================================================================================
// the longest password that is accepted, which keeps a huge request from being a way to make the server work
const MAXIMUM_PASSWORD_LENGTH: number = 256;

// =====================================================================================================================
// the cost parameters used for new argon2id password hashes and checked on login to rehash older hashes in place
export type Argon2Parameters = {
    memoryCost: number;
    timeCost: number;
    parallelism: number;
    outputLen: number;
};

// =====================================================================================================================
// explicit OWASP-aligned argon2id parameters (19 MiB memory, 2 passes, 1 lane, 32-byte digest)
export const ARGON2_PARAMETERS: Argon2Parameters = {
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
    outputLen: 32,
};

// =====================================================================================================================
// a hash that nobody has the password of, made once when it is first needed and checked when an account does not exist
// or when an oversized password is refused, so that logging in takes the same work and reveals nothing about accounts
let nobodysHash: Promise<string> | null = null;

// =====================================================================================================================
// hashes and checks the passwords of the accounts of this server with argon2id, which is made to be slow to guess at
export class PasswordHasher {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // what is wrong with a password that is not acceptable, null for one that is
    public static problemWith(password: string, username: string): string | null {
        let result: string | null = null;

        if (password.length < MINIMUM_PASSWORD_LENGTH) {
            result = `The password must be at least ${MINIMUM_PASSWORD_LENGTH} characters long.`;
        }
        else if (password.length > MAXIMUM_PASSWORD_LENGTH) {
            result = `The password must be at most ${MAXIMUM_PASSWORD_LENGTH} characters long.`;
        }
        else if (password.toLowerCase() === username.toLowerCase()) {
            result = "The password must not be the same as the user name.";
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the hash to store in place of a password, built with the named argon2id parameters
    public static async hash(
        password: string,
        parameters: Argon2Parameters = ARGON2_PARAMETERS,
    ): Promise<string> {
        const result: string = await argon2.hash(
            password,
            {
                memoryCost: parameters.memoryCost,
                timeCost: parameters.timeCost,
                parallelism: parameters.parallelism,
                outputLen: parameters.outputLen,
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether a stored password hash was created with parameters different from the current policy and should be
    // rehashed on the next successful login
    public static doesNeedRehash(
        passwordHash: string,
        parameters: Argon2Parameters = ARGON2_PARAMETERS,
    ): boolean {
        let result: boolean = true;

        if (passwordHash.startsWith("$argon2id$v=19$")) {
            try {
                const parsed: argon2.ParsedHashOptions = argon2.parseOptions(passwordHash);
                const doesMemoryMatch: boolean = parsed.memoryCost === parameters.memoryCost;
                const doesTimeMatch: boolean = parsed.timeCost === parameters.timeCost;
                const doesParallelismMatch: boolean = parsed.parallelism === parameters.parallelism;
                const doesOutputMatch: boolean = parsed.outputLen === parameters.outputLen;

                result = !(doesMemoryMatch && doesTimeMatch && doesParallelismMatch && doesOutputMatch);
            }
            catch {
                result = true;
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether a password is the one that a hash is of; for no hash or an oversized password it runs a dummy check so
    // it takes as long as a real check without hashing megabytes of input, and is never true
    public static async isPasswordCorrect(hash: string | null, password: string): Promise<boolean> {
        let result: boolean = false;
        const isOversized: boolean = password.length > MAXIMUM_PASSWORD_LENGTH;

        try {
            if (hash === null || isOversized) {
                nobodysHash ??= PasswordHasher.hash(crypto.randomUUID());
                await argon2.verify(await nobodysHash, "invalid-password");
            }
            else {
                result = await argon2.verify(hash, password);
            }
        }
        catch {
            result = false;
        }

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
}
