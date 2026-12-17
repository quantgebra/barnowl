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
// a hash that nobody has the password of, made once when it is first needed and checked when an account does not exist,
// so that logging in to one takes as long as logging in to another, and a person cannot find out which names have
// accounts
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
    // the hash to store in place of a password
    public static async hash(password: string): Promise<string> {
        return argon2.hash(password);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether a password is the one that a hash is of; for no hash, which an account without a password has, it takes
    // as long as it does for one and is never true
    public static async isPasswordCorrect(hash: string | null, password: string): Promise<boolean> {
        let result: boolean = false;

        try {
            if (hash === null) {
                nobodysHash ??= argon2.hash(crypto.randomUUID());
                await argon2.verify(await nobodysHash, password);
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
