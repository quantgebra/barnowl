import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { ApiKeyRecord } from "./ApiKeyRecord.ts";
import { AuthError } from "../AuthError.ts";
import { AuthEventRecord } from "../AuthEventRecord.ts";
import * as tokenSecretsModule from "../TokenSecrets.ts";
import { UserRecord } from "../UserRecord.ts";

// =====================================================================================================================
// valid product key prefixes such as "yd_" or "pr_": lower-case letters or digits followed by an underscore
const KEY_PREFIX_REGEXP: RegExp = /^[a-z0-9]{1,16}_$/;

// =====================================================================================================================
// what to make of a new api key: what it is for, after how many days it stops working (null for a key that never
// does), and whether the key is capped to read-only access
export type ApiKeyRequest = {
    name: string;
    expiresInDays: number | null;
    isReadOnly?: boolean;
};

// =====================================================================================================================
// a key that was just made: the secret, which is shown once and is not kept, and the record that is kept
export type NewApiKey = {
    token: string;
    key: ApiKeyRecord;
};

// =====================================================================================================================
// an api key that authenticated a request together with the enabled user it acts as
export type AuthenticatedApiKey = {
    user: UserRecord;
    key: ApiKeyRecord;
};

// =====================================================================================================================
// acting with an api key, which is how a script or CI gets in without logging in: the key stands for a user and is
// sent with each request. Each host server supplies its own prefix (such as "yd_" or "pr_") so leaked keys are
// distinguishable by product and never collide with login cookies. A person makes keys for themselves, never for
// another person, and keys for a service account are made for it by whom the server lets do that.
export class ApiKeyAuthentication {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // the longest name of a key
    public static readonly MAXIMUM_NAME_LENGTH: number = 64;
    // the most days that a key may be made to last
    public static readonly MAXIMUM_DAYS: number = 3650;
    // how many characters of the secret are kept to be shown, after the prefix
    private static readonly SHOWN_CHARACTER_COUNT: number = 5;
    // how long a use of a key is not noted again, so that a busy script does not write for each request
    private static readonly NOTE_USE_MINUTES: number = 5;

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the product-specific prefix every secret of this server starts with, such as "yd_" or "pr_"
    public readonly prefix: string;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(prefix: string) {
        if (!KEY_PREFIX_REGEXP.test(prefix)) {
            throw new Error(
                `Invalid API key prefix "${prefix}": expected 1 to 16 lower-case letters or digits ending with "_".`,
            );
        }

        this.prefix = prefix;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes a key that acts as the acting user, or as a service account; never one that acts as another person, since
    // the person would not know of it and could not tell its use from their own. Who may make keys for service accounts
    // is the server's to decide. The secret that comes back is the only time that it is known: only a hash of it is
    // kept. The key is made in the caller's transaction.
    public create(
        entityManager: EntityManager,
        actingUser: UserRecord,
        owner: UserRecord,
        request: ApiKeyRequest,
    ): NewApiKey {
        const isOwn: boolean = owner.id === actingUser.id;
        const isServiceAccount: boolean = owner.issuer === UserRecord.SERVICE_ISSUER;

        if (!isOwn && !isServiceAccount) {
            throw new AuthError("forbidden", "A key is made for yourself, or for a service account.");
        }

        if (owner.isDisabled) {
            throw new AuthError("invalid_request", "The account is disabled, so a key for it would not work.");
        }

        const name: string = this.checkedName(request.name);
        const now: Date = new Date();
        const expiresAt: Date | null = this.expiryAfter(request.expiresInDays, now);
        const token: string = this.prefix + tokenSecretsModule.newToken();
        const key: ApiKeyRecord = ApiKeyRecord.create(
            entityManager,
            {
                id: crypto.randomUUID(),
                tokenHash: tokenSecretsModule.hashToken(token),
                prefix: token.slice(0, this.prefix.length + ApiKeyAuthentication.SHOWN_CHARACTER_COUNT),
                name,
                userId: owner.id,
                createdBy: actingUser.id,
                createdAt: now,
                expiresAt,
                isReadOnly: request.isReadOnly === true,
            },
        );

        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: now,
                kind: "key-created",
                userId: owner.id,
                actingUserId: actingUser.id,
                detail: {
                    keyId: key.id,
                    keyName: key.name,
                    keyPrefix: key.prefix,
                    isReadOnly: key.isReadOnly,
                },
            },
        );

        const result: NewApiKey = {
            token,
            key,
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // recognizes the user that the secret of a key stands for, and notes the use, in the caller's transaction; null for
    // a secret that is not one of a key that has not been revoked or run out, or whose user has been disabled
    public async authenticate(entityManager: EntityManager, token: string): Promise<UserRecord | null> {
        const authenticated: AuthenticatedApiKey | null = await this.authenticateKey(entityManager, token);
        const result: UserRecord | null = authenticated === null ? null : authenticated.user;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // recognizes both the key record and the user that the secret stands for, and notes the use, in the caller's
    // transaction; null when the secret is unknown, revoked, expired, or belongs to a disabled user
    public async authenticateKey(entityManager: EntityManager, token: string): Promise<AuthenticatedApiKey | null> {
        let result: AuthenticatedApiKey | null = null;
        let key: ApiKeyRecord | null = null;
        const now: Date = new Date();

        if (token.startsWith(this.prefix)) {
            key = await ApiKeyRecord.findByTokenHash(entityManager, tokenSecretsModule.hashToken(token));
        }

        const isActiveKey: boolean = key !== null && !key.isExpired(now);

        if (isActiveKey && key !== null) {
            const user: UserRecord | null = await UserRecord.findById(entityManager, key.userId);

            if (user !== null && !user.isDisabled) {
                this.noteUse(key, now);
                result = {
                    user,
                    key,
                };
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the name of a key as it is kept: trimmed, and an error when it is empty, too long or has control characters
    private checkedName(name: string): string {
        const result: string = name.trim();
        const hasControlCharacters: boolean = /[\u0000-\u001f\u007f]/.test(result);
        const isLengthRight: boolean = result.length > 0 && result.length <= ApiKeyAuthentication.MAXIMUM_NAME_LENGTH;

        if (!isLengthRight || hasControlCharacters) {
            throw new AuthError(
                "invalid_request",
                `A key needs a name of 1 to ${ApiKeyAuthentication.MAXIMUM_NAME_LENGTH} characters, without control `
                + "characters.",
            );
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // when a key made now stops working, null for one that does not; an error for days that are not a number of days
    private expiryAfter(days: number | null, now: Date): Date | null {
        let result: Date | null = null;

        if (days !== null) {
            const isWholeNumber: boolean = Number.isInteger(days);
            const isInRange: boolean = days >= 1 && days <= ApiKeyAuthentication.MAXIMUM_DAYS;

            if (!isWholeNumber || !isInRange) {
                throw new AuthError(
                    "invalid_request",
                    `A key lasts 1 to ${ApiKeyAuthentication.MAXIMUM_DAYS} days, or does not expire.`,
                );
            }

            result = new Date(now.getTime() + days * 24 * 3600 * 1000);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // notes that the key was used, unless that was done a moment ago
    private noteUse(key: ApiKeyRecord, now: Date): void {
        const lastUseAt: Date | null = key.lastUsedAt;
        const waitMilliseconds: number = ApiKeyAuthentication.NOTE_USE_MINUTES * 60 * 1000;
        const isFirstUse: boolean = lastUseAt === null;
        const hasWaited: boolean = lastUseAt !== null && now.getTime() - lastUseAt.getTime() >= waitMilliseconds;
        const isDue: boolean = isFirstUse || hasWaited;

        if (isDue) {
            key.markUsed(now);
        }
    }
}
