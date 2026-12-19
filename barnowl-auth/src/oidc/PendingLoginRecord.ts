import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import type { PendingLogin } from "./OidcProvider.ts";

// =====================================================================================================================
// what a new pending OIDC login is made of
export type PendingLoginRecordInput = {
    providerId: string;
    pendingLogin: PendingLogin;
    nextPath: string;
    expiresAt: Date;
};

// =====================================================================================================================
// a login that has been started at an OIDC provider: what ties the callback to it, and where to send the person when it
// is done. Keeping it in the database lets another server process finish it and lets it survive a restart.
export class PendingLoginRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // makes a pending login in the caller's transaction
    public static create(entityManager: EntityManager, input: PendingLoginRecordInput): PendingLoginRecord {
        const result: PendingLoginRecord = new PendingLoginRecord(input);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // takes the pending login with the state, so that it cannot be used again. It is returned only for the provider
    // that started it and while it is still in time; a state for another provider is consumed too.
    public static async take(
        entityManager: EntityManager,
        state: string,
        providerId: string,
        now: Date,
    ): Promise<PendingLoginRecord | null> {
        let result: PendingLoginRecord | null = null;
        const pendingLogin: PendingLoginRecord | null = await entityManager.findOne(PendingLoginRecord, { state });

        if (pendingLogin !== null) {
            entityManager.remove(pendingLogin);

            const isForProvider: boolean = pendingLogin.providerId === providerId;
            const isInTime: boolean = pendingLogin.expiresAt >= now;

            if (isForProvider && isInTime) {
                result = pendingLogin;
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the pending logins that have run out
    public static async deleteExpired(entityManager: EntityManager, now: Date): Promise<void> {
        const expiredLogins: PendingLoginRecord[] = await entityManager.find(
            PendingLoginRecord,
            { expiresAt: { $lt: now } },
        );

        entityManager.remove(expiredLogins);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets every pending login of a provider that is being removed
    public static async deleteByProvider(entityManager: EntityManager, providerId: string): Promise<void> {
        const providerLogins: PendingLoginRecord[] = await entityManager.find(PendingLoginRecord, { providerId });

        entityManager.remove(providerLogins);
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the random value that ties the provider's callback to this login
    public readonly state: string;
    // the id of the provider where the login was started
    public readonly providerId: string;
    // the random value that the provider must return in the ID token
    public readonly nonce: string;
    // the secret that proves this server made the authorization request
    public readonly verifier: string;
    // the exact redirect_uri sent to the authorization endpoint when the login was started
    public readonly redirectUri: string;
    // where to send the person after the login
    public readonly nextPath: string;
    // when the pending login stops working
    public readonly expiresAt: Date;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(input: PendingLoginRecordInput) {
        this.state = input.pendingLogin.state;
        this.providerId = input.providerId;
        this.nonce = input.pendingLogin.nonce;
        this.verifier = input.pendingLogin.verifier;
        this.redirectUri = input.pendingLogin.redirectUri ?? "";
        this.nextPath = input.nextPath;
        this.expiresAt = input.expiresAt;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the proof and redirect URI that the OIDC protocol needs to finish the login
    public toPendingLogin(): PendingLogin {
        const result: PendingLogin = {
            state: this.state,
            nonce: this.nonce,
            verifier: this.verifier,
        };

        if (this.redirectUri !== "") {
            result.redirectUri = this.redirectUri;
        }

        return result;
    }
}

// =====================================================================================================================
// how pending OIDC logins are stored: one row for each login that has not finished or run out
export const PendingLoginRecordSchema: EntitySchema<PendingLoginRecord> =
    new EntitySchema<PendingLoginRecord>({
        class: PendingLoginRecord,
        tableName: "oidc_pending_login",
        properties: {
            state: {
                type: "string",
                primary: true,
            },
            providerId: {
                type: "string",
                index: true,
            },
            nonce: { type: "string" },
            verifier: { type: "text" },
            redirectUri: {
                type: "text",
                default: "",
            },
            nextPath: { type: "text" },
            expiresAt: {
                type: "Date",
                index: true,
            },
        },
    });
