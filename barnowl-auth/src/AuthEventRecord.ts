import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";

// =====================================================================================================================
// the kinds of security-relevant events recorded in the append-only authentication audit log
export type AuthEventKind =
    | "login-succeeded"
    | "login-failed"
    | "login-throttled"
    | "logout"
    | "sessions-revoked"
    | "account-disabled"
    | "account-enabled"
    | "service-account-created"
    | "invite-created"
    | "reset-link-created"
    | "invite-accepted"
    | "password-changed"
    | "key-created"
    | "key-revoked"
    | "provider-created"
    | "provider-changed"
    | "provider-deleted";

// =====================================================================================================================
// structured non-secret context attached to an authentication event
export type AuthEventDetail = {
    username?: string;
    issuer?: string;
    providerName?: string;
    purpose?: "invite" | "reset";
    keyId?: string;
    keyName?: string;
    keyPrefix?: string;
    isReadOnly?: boolean;
    sessionId?: string;
    lockedScope?: "username" | "address";
};

// =====================================================================================================================
// what a new authentication event is made of
export type AuthEventRecordInput = {
    occurredAt?: Date;
    kind: AuthEventKind;
    userId?: string | null;
    actingUserId?: string | null;
    address?: string | null;
    detail?: AuthEventDetail;
};

// =====================================================================================================================
// one append-only entry in the authentication audit log, written in the same transaction as the event it describes
export class AuthEventRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // the default maximum number of events returned when listing recent entries
    public static readonly DEFAULT_LIST_COUNT: number = 200;

    // -----------------------------------------------------------------------------------------------------------------
    // records an authentication event in the caller's transaction
    public static create(entityManager: EntityManager, input: AuthEventRecordInput): AuthEventRecord {
        const result: AuthEventRecord = new AuthEventRecord(
            crypto.randomUUID(),
            input.occurredAt ?? new Date(),
            input.kind,
            input.userId ?? null,
            input.actingUserId ?? null,
            input.address ?? null,
            input.detail ?? {},
        );

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the most recent events across the server, newest first, up to the requested count
    public static async listRecent(
        entityManager: EntityManager,
        limit: number = AuthEventRecord.DEFAULT_LIST_COUNT,
    ): Promise<AuthEventRecord[]> {
        const records: AuthEventRecord[] = await entityManager.find(
            AuthEventRecord,
            {},
            {
                orderBy: { occurredAt: "desc" },
                limit,
            },
        );

        return records;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the most recent events concerning a user, newest first, up to the requested count
    public static async listByUser(
        entityManager: EntityManager,
        userId: string,
        limit: number = AuthEventRecord.DEFAULT_LIST_COUNT,
    ): Promise<AuthEventRecord[]> {
        const records: AuthEventRecord[] = await entityManager.find(
            AuthEventRecord,
            { userId },
            {
                orderBy: { occurredAt: "desc" },
                limit,
            },
        );

        return records;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // prunes events older than the cutoff date in the caller's transaction
    public static async deleteOlderThan(entityManager: EntityManager, cutoff: Date): Promise<void> {
        const expiredRecords: AuthEventRecord[] = await entityManager.find(
            AuthEventRecord,
            { occurredAt: { $lt: cutoff } },
        );

        entityManager.remove(expiredRecords);
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // generated identifier of the event
    public readonly id: string;
    // when the event occurred
    public readonly occurredAt: Date;
    // what happened
    public readonly kind: AuthEventKind;
    // id of the user account affected by the event, null when unknown (such as a failed login for an unknown name)
    public readonly userId: string | null;
    // id of the user who initiated the action, null when unauthenticated or run from the server command line
    public readonly actingUserId: string | null;
    // network address from which the request arrived, null when not applicable
    public readonly address: string | null;
    // structured non-secret metadata describing the event
    public readonly detail: AuthEventDetail;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(
        id: string,
        occurredAt: Date,
        kind: AuthEventKind,
        userId: string | null,
        actingUserId: string | null,
        address: string | null,
        detail: AuthEventDetail,
    ) {
        this.id = id;
        this.occurredAt = occurredAt;
        this.kind = kind;
        this.userId = userId;
        this.actingUserId = actingUserId;
        this.address = address;
        this.detail = { ...detail };
    }
}

// =====================================================================================================================
// how authentication audit events are stored: one immutable row per recorded event
export const AuthEventRecordSchema: EntitySchema<AuthEventRecord> =
    new EntitySchema<AuthEventRecord>({
        class: AuthEventRecord,
        tableName: "app_auth_event",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            occurredAt: {
                type: "Date",
                index: true,
            },
            kind: {
                type: "string",
                index: true,
            },
            userId: {
                type: "string",
                nullable: true,
                index: true,
            },
            actingUserId: {
                type: "string",
                nullable: true,
            },
            address: {
                type: "string",
                nullable: true,
            },
            detail: { type: "json" },
        },
        indexes: [{ properties: ["userId", "occurredAt"] }],
    });
