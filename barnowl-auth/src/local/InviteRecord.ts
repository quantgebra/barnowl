import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";

// =====================================================================================================================
// what a new link is made of
export type InviteRecordInput = {
    tokenHash: string;
    userId: string;
    purpose: "invite" | "reset";
    createdBy: string;
    createdAt: Date;
    expiresAt: Date;
};

// =====================================================================================================================
// the stored record of an invitation, or of a reset of a password: a one-time link that lets someone choose the
// password of an account of this server. Only a hash of the secret in the link is stored, so the database cannot be
// used to log in.
export class InviteRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // makes a link in the transaction, which inserts it when it commits
    public static create(entityManager: EntityManager, input: InviteRecordInput): InviteRecord {
        const result: InviteRecord = new InviteRecord(input);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the link with the hash of its secret, null when there is none
    public static async findByTokenHash(entityManager: EntityManager, tokenHash: string): Promise<InviteRecord | null> {
        const result: InviteRecord | null = await entityManager.findOne(InviteRecord, { tokenHash });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets invitations and reset links whose expiry time has passed
    public static async deleteExpired(entityManager: EntityManager, now: Date): Promise<void> {
        const expiredInvites: InviteRecord[] = await entityManager.find(
            InviteRecord,
            { expiresAt: { $lt: now } },
        );

        entityManager.remove(expiredInvites);
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the hash of the secret in the link
    public readonly tokenHash: string;
    // id of the user whose password the link sets
    public readonly userId: string;
    // whether the link invites a new user, or resets the password of one who has an account
    public readonly purpose: "invite" | "reset";
    // id of the user who made the link
    public readonly createdBy: string;
    // when the link was made
    public readonly createdAt: Date;
    // when the link stops working
    public readonly expiresAt: Date;
    // when the link was used, null while it has not been
    public usedAt: Date | null;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(input: InviteRecordInput) {
        this.tokenHash = input.tokenHash;
        this.userId = input.userId;
        this.purpose = input.purpose;
        this.createdBy = input.createdBy;
        this.createdAt = input.createdAt;
        this.expiresAt = input.expiresAt;
        this.usedAt = null;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // uses the link up
    public markUsed(at: Date): void {
        this.usedAt = at;
    }
}

// =====================================================================================================================
// how invitations and resets of passwords are stored: one row for each link that was made
export const InviteRecordSchema: EntitySchema<InviteRecord> =
    new EntitySchema<InviteRecord>({
        class: InviteRecord,
        tableName: "app_invite",
        properties: {
            tokenHash: {
                type: "string",
                primary: true,
            },
            userId: {
                type: "string",
                index: true,
            },
            purpose: { type: "string" },
            createdBy: { type: "string" },
            createdAt: { type: "Date" },
            expiresAt: {
                type: "Date",
                index: true,
            },
            usedAt: {
                type: "Date",
                nullable: true,
            },
        },
    });
