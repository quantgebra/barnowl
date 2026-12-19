import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";

// =====================================================================================================================
// the stored record of a group that a provider has sent with a login, so that administrators can pick it to map it to a
// role of the server. It refers to the provider by its id. It grants nothing by itself: a provider group is only worth
// what it is mapped to.
export class ProviderGroupRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // filters out any group names that are blank or longer than 256 chars.
    public static sanitizeGroupNameLengths(groupNames: string[]): string[] {
        const validGroupNames: string[] = groupNames.filter((group) => group.length > 0 && group.length <= 256);
        const result: string[] = [...new Set(validGroupNames)].sort();

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes a provider group record in the caller's transaction
    public static create(
        entityManager: EntityManager,
        providerId: string,
        name: string,
        lastSeenAt: Date,
    ): ProviderGroupRecord {
        const result: ProviderGroupRecord = new ProviderGroupRecord(crypto.randomUUID(), providerId, name, lastSeenAt);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // records the groups that a provider sent with a login, so that they can be picked to be mapped
    public static async recordSeen(
        entityManager: EntityManager,
        providerId: string,
        names: string[],
        at: Date,
    ): Promise<void> {
        const uniqueNames: string[] = [...new Set(names)];

        if (uniqueNames.length > 0) {
            const knownGroups: ProviderGroupRecord[] = await entityManager.find(
                ProviderGroupRecord,
                {
                    providerId,
                    name: { $in: uniqueNames },
                },
            );
            const knownNames: Set<string> = new Set(knownGroups.map((record) => record.name));

            for (const record of knownGroups) {
                record.lastSeenAt = at;
            }

            for (const name of uniqueNames) {
                if (!knownNames.has(name)) {
                    ProviderGroupRecord.create(entityManager, providerId, name, at);
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every group that a provider sent, in no particular order
    public static async listAll(entityManager: EntityManager): Promise<ProviderGroupRecord[]> {
        const result: ProviderGroupRecord[] = await entityManager.find(ProviderGroupRecord, {});

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the groups that the provider with the id sent; it takes the id, since the core of authentication does not
    // know the records of the providers
    public static async deleteByProvider(entityManager: EntityManager, providerId: string): Promise<void> {
        const providerGroups: ProviderGroupRecord[] = await entityManager.find(ProviderGroupRecord, { providerId });

        entityManager.remove(providerGroups);
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the id of the record
    public readonly id: string;
    // the id of the provider that sent the group
    public readonly providerId: string;
    // what the provider calls the group
    public readonly name: string;
    // when a login last came with the group
    public lastSeenAt: Date;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(id: string, providerId: string, name: string, lastSeenAt: Date) {
        this.id = id;
        this.providerId = providerId;
        this.name = name;
        this.lastSeenAt = lastSeenAt;
    }
}

// =====================================================================================================================
// how the groups that providers sent are stored: one row for each group of each provider, which is there at most once
export const ProviderGroupRecordSchema: EntitySchema<ProviderGroupRecord> =
    new EntitySchema<ProviderGroupRecord>({
        class: ProviderGroupRecord,
        tableName: "auth_provider_group",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            providerId: {
                type: "string",
                index: true,
            },
            name: { type: "string" },
            lastSeenAt: { type: "Date" },
        },
        uniques: [{ properties: ["providerId", "name"] }],
    });
