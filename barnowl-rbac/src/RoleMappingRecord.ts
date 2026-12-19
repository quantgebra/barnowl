import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import type { OidcProviderRecord } from "@quantgebra/barnowl-auth/oidc/OidcProviderRecord.ts";
import { RoleRecord } from "./RoleRecord.ts";

// =====================================================================================================================
// the stored record of one mapping: the people that a provider says are in one of its groups are in a role of the
// server. It refers to the provider and the role by their ids. Several provider groups can be mapped to one role, and
// one provider group to several. A provider group that is not mapped gives its people nothing.
export class RoleMappingRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // maps the provider's group to the role; it must not be mapped to it already
    public static create(
        entityManager: EntityManager,
        providerId: string,
        providerGroup: string,
        roleId: string,
    ): RoleMappingRecord {
        const result: RoleMappingRecord = new RoleMappingRecord(
            crypto.randomUUID(),
            providerId,
            providerGroup,
            roleId,
        );

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the mapping of the provider's group to the role, null when there is none
    public static async find(
        entityManager: EntityManager,
        providerId: string,
        providerGroup: string,
        roleId: string,
    ): Promise<RoleMappingRecord | null> {
        const result: RoleMappingRecord | null = await entityManager.findOne(
            RoleMappingRecord,
            {
                providerId,
                providerGroup,
                roleId,
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every mapping, in no particular order
    public static async listAll(entityManager: EntityManager): Promise<RoleMappingRecord[]> {
        const result: RoleMappingRecord[] = await entityManager.find(RoleMappingRecord, {});

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // how many provider groups are mapped to each of the roles, by role id, read in one query; a role that nothing is
    // mapped to counts none
    public static async countsByRole(entityManager: EntityManager, roleIds: string[]): Promise<Map<string, number>> {
        const result: Map<string, number> = new Map(roleIds.map((roleId) => [roleId, 0]));
        let records: RoleMappingRecord[] = [];
        const uniqueRoleIds: string[] = [...new Set(roleIds)];

        if (uniqueRoleIds.length > 0) {
            records = await entityManager.find(RoleMappingRecord, { roleId: { $in: uniqueRoleIds } });
        }

        for (const record of records) {
            result.set(record.roleId, (result.get(record.roleId) ?? 0) + 1);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // returns a sorted list of role names mapped to the specified provider groups
    public static async mappedRoleNames(
        entityManager: EntityManager,
        providerId: string,
        providerGroups: string[],
    ): Promise<string[]> {
        let result: string[] = [];
        const uniqueGroups: string[] = [...new Set(providerGroups)];

        if (uniqueGroups.length > 0) {
            const records: RoleMappingRecord[] = await entityManager.find(
                RoleMappingRecord,
                {
                    providerId,
                    providerGroup: { $in: uniqueGroups },
                },
            );
            const roleIds: string[] = records.map((record) => record.roleId);
            const roles: RoleRecord[] = await RoleRecord.listByIds(entityManager, roleIds);

            result = roles.map((role) => role.name).sort();
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the mappings of the groups of the provider
    public static async deleteByProvider(entityManager: EntityManager, provider: OidcProviderRecord): Promise<void> {
        const providerMappings: RoleMappingRecord[] = await entityManager.find(
            RoleMappingRecord,
            { providerId: provider.id },
        );

        entityManager.remove(providerMappings);
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the id of the mapping
    public readonly id: string;
    // the id of the provider
    public readonly providerId: string;
    // what the provider calls the group
    public readonly providerGroup: string;
    // the id of the role of the server that its people are in
    public readonly roleId: string;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(id: string, providerId: string, providerGroup: string, roleId: string) {
        this.id = id;
        this.providerId = providerId;
        this.providerGroup = providerGroup;
        this.roleId = roleId;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // removes the mapping
    public delete(entityManager: EntityManager): void {
        entityManager.remove(this);
    }
}

// =====================================================================================================================
// how the mappings of provider groups to roles of the server are stored: one row for each mapping, which is there at
// most once
export const RoleMappingRecordSchema: EntitySchema<RoleMappingRecord> =
    new EntitySchema<RoleMappingRecord>({
        class: RoleMappingRecord,
        tableName: "auth_role_mapping",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            providerId: {
                type: "string",
                index: true,
            },
            providerGroup: { type: "string" },
            roleId: {
                type: "string",
                index: true,
            },
        },
        uniques: [{ properties: ["providerId", "providerGroup", "roleId"] }],
    });
