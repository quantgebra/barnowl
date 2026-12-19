import type { EntityManager } from "@mikro-orm/core";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import type { RolePolicy } from "./RolePolicy.ts";
import { AuthError } from "@quantgebra/barnowl-auth/AuthError.ts";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { RoleMappingRecord } from "./RoleMappingRecord.ts";
import { RoleRecord } from "./RoleRecord.ts";
import { OidcProviderRecord } from "@quantgebra/barnowl-auth/oidc/OidcProviderRecord.ts";
import { ProviderGroupRecord } from "@quantgebra/barnowl-auth/ProviderGroupRecord.ts";
import { UserRoleRecord } from "./UserRoleRecord.ts";

// =====================================================================================================================
// what an administrator enters about a role: its name and what it is for
export type RoleInput = {
    name: string;
    description: string;
};

// =====================================================================================================================
// what an administrator enters about a mapping: the people that the provider says are in its group are in the role
export type MappingInput = {
    providerName: string;
    providerGroup: string;
    roleName: string;
};

// =====================================================================================================================
// a provider group that a role is mapped from, as the page shows it
export type MappedFromView = {
    providerName: string;
    providerGroup: string;
};

// =====================================================================================================================
// a role as the administrators' page shows it, with how it is used, which is what decides whether it can be removed
export type RoleView = {
    name: string;
    description: string;
    createdAt: Date;
    isGenerated: boolean;
    memberCount: number;
    ruleCount: number;
    mappedFrom: MappedFromView[];
};

// =====================================================================================================================
// a group that a provider sent, as the page shows it, with the roles that it is mapped to
export type ProviderGroupView = {
    providerName: string;
    name: string;
    lastSeenAt: Date;
    mappedTo: string[];
};

// =====================================================================================================================
// the roles of the server that users are put in and that its rules give permissions to, and the mappings that make
// what a provider calls a group a role of the server. Rules and the roles that administrators give to users can only
// name roles that are here, so that a typo is an error and not a rule that never matches. A person from a provider is
// in the roles that their provider groups are mapped to, and a provider group that is not mapped gives them nothing.
// The server's rules, and the roles that it makes itself, are its own: its policy says how many rules name a role
// and which names it keeps for itself.
export class RoleService {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // starts the roles of a server in the caller's transaction: the role "administrators", whose people always
    // administer the server, is made when there is none, and is never removed. Says whether it was made now, which is
    // when the server is new.
    public static async startUp(entityManager: EntityManager): Promise<boolean> {
        await AuthService.startUp(entityManager);

        const existingAdministrators: RoleRecord | null = await RoleRecord.findByName(
            entityManager,
            RoleRecord.ADMINISTRATORS,
        );
        const result: boolean = existingAdministrators === null;

        await RoleRecord.createMissing(entityManager, [RoleRecord.ADMINISTRATORS]);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the sorted roles that a user is in, read in the caller's transaction: those that an administrator gave directly
    // to the user, and those that the groups from their last provider login are mapped to
    public static async roleNamesOfUser(entityManager: EntityManager, user: UserRecord): Promise<string[]> {
        const result: string[] = await RoleService.roleNamesFor(
            entityManager,
            user,
            user.providerId,
            user.providerGroupNames ?? [],
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the sorted roles that someone is in through a login, read in the caller's transaction: those that an
    // administrator gave them, and those that the groups that their provider sent when they logged in are mapped to
    public static async roleNamesOfLogin(
        entityManager: EntityManager,
        user: UserRecord,
        loginSession: LoginSessionRecord,
    ): Promise<string[]> {
        const result: string[] = await RoleService.roleNamesFor(
            entityManager,
            user,
            loginSession.providerId,
            loginSession.providerGroupNames,
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the sorted roles of a user from their directly assigned roles and any mapped provider groups, read in the
    // caller's transaction
    private static async roleNamesFor(
        entityManager: EntityManager,
        user: UserRecord,
        providerId: string | null,
        providerGroupNames: string[],
    ): Promise<string[]> {
        const givenRoleNames: string[] = await UserRoleRecord.roleNamesByUser(entityManager, user.id);
        let providerRoleNames: string[] = [];

        if (providerId !== null && providerGroupNames.length > 0) {
            providerRoleNames = await RoleMappingRecord.mappedRoleNames(
                entityManager,
                providerId,
                providerGroupNames,
            );
        }

        const result: string[] = [...new Set([...providerRoleNames, ...givenRoleNames])].sort();

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // what the server says about its roles: which ones its rules use, and which names it keeps for itself
    private readonly rolePolicy: RolePolicy;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(rolePolicy: RolePolicy) {
        this.rolePolicy = rolePolicy;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every role with how it is used, read in the caller's transaction; for administrators, whom the server alone lets
    // call it
    public async list(entityManager: EntityManager): Promise<RoleView[]> {
        const result: RoleView[] = [];
        const records: RoleRecord[] = await RoleRecord.listAll(entityManager);
        const mappings: RoleMappingRecord[] = await RoleMappingRecord.listAll(entityManager);
        const providerNames: Map<string, string> = await this.providerNamesIn(entityManager);
        const roleIds: string[] = records.map((record) => record.id);
        const memberCounts: Map<string, number> = await UserRoleRecord.countsByRole(entityManager, roleIds);
        const ruleCounts: Map<string, number> = await this.rolePolicy.ruleCountByRoleName(entityManager);

        for (const record of records) {
            const mappedFrom: MappedFromView[] = mappings
                .filter((mapping) => mapping.roleId === record.id)
                .map((mapping) => ({
                    providerName: providerNames.get(mapping.providerId) ?? mapping.providerId,
                    providerGroup: mapping.providerGroup,
                }))
                .sort((left, right) => left.providerName.localeCompare(right.providerName)
                    || left.providerGroup.localeCompare(right.providerGroup));

            result.push({
                name: record.name,
                description: record.description,
                createdAt: record.createdAt,
                isGenerated: record.isGenerated(),
                memberCount: memberCounts.get(record.id) ?? 0,
                ruleCount: ruleCounts.get(record.name) ?? 0,
                mappedFrom,
            });
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every group that a provider sent, with what it is mapped to, read in the caller's transaction; only for
    // administrators
    public async listProviderGroups(entityManager: EntityManager): Promise<ProviderGroupView[]> {
        const records: ProviderGroupRecord[] = await ProviderGroupRecord.listAll(entityManager);
        const mappings: RoleMappingRecord[] = await RoleMappingRecord.listAll(entityManager);
        const providerNames: Map<string, string> = await this.providerNamesIn(entityManager);
        const roles: RoleRecord[] = await RoleRecord.listAll(entityManager);
        const roleNames: Map<string, string> = new Map(roles.map((role) => [role.id, role.name]));
        const result: ProviderGroupView[] = records
            .map((record) => ({
                providerName: providerNames.get(record.providerId) ?? record.providerId,
                name: record.name,
                lastSeenAt: record.lastSeenAt,
                mappedTo: mappings
                    .filter((mapping) => mapping.providerId === record.providerId)
                    .filter((mapping) => mapping.providerGroup === record.name)
                    .map((mapping) => roleNames.get(mapping.roleId) ?? mapping.roleId)
                    .sort(),
            }))
            .sort((left, right) => left.providerName.localeCompare(right.providerName)
                || left.name.localeCompare(right.name));

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // declares a role, in the caller's transaction
    public async create(entityManager: EntityManager, input: RoleInput): Promise<void> {
        const name: string = RoleRecord.sanitizeRoleNames([input.name])[0] ?? "";

        if (name === "") {
            throw new AuthError("invalid_request", "A role needs a name.");
        }

        if (this.rolePolicy.isReservedRoleName(name)) {
            throw new AuthError(
                "invalid_request",
                `"${name}" is a name that is kept for the roles that the server makes.`,
            );
        }

        const existingRole: RoleRecord | null = await RoleRecord.findByName(entityManager, name);

        if (existingRole !== null) {
            throw new AuthError("conflict", `There is already a role named "${name}".`);
        }

        RoleRecord.create(entityManager, name, input.description.trim(), new Date());
    }

    // -----------------------------------------------------------------------------------------------------------------
    // changes the description of a role that an administrator made, which says what it is for, in the caller's
    // transaction; the server writes the descriptions of the roles that it makes itself, so theirs cannot be changed
    public async changeDescription(
        entityManager: EntityManager,
        name: string,
        description: string,
    ): Promise<void> {
        const trimmedName: string = name.trim();
        const role: RoleRecord | null = await RoleRecord.findByName(entityManager, trimmedName);

        if (role === null) {
            throw new AuthError("not_found", `There is no role named "${trimmedName}".`);
        }

        if (role.isGenerated()) {
            throw new AuthError(
                "invalid_request",
                `The server made "${trimmedName}" and writes its description itself, so it cannot be changed.`,
            );
        }

        role.description = description.trim();
    }

    // -----------------------------------------------------------------------------------------------------------------
    // removes a role that nobody was put in, that no rule names and that nothing is mapped to, in the caller's
    // transaction, querying only the target role's counts rather than hydrating all roles
    public async remove(entityManager: EntityManager, name: string): Promise<void> {
        const trimmedName: string = name.trim();
        const record: RoleRecord | null = await RoleRecord.findByName(entityManager, trimmedName);

        if (record === null) {
            throw new AuthError("not_found", `There is no role named "${trimmedName}".`);
        }

        if (trimmedName === RoleRecord.ADMINISTRATORS) {
            throw new AuthError(
                "conflict",
                `"${trimmedName}" is the role of the administrators, which is always there.`,
            );
        }

        const memberCounts: Map<string, number> = await UserRoleRecord.countsByRole(entityManager, [record.id]);
        const memberCount: number = memberCounts.get(record.id) ?? 0;

        if (memberCount > 0) {
            throw new AuthError(
                "conflict",
                `${memberCount} user(s) are in "${trimmedName}": take them out of it first.`,
            );
        }

        const ruleCounts: Map<string, number> = await this.rolePolicy.ruleCountByRoleName(entityManager);
        const ruleCount: number = ruleCounts.get(record.name) ?? 0;

        if (ruleCount > 0) {
            throw new AuthError("conflict", `${ruleCount} rule(s) name "${trimmedName}": remove them first.`);
        }

        const mappingCounts: Map<string, number> = await RoleMappingRecord.countsByRole(entityManager, [record.id]);
        const mappingCount: number = mappingCounts.get(record.id) ?? 0;

        if (mappingCount > 0) {
            throw new AuthError(
                "conflict",
                `${mappingCount} provider group(s) are mapped to "${trimmedName}": remove the mappings first.`,
            );
        }

        record.delete(entityManager);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // maps a role of a provider to a role of the server, in the caller's transaction: the people that the provider
    // says are in its group are then in this one. The provider group need not have been seen yet.
    public async addMapping(entityManager: EntityManager, input: MappingInput): Promise<void> {
        const providerName: string = input.providerName.trim();
        const providerGroup: string = input.providerGroup.trim();
        const roleName: string = input.roleName.trim();
        const providerRecord: OidcProviderRecord | null = await OidcProviderRecord.findByName(
            entityManager,
            providerName,
        );
        const roleRecord: RoleRecord | null = await RoleRecord.findByName(entityManager, roleName);

        if (providerRecord === null) {
            throw new AuthError("invalid_request", `There is no provider named "${providerName}".`);
        }

        if (providerGroup === "" || providerGroup.length > 256) {
            throw new AuthError("invalid_request", "A provider group is named with up to 256 characters.");
        }

        if (roleRecord === null) {
            throw new AuthError("invalid_request", `There is no role named "${roleName}": add it first.`);
        }

        const existingMapping: RoleMappingRecord | null = await RoleMappingRecord.find(
            entityManager,
            providerRecord.id,
            providerGroup,
            roleRecord.id,
        );

        // a provider group that is mapped to the role already stays as it is
        if (existingMapping === null) {
            RoleMappingRecord.create(entityManager, providerRecord.id, providerGroup, roleRecord.id);
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // takes a mapping away, in the caller's transaction
    public async removeMapping(entityManager: EntityManager, input: MappingInput): Promise<void> {
        const providerName: string = input.providerName.trim();
        const providerGroup: string = input.providerGroup.trim();
        const roleName: string = input.roleName.trim();
        const providerRecord: OidcProviderRecord | null = await OidcProviderRecord.findByName(
            entityManager,
            providerName,
        );
        const roleRecord: RoleRecord | null = await RoleRecord.findByName(entityManager, roleName);
        let mapping: RoleMappingRecord | null = null;

        if (providerRecord !== null && roleRecord !== null) {
            mapping = await RoleMappingRecord.find(
                entityManager,
                providerRecord.id,
                providerGroup,
                roleRecord.id,
            );
        }

        mapping?.delete(entityManager);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the names of the providers by their ids, read in the caller's transaction
    private async providerNamesIn(entityManager: EntityManager): Promise<Map<string, string>> {
        const providers: OidcProviderRecord[] = await OidcProviderRecord.listAll(entityManager);
        const result: Map<string, string> = new Map(providers.map((provider) => [provider.id, provider.name]));

        return result;
    }
}
