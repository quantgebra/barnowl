import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import { RoleRecord } from "./RoleRecord.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";

// =====================================================================================================================
// the stored record of a role that an administrator put a user in, which refers to the role by its id. The groups that
// a provider says a user is in are not stored: they come with each login.
export class UserRoleRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // puts the user in the role
    public static create(entityManager: EntityManager, userId: string, roleId: string): UserRoleRecord {
        const result: UserRoleRecord = new UserRoleRecord(crypto.randomUUID(), userId, roleId);

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the names of the roles that an administrator put the user in, sorted
    public static async roleNamesByUser(entityManager: EntityManager, userId: string): Promise<string[]> {
        const records: UserRoleRecord[] = await entityManager.find(UserRoleRecord, { userId });
        const roles: RoleRecord[] = await RoleRecord.listByIds(entityManager, records.map((record) => record.roleId));
        const result: string[] = roles.map((role) => role.name).sort();

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the names of the roles that an administrator put each of the users in, sorted, by user id, read in two queries
    // however many users there are; a user in no role has an empty list
    public static async roleNamesByUsers(
        entityManager: EntityManager,
        userIds: string[],
    ): Promise<Map<string, string[]>> {
        const result: Map<string, string[]> = new Map(userIds.map((userId) => [userId, []]));
        let records: UserRoleRecord[] = [];

        if (userIds.length > 0) {
            records = await entityManager.find(UserRoleRecord, { userId: { $in: userIds } });
        }

        const roles: RoleRecord[] = await RoleRecord.listByIds(entityManager, records.map((record) => record.roleId));
        const roleNames: Map<string, string> = new Map(roles.map((role) => [role.id, role.name]));

        for (const record of records) {
            const roleName: string | undefined = roleNames.get(record.roleId);

            if (roleName !== undefined) {
                result.get(record.userId)?.push(roleName);
            }
        }

        for (const names of result.values()) {
            names.sort();
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // how many users an administrator put in each of the roles, by role id, read in one query; a role that nobody is
    // in counts none
    public static async countsByRole(entityManager: EntityManager, roleIds: string[]): Promise<Map<string, number>> {
        const result: Map<string, number> = new Map(roleIds.map((roleId) => [roleId, 0]));
        let records: UserRoleRecord[] = [];

        if (roleIds.length > 0) {
            records = await entityManager.find(UserRoleRecord, { roleId: { $in: roleIds } });
        }

        for (const record of records) {
            result.set(record.roleId, (result.get(record.roleId) ?? 0) + 1);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the roles of the user exactly the given ones
    public static async setUserRoles(
        entityManager: EntityManager,
        user: UserRecord,
        roles: RoleRecord[],
    ): Promise<void> {
        const currentUserRoles: UserRoleRecord[] = await entityManager.find(UserRoleRecord, { userId: user.id });
        const unchangedRoles: Set<RoleRecord> = new Set();

        // delete unwanted UserRoles
        for (const currentUserRole of currentUserRoles) {
            const wantedRole: RoleRecord | undefined = roles.find((role) => role.id === currentUserRole.roleId);

            // current UserRole in wanted list
            if (wantedRole !== undefined) {
                // add it to unchanged list
                unchangedRoles.add(wantedRole);
            }
            // current UserRole NOT in wanted list
            else {
                // delete the UserRole
                currentUserRole.delete(entityManager);
            }
        }

        // add new UserRoles
        for (const role of roles) {
            if (!unchangedRoles.has(role)) {
                UserRoleRecord.create(entityManager, user.id, role.id);
            }
        }
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the id of the record
    public readonly id: string;
    // id of the user
    public readonly userId: string;
    // id of the role
    public readonly roleId: string;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(id: string, userId: string, roleId: string) {
        this.id = id;
        this.userId = userId;
        this.roleId = roleId;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // takes the user out of the role
    public delete(entityManager: EntityManager): void {
        entityManager.remove(this);
    }
}

// =====================================================================================================================
// how the roles of users are stored: one row for each role of each user, which a user has at most once
export const UserRoleRecordSchema: EntitySchema<UserRoleRecord> =
    new EntitySchema<UserRoleRecord>({
        class: UserRoleRecord,
        tableName: "app_user_role",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            userId: {
                type: "string",
                index: true,
            },
            roleId: {
                type: "string",
                index: true,
            },
        },
        uniques: [{ properties: ["userId", "roleId"] }],
    });
