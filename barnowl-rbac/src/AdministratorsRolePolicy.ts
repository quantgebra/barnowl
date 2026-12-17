import type { EntityManager } from "@mikro-orm/core";
import type { RolePolicy } from "./RolePolicy.ts";

// =====================================================================================================================
// the policy of a server that has no rules of its own about roles: no rule names a role, and every name can be a
// role's. Its administrators are the people in the role "administrators", which the first administrator is put in.
export class AdministratorsRolePolicy implements RolePolicy {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    public async ruleCountByRoleName(entityManager: EntityManager): Promise<Map<string, number>> {
        return new Map();
    }

    // -----------------------------------------------------------------------------------------------------------------
    public isReservedRoleName(name: string): boolean {
        return false;
    }
}
