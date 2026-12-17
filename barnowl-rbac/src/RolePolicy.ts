import type { EntityManager } from "@mikro-orm/core";

// =====================================================================================================================
// what the server that uses this package says about its roles, which only it knows: which roles its own rules use,
// and which names it keeps for the roles that it makes itself. A server with no rules of its own answers with
// nothing.
export interface RolePolicy {

    // -----------------------------------------------------------------------------------------------------------------
    // how many of the server's own rules name each role, by role name, which keeps a role that is in use from being
    // removed; a role that no rule names may be left out
    ruleCountByRoleName(entityManager: EntityManager): Promise<Map<string, number>>;

    // -----------------------------------------------------------------------------------------------------------------
    // whether a name is kept for the roles that the server makes itself, which administrators cannot make
    isReservedRoleName(name: string): boolean;
}
