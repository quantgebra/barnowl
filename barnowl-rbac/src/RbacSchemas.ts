import type { EntitySchema } from "@mikro-orm/core";
import { RoleMappingRecordSchema } from "./RoleMappingRecord.ts";
import { RoleRecordSchema } from "./RoleRecord.ts";
import { UserRoleRecordSchema } from "./UserRoleRecord.ts";

// =====================================================================================================================
// how every record of this package is stored: the roles, the users that were put in them, and the mappings that make a
// provider's group a role. A server registers these with the schemas of @quantgebra/barnowl-auth and whatever else its
// database keeps.
export const RBAC_SCHEMAS: EntitySchema[] = [
    RoleRecordSchema,
    UserRoleRecordSchema,
    RoleMappingRecordSchema,
];
