import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import { AuthError } from "@quantgebra/barnowl-auth/AuthError.ts";

// =====================================================================================================================
// a role name: letters, digits and a few separators, so that it can be written in a form and a rule
const ROLE_NAME_REGEXP: RegExp = /^[A-Za-z0-9._:-]{1,64}$/;

// =====================================================================================================================
// the stored record of a role: a name that rules give permissions to and that users are put in. Roles are the
// server's own. What a provider calls a group is a provider group, which is mapped to roles of the server. Rules and
// the roles that administrators give to users can only name roles that exist. A role is known by its id, which the
// records that refer to it hold, so that its name can change.
export class RoleRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // the role whose people always administer the server, which the first administrator is put in; it is always there
    public static readonly ADMINISTRATORS: string = "administrators";

    // -----------------------------------------------------------------------------------------------------------------
    // the role names in a list as they are, trimmed, without empty ones and doubles; a name that is not one is an error
    public static sanitizeRoleNames(roleNames: string[]): string[] {
        const result: string[] = [];
        const trimmedRoleNames: string[] = roleNames.map((item) => item.trim()).filter((item) => item !== "");

        for (const roleName of trimmedRoleNames) {
            if (!ROLE_NAME_REGEXP.test(roleName)) {
                throw new AuthError(
                    "invalid_request",
                    `"${roleName}" is not a role name: use letters, digits and . _ : - only, up to 64 characters.`,
                );
            }

            if (!result.includes(roleName)) {
                result.push(roleName);
            }
        }

        result.sort();

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether a name can be a role's
    public static isValidRoleName(name: string): boolean {
        const result: boolean = ROLE_NAME_REGEXP.test(name);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes a role in the transaction, which inserts it when it commits
    public static create(
        entityManager: EntityManager,
        name: string,
        description: string,
        createdAt: Date,
        generatedKind: string | null = null,
        generatedSubject: string | null = null,
    ): RoleRecord {
        const result: RoleRecord = new RoleRecord(
            crypto.randomUUID(),
            name,
            description,
            createdAt,
            generatedKind,
            generatedSubject,
        );

        entityManager.persist(result);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the role with the name, null when there is none
    public static async findByName(entityManager: EntityManager, name: string): Promise<RoleRecord | null> {
        const result: RoleRecord | null = await entityManager.findOne(RoleRecord, { name });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the roles with the names, in no particular order; a name that no role has is left out
    public static async listByNames(entityManager: EntityManager, names: string[]): Promise<RoleRecord[]> {
        let result: RoleRecord[] = [];
        const uniqueNames: string[] = [...new Set(names)];

        if (uniqueNames.length > 0) {
            result = await entityManager.find(RoleRecord, { name: { $in: uniqueNames } });
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the roles with the names, in no particular order; a name that no role has is an error that the person can read
    public static async listByNamesOrRefuse(entityManager: EntityManager, names: string[]): Promise<RoleRecord[]> {
        const result: RoleRecord[] = await RoleRecord.listByNames(entityManager, names);
        const foundNames: Set<string> = new Set(result.map((role) => role.name));
        const missingNames: string[] = names.filter((name) => !foundNames.has(name));

        if (missingNames.length > 0) {
            const quotedNames: string = missingNames.map((name) => `"${name}"`).join(", ");

            throw new AuthError("invalid_request", `There is no role named ${quotedNames}: add it on the Roles page.`);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the roles with the ids, in no particular order; an id that no role has is left out
    public static async listByIds(entityManager: EntityManager, ids: string[]): Promise<RoleRecord[]> {
        let result: RoleRecord[] = [];
        const uniqueIds: string[] = [...new Set(ids)];

        if (uniqueIds.length > 0) {
            result = await entityManager.find(RoleRecord, { id: { $in: uniqueIds } });
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // every role, by name
    public static async listAll(entityManager: EntityManager): Promise<RoleRecord[]> {
        const records: RoleRecord[] = await entityManager.find(RoleRecord, {});
        const result: RoleRecord[] = [...records].sort((left, right) => left.name.localeCompare(right.name));

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the roles among the given names that the server made, which are given what they were made for
    public static async listGenerated(entityManager: EntityManager, names: string[]): Promise<RoleRecord[]> {
        let result: RoleRecord[] = [];
        const uniqueNames: string[] = [...new Set(names)];

        if (uniqueNames.length > 0) {
            result = await entityManager.find(
                RoleRecord,
                {
                    name: { $in: uniqueNames },
                    generatedKind: { $ne: null },
                },
            );
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the names among the given ones that no role has
    public static async missingNames(entityManager: EntityManager, names: string[]): Promise<string[]> {
        const records: RoleRecord[] = await RoleRecord.listByNames(entityManager, names);
        const matchingRoleNames: Set<string> = new Set(records.map((record) => record.name));
        const result: string[] = names.filter((name) => !matchingRoleNames.has(name));

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the roles among the given names that there are not yet; a name may be given more than once
    public static async createMissing(entityManager: EntityManager, names: string[]): Promise<void> {
        const now: Date = new Date();
        const distinctNames: string[] = [...new Set(names)];
        const namesToCreate: string[] = await RoleRecord.missingNames(entityManager, distinctNames);

        for (const name of namesToCreate) {
            RoleRecord.create(entityManager, name, "", now);
        }
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the id of the role, which never changes and which the records that refer to the role hold
    public readonly id: string;
    // name of the role, as it is written in rules and shown, which is unique
    public name: string;
    // what the role is for, for administrators to read
    public description: string;
    // when the role was declared
    public readonly createdAt: Date;
    // the kind of thing that the server made the role for, null for a role that an administrator made. This package
    // only keeps it: the server that made the role decides what it is given.
    public readonly generatedKind: string | null;
    // the id of the thing that the role was made for, null when there is none
    public readonly generatedSubject: string | null;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(
        id: string,
        name: string,
        description: string,
        createdAt: Date,
        generatedKind: string | null = null,
        generatedSubject: string | null = null,
    ) {
        this.id = id;
        this.name = name;
        this.description = description;
        this.createdAt = createdAt;
        this.generatedKind = generatedKind;
        this.generatedSubject = generatedSubject;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether the server made the role, and so decides what it is given
    public isGenerated(): boolean {
        const result: boolean = this.generatedKind !== null && this.generatedSubject !== null;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // removes the role; the users who were put in it, the mappings to it and the rules that name it are not looked at
    public delete(entityManager: EntityManager): void {
        entityManager.remove(this);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // gives the role another name; the users in it and the provider groups that are mapped to it refer to it by its id,
    // and so go on being in it and mapped to it
    public rename(name: string): void {
        this.name = name;
    }
}

// =====================================================================================================================
// how roles are stored: one row for each role
export const RoleRecordSchema: EntitySchema<RoleRecord> =
    new EntitySchema<RoleRecord>({
        class: RoleRecord,
        tableName: "auth_role",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            name: {
                type: "string",
                unique: true,
            },
            description: {
                type: "text",
                default: "",
            },
            createdAt: { type: "Date" },
            generatedKind: {
                type: "string",
                nullable: true,
            },
            generatedSubject: {
                type: "string",
                nullable: true,
            },
        },
    });
