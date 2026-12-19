import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { EntitySchema } from "@mikro-orm/core";
import { AuthError } from "../AuthError.ts";
import { AuthEventRecord } from "../AuthEventRecord.ts";
import { LoginSessionRecord } from "../LoginSessionRecord.ts";
import { ProviderGroupRecord } from "../ProviderGroupRecord.ts";
import { UserRecord } from "../UserRecord.ts";
import { PendingLoginRecord } from "./PendingLoginRecord.ts";
import * as oidcProviderSettingsModule from "./OidcProviderSettings.ts";
import type {
    OidcProviderJsonType,
    OidcProviderOption,
    OidcProviderSettings,
} from "./OidcProviderSettings.ts";

// =====================================================================================================================
// the stored settings of one OIDC provider that people can log in through: how to reach it and be known to it, where
// it keeps the things that are called differently by different providers, and the client secret that an administrator
// entered for it. The secret is kept apart from the settings: it is never part of the document of the settings, never
// shown, and only the OIDC side reads and writes it.
export class OidcProviderRecord {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // makes the record of a provider, without a secret, in the caller's transaction
    public static create(
        entityManager: EntityManager,
        provider: OidcProviderJsonType,
        actingUser: UserRecord | null = null,
    ): OidcProviderRecord {
        if (oidcProviderSettingsModule.isReservedProviderName(provider.name)) {
            throw new AuthError("invalid_request", `"${provider.name}" is not a name a provider can have.`);
        }

        const result: OidcProviderRecord = new OidcProviderRecord(crypto.randomUUID(), provider.name);

        result.applySettings(provider);
        entityManager.persist(result);
        AuthEventRecord.create(
            entityManager,
            {
                kind: "provider-created",
                actingUserId: actingUser?.id ?? null,
                detail: {
                    providerName: provider.name,
                    issuer: provider.issuer,
                },
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the providers, in the order of their names
    public static async listAll(entityManager: EntityManager): Promise<OidcProviderRecord[]> {
        const result: OidcProviderRecord[] = await entityManager.find(
            OidcProviderRecord,
            {},
            { orderBy: { name: "asc" } },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // secret-free public sign-in options for every configured provider, ordered by name
    public static async listOptions(entityManager: EntityManager): Promise<OidcProviderOption[]> {
        const records: OidcProviderRecord[] = await OidcProviderRecord.listAll(entityManager);
        const result: OidcProviderOption[] = records.map((record) => record.toOption());

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the provider with the name, null when there is none
    public static async findByName(entityManager: EntityManager, name: string): Promise<OidcProviderRecord | null> {
        const result: OidcProviderRecord | null = await entityManager.findOne(OidcProviderRecord, { name });

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the provider with the id, null when there is none
    public static async findById(entityManager: EntityManager, id: string): Promise<OidcProviderRecord | null> {
        const result: OidcProviderRecord | null = await entityManager.findOne(OidcProviderRecord, { id });

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the id of the provider, which never changes and which the records that refer to the provider hold
    public readonly id: string;
    // what the provider is called in its addresses, which is unique; the address of its callback is registered with
    // the provider, so the pages do not change it
    public readonly name: string;
    // what the provider is called on the login page
    public label: string = "";
    // the issuer of the provider, whose discovery document says where everything else is
    public issuer: string = "";
    // the id that the server is known to the provider by
    public clientId: string = "";
    // what the server asks the provider to tell it about the person
    public scopes: string[] = [];
    // more parameters for the provider's login page, such as an audience
    public authorizeParameters: Record<string, string> = {};
    // the claim that has the groups of the person
    public claimGroups: string = "";
    // the claim that has the user name
    public claimUsername: string = "";
    // the claim that has the name shown
    public claimName: string = "";
    // the claim that has the email address
    public claimEmail: string = "";
    // what logging out does at the provider: none, standard or auth0
    public logout: OidcProviderJsonType["logout"] = "none";
    // whether the provider may be reached without https
    public isInsecureHttpAllowed: boolean = false;
    // the secret that the server is known to the provider by, as an administrator entered it; null until one is
    public clientSecret: string | null = null;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(id: string, name: string) {
        this.id = id;
        this.name = name;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the settings of the record those of the provider, keeping its secret, and records an audit event when an
    // entity manager is supplied
    public changeTo(
        provider: OidcProviderJsonType,
        entityManager?: EntityManager,
        actingUser: UserRecord | null = null,
    ): void {
        this.applySettings(provider);

        if (entityManager !== undefined) {
            AuthEventRecord.create(
                entityManager,
                {
                    kind: "provider-changed",
                    actingUserId: actingUser?.id ?? null,
                    detail: {
                        providerName: this.name,
                        issuer: this.issuer,
                    },
                },
            );
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // removes the provider with its secret, its pending logins, its active login sessions, the groups that it sent,
    // and the provider groups kept on users who logged in through it, in the caller's transaction
    public async delete(entityManager: EntityManager, actingUser: UserRecord | null = null): Promise<void> {
        entityManager.remove(this);
        await PendingLoginRecord.deleteByProvider(entityManager, this.id);
        await ProviderGroupRecord.deleteByProvider(entityManager, this.id);
        await LoginSessionRecord.deleteByProvider(entityManager, this.id);
        await UserRecord.clearProvider(entityManager, this.id);
        AuthEventRecord.create(
            entityManager,
            {
                kind: "provider-deleted",
                actingUserId: actingUser?.id ?? null,
                detail: {
                    providerName: this.name,
                    issuer: this.issuer,
                },
            },
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // keeps the secret that an administrator entered for the provider, in place of the one that was there
    public keepSecret(
        secret: string,
        entityManager?: EntityManager,
        actingUser: UserRecord | null = null,
    ): void {
        this.clientSecret = secret;

        if (entityManager !== undefined) {
            AuthEventRecord.create(
                entityManager,
                {
                    kind: "provider-changed",
                    actingUserId: actingUser?.id ?? null,
                    detail: {
                        providerName: this.name,
                        issuer: this.issuer,
                    },
                },
            );
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether the provider has a secret
    public hasSecret(): boolean {
        const result: boolean = this.clientSecret !== null && this.clientSecret !== "";

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // secret-free public sign-in button metadata for this provider
    public toOption(): OidcProviderOption {
        const result: OidcProviderOption = {
            id: this.id,
            name: this.name,
            label: this.label,
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the provider document as written by administrators, without its secret
    public toJson(): OidcProviderJsonType {
        const result: OidcProviderJsonType = {
            name: this.name,
            label: this.label,
            issuer: this.issuer,
            clientId: this.clientId,
            scopes: [...this.scopes],
            authorizeParameters: { ...this.authorizeParameters },
            claims: {
                groups: this.claimGroups,
                username: this.claimUsername,
                name: this.claimName,
                email: this.claimEmail,
            },
            logout: this.logout,
            isInsecureHttpAllowed: this.isInsecureHttpAllowed,
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the provider that the record stands for, as the server uses it, with its secret
    public toSettings(): OidcProviderSettings {
        const result: OidcProviderSettings = {
            ...this.toJson(),
            id: this.id,
            clientSecret: this.clientSecret,
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // copies the non-secret fields of a validated provider document onto this record
    private applySettings(provider: OidcProviderJsonType): void {
        this.label = provider.label;
        this.issuer = provider.issuer;
        this.clientId = provider.clientId;
        this.scopes = [...provider.scopes];
        this.authorizeParameters = { ...provider.authorizeParameters };
        this.claimGroups = provider.claims.groups;
        this.claimUsername = provider.claims.username;
        this.claimName = provider.claims.name;
        this.claimEmail = provider.claims.email;
        this.logout = provider.logout;
        this.isInsecureHttpAllowed = provider.isInsecureHttpAllowed;
    }
}

// =====================================================================================================================
// how the settings of an OIDC provider are stored: one row for each provider
export const OidcProviderRecordSchema: EntitySchema<OidcProviderRecord> =
    new EntitySchema<OidcProviderRecord>({
        class: OidcProviderRecord,
        tableName: "oidc_provider",
        properties: {
            id: {
                type: "string",
                primary: true,
            },
            name: {
                type: "string",
                unique: true,
            },
            label: { type: "string" },
            issuer: { type: "text" },
            clientId: { type: "string" },
            scopes: { type: "json" },
            authorizeParameters: { type: "json" },
            claimGroups: { type: "string" },
            claimUsername: { type: "string" },
            claimName: { type: "string" },
            claimEmail: { type: "string" },
            logout: { type: "string" },
            isInsecureHttpAllowed: {
                type: "boolean",
                default: false,
            },
            clientSecret: {
                type: "text",
                nullable: true,
            },
        },
    });
