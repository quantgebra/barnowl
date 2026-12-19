import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "../AuthError.ts";
import type { UserRecord } from "../UserRecord.ts";
import type { OidcProvider } from "./OidcProvider.ts";
import { OidcProviderRecord } from "./OidcProviderRecord.ts";
import * as oidcProviderSettingsModule from "./OidcProviderSettings.ts";
import type { OidcProviderJsonType } from "./OidcProviderSettings.ts";
import type { OidcProviders } from "./OidcProviders.ts";

// =====================================================================================================================
// outcome of testing an OIDC provider's discovery document and configured client secret
export type ProviderCheck = {
    hasWorked: boolean;
    message: string;
};

// =====================================================================================================================
// manages configured OIDC providers and evicts cached discovery clients when settings change
export class OidcSettings {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // verifies a loaded OidcProvider outside any database transaction so network discovery never holds a DB connection
    public static async checkProvider(provider: OidcProvider): Promise<ProviderCheck> {
        let result: ProviderCheck = {
            hasWorked: true,
            message: "The provider can be used.",
        };

        try {
            await provider.check();
        }
        catch (error) {
            result = {
                hasWorked: false,
                message: error instanceof Error ? error.message : String(error),
            };
        }

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // cached OIDC provider client registry
    private readonly providers: OidcProviders;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(providers: OidcProviders) {
        this.providers = providers;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // adds a new OIDC provider with its required client secret in the caller's transaction
    public async addProvider(
        entityManager: EntityManager,
        provider: OidcProviderJsonType,
        clientSecret: string,
        actingUser: UserRecord | null = null,
    ): Promise<OidcProviderRecord> {
        if (oidcProviderSettingsModule.isReservedProviderName(provider.name)) {
            throw new AuthError("invalid_request", `"${provider.name}" is not a name a provider can have.`);
        }

        const existing: OidcProviderRecord | null = await OidcProviderRecord.findByName(entityManager, provider.name);

        if (existing !== null) {
            throw new AuthError("conflict", `There is already a provider named "${provider.name}".`);
        }

        const trimmedSecret: string = clientSecret.trim();

        if (trimmedSecret === "") {
            throw new AuthError("invalid_request", "Enter the client secret of the provider.");
        }

        const result: OidcProviderRecord = OidcProviderRecord.create(entityManager, provider, actingUser);

        result.keepSecret(trimmedSecret);
        this.providers.forget(provider.name);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // updates an existing OIDC provider's settings (and optionally rotates its client secret when non-empty)
    public async updateProvider(
        entityManager: EntityManager,
        provider: OidcProviderJsonType,
        clientSecret: string | null = null,
        actingUser: UserRecord | null = null,
    ): Promise<OidcProviderRecord> {
        const result: OidcProviderRecord | null = await OidcProviderRecord.findByName(entityManager, provider.name);

        if (result === null) {
            throw new AuthError("not_found", "There is no such provider.");
        }

        result.changeTo(provider, entityManager, actingUser);

        const trimmedSecret: string = clientSecret?.trim() ?? "";

        if (trimmedSecret !== "") {
            result.keepSecret(trimmedSecret);
        }

        this.providers.forget(provider.name);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // removes an OIDC provider, its sessions, pending logins, and groups in the caller's transaction
    public async removeProvider(
        entityManager: EntityManager,
        providerName: string,
        actingUser: UserRecord | null = null,
    ): Promise<void> {
        const trimmedName: string = providerName.trim();
        const existing: OidcProviderRecord | null = await OidcProviderRecord.findByName(entityManager, trimmedName);

        if (existing === null) {
            throw new AuthError("not_found", "There is no such provider.");
        }

        await existing.delete(entityManager, actingUser);
        this.providers.forget(trimmedName);
    }
}
