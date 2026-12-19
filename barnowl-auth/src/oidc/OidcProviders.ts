import type { EntityManager } from "@mikro-orm/core";
import * as tokenSecretsModule from "../TokenSecrets.ts";
import { OidcProvider } from "./OidcProvider.ts";
import { OidcProviderRecord } from "./OidcProviderRecord.ts";
import type { OidcProviderSettings } from "./OidcProviderSettings.ts";

// =====================================================================================================================
// a cached OidcProvider instance paired with its database id and secret-hashed settings fingerprint
type CachedOidcProvider = {
    provider: OidcProvider;
    providerId: string;
    fingerprint: string;
};

// =====================================================================================================================
// the OIDC providers of the server, found by name, which is what their addresses contain. A provider's settings are
// read from the database each time it is looked for, in the caller's transaction, which ends before the handler asks
// the provider anything; a provider is made again when its settings changed, so that a change takes effect at once,
// and is kept while they did not, so that what it found out about the provider is not asked again.
export class OidcProviders {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // builds a comparison fingerprint for provider settings without holding raw clientSecret in the serialized text
    private static fingerprintOf(settings: OidcProviderSettings): string {
        const secretDigest: string | null = settings.clientSecret === null
            ? null
            : tokenSecretsModule.hashToken(settings.clientSecret);
        const result: string = JSON.stringify({
            ...settings,
            clientSecret: secretDigest,
        });

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the providers that were made, by name, each with what its settings were when it was made
    private readonly madeProviders: Map<string, CachedOidcProvider> = new Map();

    // -----------------------------------------------------------------------------------------------------------------
    // the provider with the name as the database keeps it, read in the caller's transaction; undefined when there is
    // none
    public async find(entityManager: EntityManager, name: string): Promise<OidcProvider | undefined> {
        const record: OidcProviderRecord | null = await OidcProviderRecord.findByName(entityManager, name);
        const settings: OidcProviderSettings | undefined = record?.toSettings();

        if (settings === undefined) {
            this.forget(name);
        }

        const result: OidcProvider | undefined = this.providerOf(settings);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the provider with the id as the database keeps it, such as the one that a login was made through, read in the
    // caller's transaction; undefined when there is none
    public async findById(entityManager: EntityManager, id: string): Promise<OidcProvider | undefined> {
        const record: OidcProviderRecord | null = await OidcProviderRecord.findById(entityManager, id);
        const settings: OidcProviderSettings | undefined = record?.toSettings();

        if (settings === undefined) {
            this.deleteCachedById(id);
        }

        const result: OidcProvider | undefined = this.providerOf(settings);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // immediately evicts any cached OidcProvider instance for the given provider name
    public forget(name: string): void {
        this.madeProviders.delete(name);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the provider that the settings make, the one that was made before while they have not changed
    private providerOf(settings: OidcProviderSettings | undefined): OidcProvider | undefined {
        let result: OidcProvider | undefined = undefined;

        if (settings !== undefined) {
            const fingerprint: string = OidcProviders.fingerprintOf(settings);
            const madeProvider: CachedOidcProvider | undefined = this.madeProviders.get(settings.name);

            if (madeProvider !== undefined && madeProvider.fingerprint === fingerprint) {
                result = madeProvider.provider;
            }
            else {
                result = new OidcProvider(settings);
                this.madeProviders.set(
                    settings.name,
                    {
                        provider: result,
                        providerId: settings.id,
                        fingerprint,
                    },
                );
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets any cached provider instance whose record id was removed from the database
    private deleteCachedById(providerId: string): void {
        for (const [name, cached] of this.madeProviders.entries()) {
            if (cached.providerId === providerId) {
                this.madeProviders.delete(name);
            }
        }
    }
}
