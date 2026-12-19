import { test } from "vitest";
import * as assert from "node:assert/strict";
import * as claimPathsModule from "@quantgebra/barnowl-auth/oidc/ClaimPaths.ts";
import { OidcProvider } from "@quantgebra/barnowl-auth/oidc/OidcProvider.ts";
import * as oidcProviderSettingsModule from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import type { OidcProviderSettings } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";

test("claims are found by name or by path", claimsAreFoundByNameOrByPath);
test("a provider has defaults and keeps its secret apart", aProviderHasDefaultsAndItsSecretApart);
test("a provider with a mistake is refused", aProviderWithAMistakeIsRefused);

// =====================================================================================================================
function claimsAreFoundByNameOrByPath(): void {
    const claims: Record<string, unknown> = {
        groups: ["a", "b", 3],
        "https://example.test/roles": ["admin"],
        realm: { access: { roles: "owner" } },
        name: "  Alice  ",
        empty: " ",
    };

    assert.deepEqual(claimPathsModule.claimList(claims, "groups"), ["a", "b"]);
    assert.deepEqual(claimPathsModule.claimList(claims, "https://example.test/roles"), ["admin"]);
    assert.deepEqual(claimPathsModule.claimList(claims, "realm.access.roles"), ["owner"]);
    assert.deepEqual(claimPathsModule.claimList(claims, "nothing"), []);
    assert.equal(claimPathsModule.claimText(claims, "name"), "Alice");
    assert.equal(claimPathsModule.claimText(claims, "empty"), undefined);
    assert.equal(claimPathsModule.claimText(claims, "realm.access.roles"), "owner");
}

// =====================================================================================================================
// the settings that a document of one provider stands for, checked as the page of the settings checks what is entered,
// with the secret that the database keeps for it
function providerOf(providerJson: unknown, secret: string | null = null): OidcProviderSettings {
    const result: OidcProviderSettings = {
        ...oidcProviderSettingsModule.parseOidcProviderJson(providerJson),
        id: "provider-1",
        clientSecret: secret,
    };

    return result;
}

// =====================================================================================================================
async function aProviderHasDefaultsAndItsSecretApart(): Promise<void> {
    const document: Record<string, unknown> = {
        name: "auth0",
        label: "Company login",
        issuer: "https://tenant.auth0.com/",
        clientId: "id",
        claims: { groups: "https://example.test/roles" },
        logout: "auth0",
    };
    const withoutSecret: OidcProviderSettings = providerOf(document);

    assert.equal(withoutSecret.logout, "auth0");
    assert.deepEqual(withoutSecret.scopes, ["openid", "profile", "email"]);
    assert.deepEqual(withoutSecret.authorizeParameters, {});
    assert.equal(withoutSecret.claims.groups, "https://example.test/roles");
    assert.equal(withoutSecret.claims.username, "preferred_username");
    assert.equal(withoutSecret.isInsecureHttpAllowed, false);
    await assert.rejects(
        new OidcProvider(withoutSecret).check(),
        /has no client secret. An administrator enters it on the Authentication page/,
    );
    assert.equal(providerOf(document, "the-secret").clientSecret, "the-secret");
}

// =====================================================================================================================
function aProviderWithAMistakeIsRefused(): void {
    const provider: Record<string, unknown> = {
        name: "one",
        label: "One",
        issuer: "https://one.example.test/",
        clientId: "id",
    };
    const refuse: (providerJson: object, message: RegExp) => void = (providerJson: object, message: RegExp) => {
        assert.throws(() => providerOf(providerJson), message);
    };

    refuse({ ...provider, name: "Bad Name" }, /Invalid provider: name/);
    refuse({ ...provider, name: "local" }, /reserved/);
    refuse({ ...provider, name: "service" }, /reserved/);
    refuse({ ...provider, name: "api-key" }, /reserved/);
    refuse({ ...provider, issuer: "not an address" }, /issuer/);
    refuse({ ...provider, unknown: 1 }, /Unrecognized key: "unknown"/);

    // the secret is never part of the settings, however it is written
    refuse({ ...provider, clientSecretEnv: "SECRET" }, /Unrecognized key: "clientSecretEnv"/);
    refuse({ ...provider, clientSecret: "secret" }, /Unrecognized key: "clientSecret"/);
}
