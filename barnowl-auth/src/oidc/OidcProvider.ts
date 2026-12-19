import * as client from "openid-client";
import type { ExternalIdentity } from "./ExternalIdentity.ts";
import type { OidcProviderSettings } from "./OidcProviderSettings.ts";
import * as claimPathsModule from "./ClaimPaths.ts";

// =====================================================================================================================
// what has to be remembered between sending a person to a provider and their coming back: the secrets and exact
// redirect URI that tie the answer to the authorization request that was made
export type PendingLogin = {
    state: string;
    nonce: string;
    verifier: string;
    redirectUri?: string;
};

// =====================================================================================================================
// where to send a person to log in, and what to remember about it
export type LoginStart = {
    url: string;
    pendingLogin: PendingLogin;
};

// =====================================================================================================================
// one OIDC provider that people can log in through. It does the standard things: finds out about the provider from its
// discovery document, sends people to log in with the authorization code flow with PKCE, a state and a nonce, and
// checks the ID token that comes back: its issuer, audience, expiry and nonce, and its signature, against the keys that
// the provider publishes at the jwks_uri of its discovery document. What differs between providers, such as where the
// groups are in the token, comes from the settings; the tokens are used once and thrown away.
export class OidcProvider {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // what is known about the provider from the auth settings
    public readonly settings: OidcProviderSettings;
    // what the provider's discovery document said, which is fetched the first time it is needed and kept
    private discovered: Promise<client.Configuration> | null = null;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(settings: OidcProviderSettings) {
        this.settings = settings;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // finds out whether the provider can be used: its discovery document is fetched with the client id and the secret
    // that the settings name, which fails when the address is wrong, the provider cannot be reached, or the secret is
    // not there
    public async check(): Promise<void> {
        await this.configuration();
    }

    // -----------------------------------------------------------------------------------------------------------------
    // where to send a person to log in, which brings them back to the redirect address, and what to remember until they
    // do
    public async begin(redirectUri: string): Promise<LoginStart> {
        const configuration: client.Configuration = await this.configuration();
        const verifier: string = client.randomPKCECodeVerifier();
        const pendingLogin: PendingLogin = {
            state: client.randomState(),
            nonce: client.randomNonce(),
            verifier,
            redirectUri,
        };
        const codeChallenge: string = await client.calculatePKCECodeChallenge(verifier);
        const url: URL = client.buildAuthorizationUrl(
            configuration,
            {
                ...this.settings.authorizeParameters,
                redirect_uri: redirectUri,
                scope: this.settings.scopes.join(" "),
                code_challenge: codeChallenge,
                code_challenge_method: "S256",
                state: pendingLogin.state,
                nonce: pendingLogin.nonce,
            },
        );
        const result: LoginStart = {
            url: url.toString(),
            pendingLogin,
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // completes a login: exchanges the code in the address the provider sent the person back to for tokens using the
    // stored redirectUri from begin(), checks them, and says who the person is in the terms of this server.
    public async finish(callbackUrl: string, pendingLogin: PendingLogin): Promise<ExternalIdentity> {
        const configuration: client.Configuration = await this.configuration();
        const grantUrl: URL = this.resolveGrantUrl(callbackUrl, pendingLogin);
        const tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers =
            await client.authorizationCodeGrant(
                configuration,
                grantUrl,
                {
                    pkceCodeVerifier: pendingLogin.verifier,
                    expectedState: pendingLogin.state,
                    expectedNonce: pendingLogin.nonce,
                    idTokenExpected: true,
                },
            );
        const claims: Record<string, unknown> = { ...(tokens.claims() ?? {}) };
        const subject: string | undefined = claimPathsModule.claimText(claims, "sub");
        const paths: OidcProviderSettings["claims"] = this.settings.claims;

        if (subject === undefined) {
            throw new Error(`The provider "${this.settings.name}" did not say who logged in.`);
        }

        const email: string | undefined = claimPathsModule.claimText(claims, paths.email);
        const username: string = claimPathsModule.claimText(claims, paths.username) ?? email ?? subject;
        const result: ExternalIdentity = {
            issuer: this.settings.issuer,
            subject,
            username,
            displayName: claimPathsModule.claimText(claims, paths.name) ?? username,
            email: email ?? null,
            groupNames: claimPathsModule.claimList(claims, paths.groups),
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // where to send a person who logged out, so that the provider ends its own login too, according to the settings;
    // null when logging out of this server is all that is done
    public async logoutUrl(returnTo: string): Promise<string | null> {
        let result: string | null = null;

        if (this.settings.logout === "standard") {
            const configuration: client.Configuration = await this.configuration();
            const endpoint: string | undefined = configuration.serverMetadata().end_session_endpoint;

            if (endpoint !== undefined) {
                const url: URL = new URL(endpoint);

                url.searchParams.set("client_id", this.settings.clientId);
                url.searchParams.set("post_logout_redirect_uri", returnTo);
                result = url.toString();
            }
        }
        else if (this.settings.logout === "auth0") {
            const url: URL = new URL("/v2/logout", this.settings.issuer);

            url.searchParams.set("client_id", this.settings.clientId);
            url.searchParams.set("returnTo", returnTo);
            result = url.toString();
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // combines the stored redirectUri from begin() with the incoming callback query string when stored
    private resolveGrantUrl(callbackUrl: string, pendingLogin: PendingLogin): URL {
        const incomingUrl: URL = new URL(callbackUrl);
        let result: URL = incomingUrl;

        if (pendingLogin.redirectUri !== undefined && pendingLogin.redirectUri !== "") {
            result = new URL(pendingLogin.redirectUri);
            result.search = incomingUrl.search;
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the provider's configuration. A provider that cannot be reached is tried again the next time and not remembered
    // as unreachable.
    private async configuration(): Promise<client.Configuration> {
        if (this.discovered === null) {
            // openid-client checks the signature of the ID token only when asked to, since the token comes over TLS
            // from the provider itself; it is checked anyway, so that a token is trusted only if the provider made it
            const execute: Array<(configuration: client.Configuration) => void> = [client.enableNonRepudiationChecks];

            if (this.settings.isInsecureHttpAllowed) {
                execute.push(client.allowInsecureRequests);
            }

            const options: client.DiscoveryRequestOptions = { execute };

            this.discovered = client.discovery(
                new URL(this.settings.issuer),
                this.settings.clientId,
                this.clientSecret(),
                undefined,
                options,
            );
            this.discovered.catch(() => {
                this.discovered = null;
            });
        }

        const result: client.Configuration = await this.discovered;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the secret that the provider knows this server by; one that has not been entered is an error that says where it
    // is entered
    private clientSecret(): string {
        const result: string = this.settings.clientSecret ?? "";

        if (result === "") {
            throw new Error(
                `The OIDC provider "${this.settings.name}" has no client secret. An administrator enters it on the `
                + "Authentication page.",
            );
        }

        return result;
    }
}
