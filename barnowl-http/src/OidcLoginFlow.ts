import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";
import type { ExternalIdentity } from "@quantgebra/barnowl-auth/oidc/ExternalIdentity.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { OidcAuthentication } from "@quantgebra/barnowl-auth/oidc/OidcAuthentication.ts";
import type { LoginStart, OidcProvider } from "@quantgebra/barnowl-auth/oidc/OidcProvider.ts";
import type { OidcProviderSettings } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import { PendingLoginRecord } from "@quantgebra/barnowl-auth/oidc/PendingLoginRecord.ts";
import * as requestEntityManagersModule from "./RequestEntityManagers.ts";
import * as requestOriginModule from "./RequestOrigin.ts";
import type { SessionCookie } from "./SessionCookie.ts";
import type { OidcProviders } from "@quantgebra/barnowl-auth/oidc/OidcProviders.ts";

// =====================================================================================================================
// how long a person has to log in at a provider and come back
const LOGIN_MINUTES: number = 10;

// =====================================================================================================================
// a provider and the stored login that was started at it
type ProviderAndPendingLogin = {
    provider: OidcProvider;
    pendingLogin: PendingLoginRecord;
};

// =====================================================================================================================
// how a login or dry-run inspection through a provider ended
export type OidcLoginOutcome =
    | {
        kind: "logged-in";
        nextPath: string;
    }
    | {
        kind: "failed";
        message: string;
    }
    | {
        kind: "inspected";
        providerSettings: OidcProviderSettings;
        identity: ExternalIdentity;
    }
    | {
        kind: "inspect-failed";
        providerName: string;
        detail: string;
    };

// =====================================================================================================================
// logging in through an OIDC provider, without the pages: sending the person to the provider, and, when the provider
// sends them back to the callback under the base path, checking its proof, making the login session and setting its
// cookie, or returning the verified claims without replacing an administrator's session during a dry-run inspection.
export class OidcLoginFlow {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // what a person is told when the provider sends back a login that this server did not start, for that provider, or
    // that took too long, or when the provider has been removed since
    private static readonly NOT_STARTED_HERE: string = "The login was not started here, or took too long. Try again.";
    // the internal marker stored in nextPath for an administrator dry-run claim inspection (never starts with "/", so
    // an ordinary ?next= query parameter cannot produce it)
    private static readonly INSPECT_NEXT_PATH: string = "__oidc_inspect__";

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the providers
    private readonly providers: OidcProviders;
    // logging in through a provider, which makes the login session
    private readonly oidcAuthentication: OidcAuthentication;
    // the cookie that carries the secret of a login
    private readonly sessionCookie: SessionCookie;
    // where the server mounts the redirects, such as /auth/oidc; the callback of a provider is under it, at
    // {basePath}/{name}/callback
    private readonly basePath: string;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(
        providers: OidcProviders,
        oidcAuthentication: OidcAuthentication,
        sessionCookie: SessionCookie,
        basePath: string,
    ) {
        this.providers = providers;
        this.oidcAuthentication = oidcAuthentication;
        this.sessionCookie = sessionCookie;
        this.basePath = basePath;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // starts a login at the provider with the name, which sends the person to next when it is done; the address to send
    // the person to at the provider, null when there is no such provider. The provider is found in a transaction, asked
    // for a login outside any, and the pending login is stored in another, so the callback can finish on any process.
    public async begin(
        request: express.Request,
        response: express.Response,
        providerName: string,
        nextPath: string,
    ): Promise<string | null> {
        let result: string | null = null;
        const requestEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(response);
        const provider: OidcProvider | undefined = await requestEntityManager.transactional(
            (entityManager: EntityManager) => this.providers.find(entityManager, providerName),
        );

        if (provider !== undefined) {
            const start: LoginStart = await provider.begin(this.callbackAddress(request, providerName));
            const now: Date = new Date();
            const expiresAt: Date = new Date(now.getTime() + LOGIN_MINUTES * 60 * 1000);

            await requestEntityManager.transactional(
                (entityManager: EntityManager) => this.storePendingLogin(
                    entityManager,
                    provider.settings.id,
                    start,
                    nextPath,
                    now,
                    expiresAt,
                ),
            );
            result = start.url;
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // starts a dry-run OIDC claim inspection using the same registered callback URI without replacing the session
    public async beginInspect(
        request: express.Request,
        response: express.Response,
        providerName: string,
    ): Promise<string | null> {
        const result: string | null = await this.begin(
            request,
            response,
            providerName,
            OidcLoginFlow.INSPECT_NEXT_PATH,
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // finishes a login when the provider with the name sends the person back. The login must be one that this server
    // started, for this provider, and the provider's proof must check out; then the login session is made and its
    // cookie set (or, for a dry-run inspection, the verified identity is returned without altering the session).
    public async finish(
        request: express.Request,
        response: express.Response,
        providerName: string,
    ): Promise<OidcLoginOutcome> {
        let result: OidcLoginOutcome;
        const startedLogin: ProviderAndPendingLogin | null = await this.takeStarted(
            response,
            String(request.query.state ?? ""),
            providerName,
        );

        if (startedLogin !== null) {
            const isInspect: boolean = startedLogin.pendingLogin.nextPath === OidcLoginFlow.INSPECT_NEXT_PATH;

            if (typeof request.query.error === "string") {
                if (isInspect) {
                    const description: string = typeof request.query.error_description === "string"
                        ? ` (${request.query.error_description})`
                        : "";
                    result = {
                        kind: "inspect-failed",
                        providerName,
                        detail: `Provider returned error "${request.query.error}"${description}.`,
                    };
                }
                else {
                    console.error(`The provider "${providerName}" refused the login: ${request.query.error}`);
                    result = {
                        kind: "failed",
                        message: "The provider did not log you in.",
                    };
                }
            }
            else if (isInspect) {
                result = await this.inspectThrough(request, startedLogin);
            }
            else {
                result = await this.loginThrough(request, response, startedLogin);
            }
        }
        else {
            result = {
                kind: "failed",
                message: OidcLoginFlow.NOT_STARTED_HERE,
            };
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the address that the provider sends people back to, at the address that they reached the server at, which must
    // be one that is registered with the provider
    private callbackAddress(request: express.Request, providerName: string): string {
        const result: string = `${requestOriginModule.originOf(request)}${this.basePath}/${providerName}/callback`;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // stores the login and removes those that were not finished in time, in one transaction after the provider answered
    private async storePendingLogin(
        entityManager: EntityManager,
        providerId: string,
        start: LoginStart,
        nextPath: string,
        now: Date,
        expiresAt: Date,
    ): Promise<void> {
        await PendingLoginRecord.deleteExpired(entityManager, now);
        PendingLoginRecord.create(
            entityManager,
            {
                providerId,
                pendingLogin: start.pendingLogin,
                nextPath,
                expiresAt,
            },
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // takes the login with the state out of the database, when it was started for the provider with the name and is
    // still in time; null otherwise. The transaction ends before the provider is asked anything.
    private async takeStarted(
        response: express.Response,
        state: string,
        providerName: string,
    ): Promise<ProviderAndPendingLogin | null> {
        const requestEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(response);
        const result: ProviderAndPendingLogin | null = await requestEntityManager.transactional(
            (entityManager: EntityManager) => this.takeStartedIn(entityManager, state, providerName),
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // finds the provider and consumes its pending login in the request's transaction
    private async takeStartedIn(
        entityManager: EntityManager,
        state: string,
        providerName: string,
    ): Promise<ProviderAndPendingLogin | null> {
        let result: ProviderAndPendingLogin | null = null;
        const provider: OidcProvider | undefined = await this.providers.find(entityManager, providerName);

        if (provider !== undefined) {
            const pendingLogin: PendingLoginRecord | null = await PendingLoginRecord.take(
                entityManager,
                state,
                provider.settings.id,
                new Date(),
            );

            if (pendingLogin !== null) {
                result = {
                    provider,
                    pendingLogin,
                };
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // verifies the provider's proof for a dry-run claim inspection without creating a user or replacing any session
    private async inspectThrough(
        request: express.Request,
        startedLogin: ProviderAndPendingLogin,
    ): Promise<OidcLoginOutcome> {
        let result: OidcLoginOutcome;
        const provider: OidcProvider = startedLogin.provider;
        const pendingLogin: PendingLoginRecord = startedLogin.pendingLogin;

        try {
            const query: URLSearchParams = new URLSearchParams(request.query as Record<string, string>);
            const identity: ExternalIdentity = await provider.finish(
                `${this.callbackAddress(request, provider.settings.name)}?${query}`,
                pendingLogin.toPendingLogin(),
            );
            result = {
                kind: "inspected",
                providerSettings: provider.settings,
                identity,
            };
        }
        catch (error) {
            const detail: string = error instanceof Error ? error.message : String(error);
            result = {
                kind: "inspect-failed",
                providerName: provider.settings.name,
                detail,
            };
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // checks the provider's proof of who the person is outside any transaction, since that asks the provider, and makes
    // the login session in a transaction on the request's entity manager
    private async loginThrough(
        request: express.Request,
        response: express.Response,
        startedLogin: ProviderAndPendingLogin,
    ): Promise<OidcLoginOutcome> {
        let result: OidcLoginOutcome = {
            kind: "failed",
            message: "Logging in failed. Try again, or ask an administrator.",
        };
        const provider: OidcProvider = startedLogin.provider;
        const pendingLogin: PendingLoginRecord = startedLogin.pendingLogin;

        try {
            const query: URLSearchParams = new URLSearchParams(request.query as Record<string, string>);
            const identity: ExternalIdentity = await provider.finish(
                `${this.callbackAddress(request, provider.settings.name)}?${query}`,
                pendingLogin.toPendingLogin(),
            );
            const requestEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(response);
            const loginSession: LoginSessionRecord = await requestEntityManager.transactional(
                (entityManager: EntityManager) => this.oidcAuthentication.login(
                    entityManager,
                    provider.settings,
                    identity,
                ),
            );

            this.sessionCookie.set(request, response, loginSession);
            result = {
                kind: "logged-in",
                nextPath: pendingLogin.nextPath,
            };
        }
        catch (error) {
            console.error(`Logging in through the provider "${provider.settings.name}" failed:`, error);
        }

        return result;
    }
}
