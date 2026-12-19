import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";
import type { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import * as userLoginSessionAndActorsModule from "./UserLoginSessionAndActors.ts";
import type { UserLoginSessionAndActor } from "./UserLoginSessionAndActors.ts";
import * as requestEntityManagersModule from "./RequestEntityManagers.ts";
import * as requestOriginModule from "./RequestOrigin.ts";
import * as tokenSecretsModule from "@quantgebra/barnowl-auth/TokenSecrets.ts";
import type { SessionCookie } from "./SessionCookie.ts";

// =====================================================================================================================
// what the server that puts the session gate in front of its pages decides: its paths, the actor that it makes of a
// person, who may come in, and how it says no
export type LoginSessionGateSettings<TActor> = {
    // the paths that can be used without being logged in, such as the pages for logging in; each prefix matches that
    // exact path or paths beneath it on a "/" segment boundary
    publicPrefixes: string[];
    // where someone who is not logged in is sent, with the address that they asked for in its "next" parameter
    loginPath: string;
    // the actor that the server makes of the person, from the user and their login session, read in the gate's
    // transaction
    actorOf: (
        entityManager: EntityManager,
        user: UserRecord,
        loginSession: LoginSessionRecord,
    ) => Promise<TActor>;
    // whether the person may use anything that is not public
    canEnter: (actor: TActor) => boolean;
    // whether the person administers the server, and may use what the administrator handler guards
    isAdministrator: (actor: TActor) => boolean;
    // the page that says that a request is refused, null for a server without pages, which answers with json
    renderRefusal: ((status: number, error: string) => string) | null;
    // optional canonical external base URL (e.g. "https://app.example.com") checked against Origin on mutating calls
    baseUrl?: string | null;
};

// =====================================================================================================================
// stands in front of the pages of an express server: it recognizes the cookie of a login, sends people who are not
// logged in to log in, refuses those who may not come in, and protects requests that change something against other
// sites making the browser submit them
export class LoginSessionGate<TActor> {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the login sessions of the server
    private readonly authService: AuthService;
    // the cookie that carries the secret of a login
    private readonly sessionCookie: SessionCookie;
    // what the server decides
    private readonly settings: LoginSessionGateSettings<TActor>;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(
        authService: AuthService,
        sessionCookie: SessionCookie,
        settings: LoginSessionGateSettings<TActor>,
    ) {
        this.authService = authService;
        this.sessionCookie = sessionCookie;
        this.settings = settings;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the handler that the server puts in front of every page, which recognizes who makes each request and
    // refuses what they may not do
    public createRequestHandler(): express.RequestHandler {
        const result: express.RequestHandler = (
            request: express.Request,
            response: express.Response,
            next: express.NextFunction,
        ): void => {
            this.handle(request, response, next).catch(next);
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the handler that the server puts in front of what only administrators may use, behind the one that
    // createRequestHandler makes: it lets through the people that the server counts as administrators and refuses
    // everyone else. This is where the server says who may administer it; the services behind it trust their callers.
    public createAdministratorRequestHandler(): express.RequestHandler {
        const result: express.RequestHandler = (
            request: express.Request,
            response: express.Response,
            next: express.NextFunction,
        ): void => {
            const userLoginSessionAndActor: UserLoginSessionAndActor<TActor> | null =
                userLoginSessionAndActorsModule.userLoginSessionAndActorOf(response);
            const isAdministrator: boolean = userLoginSessionAndActor !== null
                && this.settings.isAdministrator(userLoginSessionAndActor.actor);

            if (isAdministrator) {
                next();
            }
            else {
                this.refuse(response, 403, "forbidden");
            }
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // lets the request through, or answers it: a request that changes something must come from the server's own pages,
    // the paths that need no login are open, someone who is not recognized is sent to log in, and someone who may not
    // come in is refused
    private async handle(
        request: express.Request,
        response: express.Response,
        next: express.NextFunction,
    ): Promise<void> {
        const userLoginSessionAndActor: UserLoginSessionAndActor<TActor> | null = await this.recognize(
            request,
            response,
        );
        const isPublicPath: boolean = this.isPublic(request.path);
        const doesChangeSomething: boolean = !requestOriginModule.isSafeMethod(request.method);
        let isForged: boolean = false;

        userLoginSessionAndActorsModule.attachUserLoginSessionAndActor(response, userLoginSessionAndActor);

        if (doesChangeSomething) {
            isForged = !this.doesComeFromOurPages(request, userLoginSessionAndActor, !isPublicPath);
        }

        if (isForged) {
            this.refuse(response, 403, "forbidden");
        }
        else if (isPublicPath) {
            next();
        }
        else if (userLoginSessionAndActor !== null) {
            if (this.settings.canEnter(userLoginSessionAndActor.actor)) {
                next();
            }
            else {
                this.refuse(response, 403, "no_access");
            }
        }
        else {
            const safeNextPath: string = requestOriginModule.sanitizeNextPath(request.originalUrl);

            response.redirect(303, `${this.settings.loginPath}?next=${encodeURIComponent(safeNextPath)}`);
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // finds out who made the request from the cookie of a login, in a transaction on the request's entity manager,
    // which keeps the user for the transactions of the handlers after the gate
    private async recognize(
        request: express.Request,
        response: express.Response,
    ): Promise<UserLoginSessionAndActor<TActor> | null> {
        let result: UserLoginSessionAndActor<TActor> | null = null;
        const token: string | undefined = this.sessionCookie.tokenOf(request);

        if (token !== undefined) {
            const requestEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(response);

            result = await requestEntityManager.transactional(
                (entityManager: EntityManager) => this.recognizeLogin(entityManager, token),
            );
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user and the login session that the cookie stands for, with the actor that the server makes of them; nobody
    // when it is not a login that is going on
    private async recognizeLogin(
        entityManager: EntityManager,
        token: string,
    ): Promise<UserLoginSessionAndActor<TActor> | null> {
        let result: UserLoginSessionAndActor<TActor> | null = null;
        const loginSession: LoginSessionRecord | null = await this.authService.getLoginSessionForToken(
            entityManager,
            token,
        );

        if (loginSession !== null) {
            const user: UserRecord | null = await loginSession.getUser(entityManager);

            if (user !== null) {
                result = {
                    user,
                    loginSession,
                    actor: await this.settings.actorOf(entityManager, user, loginSession),
                };
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether the path matches a configured public prefix on a segment boundary
    private isPublic(path: string): boolean {
        const result: boolean = this.settings.publicPrefixes.some((prefix) => this.doesPrefixMatch(path, prefix));

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // matches either the exact prefix path or a subpath separated by "/" so "/login" never matches "/login-admin"
    private doesPrefixMatch(path: string, prefix: string): boolean {
        let result: boolean = false;
        const normalizedPrefix: string = prefix.replace(/\/+$/, "");

        if (normalizedPrefix === "") {
            result = prefix.startsWith("/") && path.startsWith("/");
        }
        else {
            result = path === normalizedPrefix || path.startsWith(`${normalizedPrefix}/`);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether a request that changes something comes from this server's own pages: its Origin, when it has one, is the
    // one that the request was made to, and, for someone who is logged in and asks for something that is not public, it
    // carries the secret of the login
    private doesComeFromOurPages(
        request: express.Request,
        userLoginSessionAndActor: UserLoginSessionAndActor<TActor> | null,
        isTokenNeeded: boolean,
    ): boolean {
        const origin: string | undefined = request.headers.origin;
        const expectedOrigin: string = requestOriginModule.originOf(request, this.settings.baseUrl);
        const doesOriginFit: boolean = origin === undefined || origin === expectedOrigin;
        let doesTokenFit: boolean = true;

        if (isTokenNeeded && userLoginSessionAndActor !== null) {
            const sentCsrfToken: unknown = request.body?._csrf ?? request.headers["x-csrf-token"];

            if (typeof sentCsrfToken === "string") {
                doesTokenFit = tokenSecretsModule.isSameToken(
                    sentCsrfToken,
                    userLoginSessionAndActor.loginSession.csrfToken,
                );
            }
            else {
                doesTokenFit = false;
            }
        }

        const result: boolean = doesOriginFit && doesTokenFit;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the answer to a request that is refused: json for a server without pages, a page otherwise
    private refuse(response: express.Response, status: number, error: string): void {
        const renderRefusal: ((status: number, error: string) => string) | null = this.settings.renderRefusal;

        if (renderRefusal === null) {
            response.status(status).json({ error });
        }
        else {
            response.status(status).type("html").send(renderRefusal(status, error));
        }
    }
}
