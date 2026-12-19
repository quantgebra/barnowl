import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";
import type {
    ApiKeyAuthentication,
    AuthenticatedApiKey,
} from "@quantgebra/barnowl-auth/apikey/ApiKeyAuthentication.ts";
import type { ApiKeyRecord } from "@quantgebra/barnowl-auth/apikey/ApiKeyRecord.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import * as userLoginSessionAndActorsModule from "./UserLoginSessionAndActors.ts";
import type { UserAndActor } from "./UserLoginSessionAndActors.ts";
import * as requestEntityManagersModule from "./RequestEntityManagers.ts";
import * as requestOriginModule from "./RequestOrigin.ts";

// =====================================================================================================================
// what the server that puts the api-key gate in front of its api decides: the actor that it makes of a user and who
// may come in
export type ApiKeyGateSettings<TActor> = {
    // the actor that the server makes of the user and key that authenticated, read in the gate's transaction
    actorOf: (entityManager: EntityManager, user: UserRecord, key: ApiKeyRecord) => Promise<TActor>;
    // whether the person may use the api
    canEnter: (actor: TActor) => boolean;
    // optional canonical external base URL (e.g. "https://api.example.com") checked against Origin on mutating calls
    baseUrl?: string | null;
};

// =====================================================================================================================
// stands in front of the api of an express server: it recognizes only the api key in the Authorization header, answers
// json when nobody or somebody without access calls, and never treats the cookie of a login as an api credential
export class ApiKeyGate<TActor> {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // acting with api keys
    private readonly apiKeyAuthentication: ApiKeyAuthentication;
    // what the server decides
    private readonly settings: ApiKeyGateSettings<TActor>;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(apiKeyAuthentication: ApiKeyAuthentication, settings: ApiKeyGateSettings<TActor>) {
        this.apiKeyAuthentication = apiKeyAuthentication;
        this.settings = settings;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the handler that the server puts in front of every api route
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
    // lets a request with a working key through when its user may enter, and answers every other request with json
    private async handle(
        request: express.Request,
        response: express.Response,
        next: express.NextFunction,
    ): Promise<void> {
        const userAndActor: UserAndActor<TActor> | null = await this.recognize(request, response);
        const doesChangeSomething: boolean = !requestOriginModule.isSafeMethod(request.method);
        let isForged: boolean = false;

        userLoginSessionAndActorsModule.attachUserAndActor(response, userAndActor);

        if (doesChangeSomething) {
            isForged = !this.doesComeFromOurServer(request);
        }

        if (isForged) {
            this.refuse(response, 403, "forbidden");
        }
        else if (userAndActor === null) {
            this.refuse(response, 401, "unauthenticated");
        }
        else if (this.settings.canEnter(userAndActor.actor)) {
            next();
        }
        else {
            this.refuse(response, 403, "no_access");
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // finds out who made the request from its bearer key, in a transaction on the request's entity manager, which
    // keeps the user for the transactions of the handlers after the gate and stores when the key was used
    private async recognize(
        request: express.Request,
        response: express.Response,
    ): Promise<UserAndActor<TActor> | null> {
        let result: UserAndActor<TActor> | null = null;
        const bearer: string | null = this.bearerOf(request);

        if (bearer !== null) {
            const requestEntityManager: EntityManager = requestEntityManagersModule.entityManagerOf(response);

            result = await requestEntityManager.transactional(
                (entityManager: EntityManager) => this.recognizeKey(entityManager, bearer),
            );
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the secret of an api key that the request carries, null when it carries none
    private bearerOf(request: express.Request): string | null {
        let result: string | null = null;
        const header: string = request.headers.authorization ?? "";
        const match: RegExpExecArray | null = /^Bearer +(\S+)$/i.exec(header);

        if (match !== null) {
            result = match[1] ?? null;
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the user that an api key stands for, with the actor that the server makes of them; nobody when it is not a key
    // that works
    private async recognizeKey(
        entityManager: EntityManager,
        token: string,
    ): Promise<UserAndActor<TActor> | null> {
        let result: UserAndActor<TActor> | null = null;
        const authenticated: AuthenticatedApiKey | null = await this.apiKeyAuthentication.authenticateKey(
            entityManager,
            token,
        );

        if (authenticated !== null) {
            result = {
                user: authenticated.user,
                actor: await this.settings.actorOf(entityManager, authenticated.user, authenticated.key),
            };
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether a request that changes something has no Origin of another server
    private doesComeFromOurServer(request: express.Request): boolean {
        const origin: string | undefined = request.headers.origin;
        const expectedOrigin: string = requestOriginModule.originOf(request, this.settings.baseUrl);
        const result: boolean = origin === undefined || origin === expectedOrigin;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the json answer to a request that is refused
    private refuse(response: express.Response, status: number, error: string): void {
        response.status(status).json({ error });
    }
}
