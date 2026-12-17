import type * as express from "express";
import type { EntityManager } from "@mikro-orm/core";

// =====================================================================================================================
// makes the handler that the server puts in front of everything that opens a transaction, the gate first: it gives each
// request an entity manager of its own, a fork of the server's, which every transaction of the request is opened on.
// When one of them commits, the records that it read and made are handed back to the request's entity manager, and the
// next transaction starts with them: the user that the gate recognized is then the same object in the handler's
// transaction, and what the handler changes in it is stored when that transaction commits.
export function createRequestHandler(entityManager: EntityManager): express.RequestHandler {
    const result: express.RequestHandler = (
        request: express.Request,
        response: express.Response,
        next: express.NextFunction,
    ): void => {
        response.locals.entityManager = entityManager.fork();
        next();
    };

    return result;
}

// =====================================================================================================================
// the entity manager of the request, which the handler that createRequestHandler made gave it, of the kind that the
// server gave that handler; an error when there is none, since the server then put the handler in the wrong place, or
// forgot it
export function entityManagerOf<TEntityManager extends EntityManager = EntityManager>(
    response: express.Response,
): TEntityManager {
    const value: unknown = response.locals.entityManager;
    const isEntityManager: boolean = typeof value === "object" && value !== null && "transactional" in value;

    if (!isEntityManager) {
        throw new Error("The request has no entity manager: put the handler of RequestEntityManagers before it.");
    }

    const result: TEntityManager = value as TEntityManager;

    return result;
}
