import type * as express from "express";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";

// =====================================================================================================================
// who made a request, as a gate found out: the user and the actor that the server made of them, whichever credential
// they used. The actor says what they may do and is of the type that the gate was given.
export type UserAndActor<TActor> = {
    user: UserRecord;
    actor: TActor;
};

// =====================================================================================================================
// who made a request through a login session, with the session that authenticated them
export type UserLoginSessionAndActor<TActor> = UserAndActor<TActor> & {
    loginSession: LoginSessionRecord;
};

// =====================================================================================================================
// who made the request, as a gate noted it and the api resources read it; null for someone who was not recognized
export function userAndActorOf<TActor>(response: express.Response): UserAndActor<TActor> | null {
    let result: UserAndActor<TActor> | null = null;
    const value: unknown = response.locals.userAndActor;

    if (typeof value === "object" && value !== null && "actor" in value) {
        result = value as UserAndActor<TActor>;
    }

    return result;
}

// =====================================================================================================================
// who made the request through a login session, as the session gate noted it and the pages read it; null when nobody
// was recognized through a session
export function userLoginSessionAndActorOf<TActor>(
    response: express.Response,
): UserLoginSessionAndActor<TActor> | null {
    let result: UserLoginSessionAndActor<TActor> | null = null;
    const userAndActor: UserAndActor<TActor> | null = userAndActorOf(response);

    if (userAndActor !== null) {
        const hasLoginSession: boolean = "loginSession" in userAndActor && userAndActor.loginSession !== null;

        if (hasLoginSession) {
            result = userAndActor as UserLoginSessionAndActor<TActor>;
        }
    }

    return result;
}

// =====================================================================================================================
// notes who made the request with an api key
export function attachUserAndActor<TActor>(
    response: express.Response,
    userAndActor: UserAndActor<TActor> | null,
): void {
    response.locals.userAndActor = userAndActor;
}

// =====================================================================================================================
// notes who made the request through a login session
export function attachUserLoginSessionAndActor<TActor>(
    response: express.Response,
    userLoginSessionAndActor: UserLoginSessionAndActor<TActor> | null,
): void {
    response.locals.userAndActor = userLoginSessionAndActor;
}
