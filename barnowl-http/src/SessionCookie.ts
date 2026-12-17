import type * as express from "express";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import * as requestOriginModule from "./RequestOrigin.ts";

// =====================================================================================================================
// the cookie that carries the secret of a login, under the name that the server gives it. The page's scripts cannot
// read it, other sites cannot make the browser send it along with a form they submit, it is only sent over https when
// the request came over it, and it ends when the login does.
export class SessionCookie {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the name of the cookie, which is the server's own
    public readonly name: string;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(name: string) {
        this.name = name;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the secret of the login that the request's cookie carries, undefined when it carries none
    public tokenOf(request: express.Request): string | undefined {
        let result: string | undefined = undefined;

        for (const part of (request.headers.cookie ?? "").split(";")) {
            const [key, ...rest] = part.trim().split("=");

            if (key === this.name && result === undefined) {
                result = decodeURIComponent(rest.join("="));
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // puts the secret of the login in the cookie
    public set(request: express.Request, response: express.Response, loginSession: LoginSessionRecord): void {
        response.cookie(this.name, loginSession.token, {
            httpOnly: true,
            sameSite: "lax",
            secure: requestOriginModule.isSecure(request),
            path: "/",
            maxAge: loginSession.expiresAt.getTime() - loginSession.createdAt.getTime(),
        });
    }

    // -----------------------------------------------------------------------------------------------------------------
    // takes the cookie away
    public clear(request: express.Request, response: express.Response): void {
        response.clearCookie(this.name, {
            httpOnly: true,
            sameSite: "lax",
            secure: requestOriginModule.isSecure(request),
            path: "/",
        });
    }
}
