import type * as express from "express";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";

// =====================================================================================================================
// server-level cookie settings resolved once at startup rather than sniffed from individual requests
export type SessionCookieSettings = {
    // whether the cookie may be sent over plain HTTP (for local non-TLS setups); false by default so Secure is always
    // set in production
    isInsecureHttpAllowed?: boolean;
};

// =====================================================================================================================
// the cookie that carries the secret of a login, under the name that the server gives it. The page's scripts cannot
// read it, other sites cannot make the browser send it along with a form they submit, its Secure attribute comes from
// a server-level startup setting rather than request headers, and its maxAge reflects the session's remaining lifetime.
export class SessionCookie {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the name of the cookie, which is the server's own
    public readonly name: string;
    // whether the cookie carries the Secure attribute so browsers send it over HTTPS only
    public readonly isSecure: boolean;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(name: string, settings: SessionCookieSettings = {}) {
        this.name = name;
        this.isSecure = settings.isInsecureHttpAllowed !== true;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the secret of the login that the request's cookie carries, undefined when it carries none or is malformed
    public tokenOf(request: express.Request): string | undefined {
        let result: string | undefined = undefined;
        const rawCookieHeader: string = request.headers.cookie ?? "";
        const cookieParts: string[] = rawCookieHeader.split(";");

        for (const part of cookieParts) {
            const [key, ...rest] = part.trim().split("=");

            if (key === this.name && result === undefined) {
                result = this.decodeCookieValue(rest.join("="));
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // puts the secret of the login in the cookie, expiring when the login session expires relative to now
    public set(response: express.Response, loginSession: LoginSessionRecord, now: Date = new Date()): void {
        const remainingMilliseconds: number = Math.max(0, loginSession.expiresAt.getTime() - now.getTime());

        response.cookie(
            this.name,
            loginSession.token,
            {
                httpOnly: true,
                sameSite: "lax",
                secure: this.isSecure,
                path: "/",
                maxAge: remainingMilliseconds,
            },
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // takes the cookie away
    public clear(response: express.Response): void {
        response.clearCookie(
            this.name,
            {
                httpOnly: true,
                sameSite: "lax",
                secure: this.isSecure,
                path: "/",
            },
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // decodes a cookie value safely, treating malformed percent-encoding as an absent token instead of throwing 500
    private decodeCookieValue(rawValue: string): string | undefined {
        let result: string | undefined = undefined;

        if (rawValue !== "") {
            try {
                result = decodeURIComponent(rawValue);
            }
            catch {
                result = undefined;
            }
        }

        return result;
    }
}
