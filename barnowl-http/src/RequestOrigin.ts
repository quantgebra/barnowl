import type * as express from "express";

// =====================================================================================================================
// the origin that the request was made to, as the person's browser has it: the scheme and the host that a proxy in
// front of the server says that it was reached at (X-Forwarded-Proto, X-Forwarded-Host), or else those of the request
// itself. Links and redirects are made from it, and a form that is submitted must come from it. A browser does not let
// a page of another site set these headers on a form that it submits, so believing them does not let such a page pass
// for one of the server's own; a request that someone forges by hand only gets links and redirects back to itself.
export function originOf(request: express.Request): string {
    const scheme: string = firstOf(request.headers["x-forwarded-proto"]) ?? request.protocol;
    const host: string = firstOf(request.headers["x-forwarded-host"]) ?? request.headers.host ?? "";
    const result: string = `${scheme}://${host}`;

    return result;
}

// =====================================================================================================================
// the first of the values of a header that a proxy may have given a list of, one for each proxy that it passed, and
// undefined when it is not there
function firstOf(header: string | string[] | undefined): string | undefined {
    let firstValue: string | undefined = undefined;

    if (Array.isArray(header)) {
        firstValue = header[0];
    }
    else {
        firstValue = header;
    }

    const result: string | undefined = firstValue?.split(",")[0]?.trim() || undefined;

    return result;
}

// =====================================================================================================================
// whether the request was made over https, which is when the cookie of a login is only sent over https
export function isSecure(request: express.Request): boolean {
    const result: boolean = originOf(request).startsWith("https://");

    return result;
}
