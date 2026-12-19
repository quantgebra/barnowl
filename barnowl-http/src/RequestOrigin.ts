import type * as express from "express";

// =====================================================================================================================
// the origin that the request was made to, using Express's trust-proxy-aware protocol and host so X-Forwarded-Proto and
// X-Forwarded-Host are honored when and only when the host server configured Express "trust proxy". Links and redirects
// are made from it, and changing requests with an Origin header must match it.
export function originOf(request: express.Request): string {
    const scheme: string = request.protocol;
    const host: string = request.host ?? request.headers.host ?? "";
    const result: string = `${scheme}://${host}`;

    return result;
}

// =====================================================================================================================
// normalizes a post-login redirect target to a safe path on this server, falling back to "/" for external URLs,
// protocol-relative "//" paths, backslash paths, or values containing control characters
export function sanitizeNextPath(candidate: unknown): string {
    let result: string = "/";

    if (typeof candidate === "string") {
        const trimmed: string = candidate.trim();
        const startsWithSingleSlash: boolean = trimmed.startsWith("/") && !trimmed.startsWith("//");
        const hasBackslashPrefix: boolean = trimmed.startsWith("/\\");
        const hasControlCharacter: boolean = /[\u0000-\u001f]/.test(trimmed);

        if (startsWithSingleSlash && !hasBackslashPrefix && !hasControlCharacter) {
            result = trimmed;
        }
    }

    return result;
}
