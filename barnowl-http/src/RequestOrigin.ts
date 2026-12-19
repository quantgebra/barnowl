import type * as express from "express";

// =====================================================================================================================
// HTTP methods that do not mutate state and therefore do not require Origin or CSRF validation
const SAFE_HTTP_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);

// =====================================================================================================================
// whether an HTTP method is read-only / preflight ("GET", "HEAD", or "OPTIONS")
export function isSafeMethod(method: string): boolean {
    const result: boolean = SAFE_HTTP_METHODS.has(method.toUpperCase());

    return result;
}

// =====================================================================================================================
// the canonical origin of the server: uses the explicit configured baseUrl when supplied at startup, and otherwise
// falls back to Express's trust-proxy-aware protocol and host
export function originOf(request: express.Request, baseUrl?: string | null): string {
    let result: string;
    const trimmedBaseUrl: string = baseUrl?.trim() ?? "";

    if (trimmedBaseUrl !== "") {
        result = new URL(trimmedBaseUrl).origin;
    }
    else {
        const scheme: string = request.protocol;
        const host: string = request.host ?? request.headers.host ?? "";

        result = `${scheme}://${host}`;
    }

    return result;
}

// =====================================================================================================================
// normalizes a post-login redirect target to a safe path on this server, falling back to "/" for external URLs,
// protocol-relative "//" paths, backslash paths, or values containing ASCII control characters (including DEL)
export function sanitizeNextPath(candidate: unknown): string {
    let result: string = "/";

    if (typeof candidate === "string") {
        const trimmed: string = candidate.trim();
        const startsWithSingleSlash: boolean = trimmed.startsWith("/") && !trimmed.startsWith("//");
        const hasBackslashPrefix: boolean = trimmed.startsWith("/\\");
        const hasControlCharacter: boolean = /[\u0000-\u001f\u007f]/.test(trimmed);

        if (startsWithSingleSlash && !hasBackslashPrefix && !hasControlCharacter) {
            result = trimmed;
        }
    }

    return result;
}
