import { test } from "vitest";
import * as assert from "node:assert/strict";
import type * as express from "express";
import { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import * as requestOriginModule from "@quantgebra/barnowl-http/RequestOrigin.ts";
import { SessionCookie } from "@quantgebra/barnowl-http/SessionCookie.ts";

// =====================================================================================================================
// recorded calls to response.cookie and response.clearCookie
type CookieCall = {
    name: string;
    value: string | null;
    options: express.CookieOptions;
};

// =====================================================================================================================
// builds a minimal Express Response double that records Set-Cookie / clearCookie operations
function createCookieRecorder(): { response: express.Response; calls: CookieCall[] } {
    const calls: CookieCall[] = [];
    const response: express.Response = {
        cookie(name: string, value: string, options: express.CookieOptions): express.Response {
            calls.push({
                name,
                value,
                options,
            });

            return response;
        },
        clearCookie(name: string, options: express.CookieOptions): express.Response {
            calls.push({
                name,
                value: null,
                options,
            });

            return response;
        },
    } as unknown as express.Response;

    return {
        response,
        calls,
    };
}

test("SessionCookie reads valid tokens and ignores malformed percent-encoding without throwing", () => {
    const cookie: SessionCookie = new SessionCookie("barnowl_session");
    const validRequest: express.Request = {
        headers: { cookie: "theme=dark; barnowl_session=secret%2Btoken; other=1" },
    } as express.Request;
    const malformedRequest: express.Request = {
        headers: { cookie: "barnowl_session=%E0%A4%A" },
    } as express.Request;
    const emptyRequest: express.Request = {
        headers: {},
    } as express.Request;

    assert.equal(cookie.tokenOf(validRequest), "secret+token");
    assert.equal(cookie.tokenOf(malformedRequest), undefined);
    assert.equal(cookie.tokenOf(emptyRequest), undefined);
});

test("SessionCookie sets Secure from startup settings rather than sniffing request headers", () => {
    const secureCookie: SessionCookie = new SessionCookie("prod_session");
    const localCookie: SessionCookie = new SessionCookie("dev_session", { isInsecureHttpAllowed: true });
    const createdAt: Date = new Date("2026-12-18T00:00:00.000Z");
    const quarterPast: Date = new Date("2026-12-18T00:15:00.000Z");
    const expiresAt: Date = new Date("2026-12-18T01:00:00.000Z");
    const loginSession: LoginSessionRecord = new LoginSessionRecord({
        token: "raw-cookie-secret",
        userId: "user-1",
        providerId: "local",
        providerGroupNames: [],
        csrfToken: "csrf-1",
        createdAt,
        expiresAt,
    });

    const prodRecorder: { response: express.Response; calls: CookieCall[] } = createCookieRecorder();
    const devRecorder: { response: express.Response; calls: CookieCall[] } = createCookieRecorder();

    secureCookie.set(prodRecorder.response, loginSession, quarterPast);
    secureCookie.clear(prodRecorder.response);
    localCookie.set(devRecorder.response, loginSession, quarterPast);
    localCookie.clear(devRecorder.response);

    assert.equal(prodRecorder.calls[0]?.options.secure, true);
    assert.equal(prodRecorder.calls[0]?.options.httpOnly, true);
    assert.equal(prodRecorder.calls[0]?.options.sameSite, "lax");
    assert.equal(prodRecorder.calls[0]?.options.maxAge, 45 * 60 * 1000);
    assert.equal(prodRecorder.calls[1]?.options.secure, true);
    assert.equal(devRecorder.calls[0]?.options.secure, false);
    assert.equal(devRecorder.calls[1]?.options.secure, false);
});

test("RequestOrigin respects Express protocol/host and sanitizes redirect next paths", () => {
    const untrustedProxyRequest: express.Request = {
        protocol: "http",
        host: "internal.example.test:8080",
        headers: {
            host: "internal.example.test:8080",
            "x-forwarded-proto": "https",
            "x-forwarded-host": "spoofed.evil.test",
        },
    } as unknown as express.Request;

    assert.equal(requestOriginModule.originOf(untrustedProxyRequest), "http://internal.example.test:8080");
    assert.equal(
        requestOriginModule.originOf(untrustedProxyRequest, "https://canonical.example.test/app"),
        "https://canonical.example.test",
    );
    assert.equal(requestOriginModule.isSafeMethod("GET"), true);
    assert.equal(requestOriginModule.isSafeMethod("HEAD"), true);
    assert.equal(requestOriginModule.isSafeMethod("OPTIONS"), true);
    assert.equal(requestOriginModule.isSafeMethod("POST"), false);
    assert.equal(requestOriginModule.sanitizeNextPath("/deployments?env=prod"), "/deployments?env=prod");
    assert.equal(requestOriginModule.sanitizeNextPath("//evil.example.test/phish"), "/");
    assert.equal(requestOriginModule.sanitizeNextPath("/\\evil.example.test"), "/");
    assert.equal(requestOriginModule.sanitizeNextPath("https://evil.example.test"), "/");
    assert.equal(requestOriginModule.sanitizeNextPath("/bad\r\nheader"), "/");
    assert.equal(requestOriginModule.sanitizeNextPath("/bad\u007fdel"), "/");
    assert.equal(requestOriginModule.sanitizeNextPath(undefined), "/");
});
