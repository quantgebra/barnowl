import { test } from "vitest";
import * as assert from "node:assert/strict";
import { LoginThrottle } from "@quantgebra/barnowl-auth/local/LoginThrottle.ts";
import { PasswordHasher } from "@quantgebra/barnowl-auth/local/PasswordHasher.ts";
import * as tokenSecretsModule from "@quantgebra/barnowl-auth/TokenSecrets.ts";

test("passwords are hashed and checked", passwordsAreHashedAndChecked);
test("weak passwords are named", passwordsThatAreTooWeakAreNamed);
test("the throttle locks a key after too many failures", throttleLocksAKeyAfterTooManyFailures);
test("secrets are random and only their hash is kept", secretsAreRandomAndOnlyTheirHashIsKept);

// =====================================================================================================================
async function passwordsAreHashedAndChecked(): Promise<void> {
    const hash: string = await PasswordHasher.hash("correct horse battery staple");

    assert.match(hash, /^\$argon2id\$/);
    assert.notEqual(hash, await PasswordHasher.hash("correct horse battery staple"));
    assert.equal(await PasswordHasher.isPasswordCorrect(hash, "correct horse battery staple"), true);
    assert.equal(await PasswordHasher.isPasswordCorrect(hash, "Correct horse battery staple"), false);
    assert.equal(await PasswordHasher.isPasswordCorrect("not a hash", "anything"), false);
    assert.equal(await PasswordHasher.isPasswordCorrect(null, "anything"), false);
}

// =====================================================================================================================
function passwordsThatAreTooWeakAreNamed(): void {
    assert.match(PasswordHasher.problemWith("short", "alice") ?? "", /at least 12 characters/);
    assert.match(PasswordHasher.problemWith("x".repeat(300), "alice") ?? "", /at most 256 characters/);
    assert.match(PasswordHasher.problemWith("Alice-Example", "alice-example") ?? "", /same as the user name/);
    assert.equal(PasswordHasher.problemWith("aaaaaaaaaaaa", "alice"), null);
    assert.equal(PasswordHasher.problemWith("correct horse battery staple", "alice"), null);
}

// =====================================================================================================================
function throttleLocksAKeyAfterTooManyFailures(): void {
    const throttle: LoginThrottle = new LoginThrottle();
    const start: number = 1_000_000;

    for (let attempt = 0; attempt < 4; attempt++) {
        throttle.recordFailure("user:alice", start);
    }

    assert.equal(throttle.secondsLocked("user:alice", start), 0);
    throttle.recordFailure("user:alice", start);
    assert.equal(throttle.secondsLocked("user:alice", start), 900);
    assert.equal(throttle.secondsLocked("user:alice", start + 600_000), 300);
    assert.equal(throttle.secondsLocked("user:alice", start + 901_000), 0);
    assert.equal(throttle.secondsLocked("user:bob", start), 0);

    for (let attempt = 0; attempt < 4; attempt++) {
        throttle.recordFailure("user:bob", start);
    }

    throttle.recordSuccess("user:bob");
    throttle.recordFailure("user:bob", start);
    assert.equal(throttle.secondsLocked("user:bob", start), 0);
}

// =====================================================================================================================
function secretsAreRandomAndOnlyTheirHashIsKept(): void {
    const firstToken: string = tokenSecretsModule.newToken();

    assert.notEqual(firstToken, tokenSecretsModule.newToken());
    assert.ok(firstToken.length >= 43);
    assert.equal(tokenSecretsModule.hashToken(firstToken), tokenSecretsModule.hashToken(firstToken));
    assert.notEqual(tokenSecretsModule.hashToken(firstToken), firstToken);
    assert.equal(tokenSecretsModule.isSameToken(firstToken, firstToken), true);
    assert.equal(tokenSecretsModule.isSameToken(firstToken, `${firstToken}x`), false);
    assert.equal(tokenSecretsModule.isSameToken("", ""), true);
}
