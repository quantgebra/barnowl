import { test } from "vitest";
import * as assert from "node:assert/strict";
import { LoginThrottle } from "@quantgebra/barnowl-auth/local/LoginThrottle.ts";
import { ARGON2_PARAMETERS, PasswordHasher } from "@quantgebra/barnowl-auth/local/PasswordHasher.ts";
import type { Argon2Parameters } from "@quantgebra/barnowl-auth/local/PasswordHasher.ts";
import * as tokenSecretsModule from "@quantgebra/barnowl-auth/TokenSecrets.ts";

test("passwords are hashed, checked, and reject oversized inputs without DoS", passwordsAreHashedAndChecked);
test("hashes created with older argon2 parameters are flagged for rehash", hashesWithDifferentParametersNeedRehash);
test("weak passwords are named", passwordsThatAreTooWeakAreNamed);
test("the throttle locks a key after too many failures within a window", throttleLocksAKeyAfterTooManyFailures);
test("the throttle expires old windows, evicts stale keys, and caps memory", throttleEvictsExpiredKeysAndCapsMemory);
test("secrets are random and only their hash is kept", secretsAreRandomAndOnlyTheirHashIsKept);

// =====================================================================================================================
async function passwordsAreHashedAndChecked(): Promise<void> {
    const hash: string = await PasswordHasher.hash("correct horse battery staple");

    assert.match(hash, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    assert.notEqual(hash, await PasswordHasher.hash("correct horse battery staple"));
    assert.equal(await PasswordHasher.isPasswordCorrect(hash, "correct horse battery staple"), true);
    assert.equal(await PasswordHasher.isPasswordCorrect(hash, "Correct horse battery staple"), false);
    assert.equal(await PasswordHasher.isPasswordCorrect("not a hash", "anything"), false);
    assert.equal(await PasswordHasher.isPasswordCorrect(null, "anything"), false);

    // an oversized password (> 256 chars) is rejected even if a hash was somehow made of a prefix or huge string
    assert.equal(await PasswordHasher.isPasswordCorrect(hash, "x".repeat(50_000)), false);
}

// =====================================================================================================================
async function hashesWithDifferentParametersNeedRehash(): Promise<void> {
    const currentHash: string = await PasswordHasher.hash("correct horse battery staple");
    const weakerParameters: Argon2Parameters = {
        ...ARGON2_PARAMETERS,
        memoryCost: 8_192,
        timeCost: 1,
    };
    const weakerHash: string = await PasswordHasher.hash("correct horse battery staple", weakerParameters);

    assert.equal(PasswordHasher.doesNeedRehash(currentHash), false);
    assert.equal(PasswordHasher.doesNeedRehash(weakerHash), true);
    assert.equal(PasswordHasher.doesNeedRehash("not-a-valid-phc-string"), true);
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
function throttleEvictsExpiredKeysAndCapsMemory(): void {
    const throttle: LoginThrottle = new LoginThrottle(5, 30, 20);
    const start: number = 2_000_000;
    const afterWindow: number = start + 15 * 60 * 1000 + 1;

    // 4 unlocked failures before the window expires do not carry over into a later window
    for (let attempt = 0; attempt < 4; attempt++) {
        throttle.recordFailure("user:slow", start);
        throttle.recordFailure("address:10.0.0.1", start);
    }

    assert.equal(throttle.trackedKeyCount(start), 2);
    assert.equal(throttle.trackedKeyCount(afterWindow), 0);

    throttle.recordFailure("user:slow", afterWindow);
    assert.equal(throttle.secondsLocked("user:slow", afterWindow), 0);

    // a spray of distinct usernames (including oversized keys) never grows tracked keys beyond maximumTrackedKeyCount
    const hugeUserKey: string = `user:${"a".repeat(20_000)}`;

    for (let attempt = 0; attempt < 5; attempt++) {
        throttle.recordFailure(hugeUserKey, afterWindow);
    }

    assert.equal(throttle.secondsLocked(hugeUserKey, afterWindow), 900);
    throttle.recordSuccess(hugeUserKey);
    assert.equal(throttle.secondsLocked(hugeUserKey, afterWindow), 0);

    for (let index = 0; index < 100; index++) {
        throttle.recordFailure(`user:spray-${index}`, afterWindow);
    }

    assert.equal(throttle.trackedKeyCount(afterWindow), 20);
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
