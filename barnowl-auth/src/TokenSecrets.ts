import * as crypto from "node:crypto";

// =====================================================================================================================
// a new secret to put in a cookie or a link: 32 random bytes written so that they can be, which cannot be guessed
export function newToken(): string {
    return crypto.randomBytes(32).toString("base64url");
}

// =====================================================================================================================
// what is stored in place of a secret, so that the database cannot be used to log in with it. The secrets are random
// and long, so a fast hash is enough.
export function hashToken(token: string): string {
    return crypto.createHash("sha256").update(token).digest("hex");
}

// =====================================================================================================================
// whether two secrets are the same, in a time that does not depend on how much of them is
export function isSameToken(firstToken: string, secondToken: string): boolean {
    const firstHash: Buffer = crypto.createHash("sha256").update(firstToken).digest();
    const secondHash: Buffer = crypto.createHash("sha256").update(secondToken).digest();

    return crypto.timingSafeEqual(firstHash, secondHash);
}
