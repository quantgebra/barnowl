import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "../AuthError.ts";
import { AuthEventRecord } from "../AuthEventRecord.ts";
import { AuthService } from "../AuthService.ts";
import { InviteRecord } from "./InviteRecord.ts";
import { LocalCredentialRecord } from "./LocalCredentialRecord.ts";
import { LoginThrottle } from "./LoginThrottle.ts";
import { PasswordHasher } from "./PasswordHasher.ts";
import { LoginSessionRecord } from "../LoginSessionRecord.ts";
import type { LoginSessionContext } from "../LoginSessionRecord.ts";
import * as tokenSecretsModule from "../TokenSecrets.ts";
import { UserRecord } from "../UserRecord.ts";

// =====================================================================================================================
// how long an invitation to a new account lasts, and a link that resets a password
const INVITE_HOURS: number = 7 * 24;
const RESET_HOURS: number = 24;

// =====================================================================================================================
// a link that an administrator can give to a person: its path on the server, which the server puts after the address
// that it is reached at, and when it stops working
export type InviteLink = {
    path: string;
    expiresAt: Date;
};

// =====================================================================================================================
// what the page of an invitation says about it before the person chooses a password
export type InviteInfo = {
    username: string;
    displayName: string;
    purpose: "invite" | "reset";
};

// =====================================================================================================================
// what to make of a new account's invitation: the user name and the name shown
export type InviteRequest = {
    username: string;
    displayName: string;
};

// =====================================================================================================================
// the account that an invitation made, which the server may put in roles, and the link that its owner chooses a
// password with
export type UserAndInviteLink = {
    user: UserRecord;
    link: InviteLink;
};

// =====================================================================================================================
// how a local username-and-password login attempt ended; returning an outcome rather than throwing lets the caller's
// transaction commit the audit event on failed attempts while skipping database writes altogether while throttled
export type LocalLoginOutcome =
    | {
        kind: "logged-in";
        loginSession: LoginSessionRecord;
    }
    | {
        kind: "failed";
        message: string;
    }
    | {
        kind: "throttled";
        retryAfterSeconds: number;
        message: string;
    };

// =====================================================================================================================
// what a server that has no accounts yet does about its first administrator: nothing (there is one, or accounts of the
// server are not used), or the account that waits for its owner to choose a password with the link, which the server
// makes an administrator of
export type FirstAdministratorOutcome =
    | { kind: "not_needed" }
    | {
        kind: "link";
        user: UserRecord;
        link: InviteLink;
    };

// =====================================================================================================================
// an open, usable invitation together with the enabled account it sets a password for
type OpenInvite = {
    invite: InviteRecord;
    user: UserRecord;
};

// =====================================================================================================================
// logging in with an account of this server: a user name and a password, the invitations and links that let people
// choose theirs, changing it, and the first administrator that a new server makes. It makes a login with the core of
// authentication once it knows who the person is; it knows no other way of logging in.
export class LocalAuthentication {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // the user name of the account that a new server makes for its first administrator
    public static readonly FIRST_ADMINISTRATOR: string = "admin";
    // the generic refusal shown for every wrong username, wrong password, or disabled account
    private static readonly INVALID_CREDENTIALS_MESSAGE: string = "The user name or the password is not right.";

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the core of authentication, which makes the logins
    private readonly authService: AuthService;
    // slows down guessing of passwords
    private readonly throttle: LoginThrottle;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(authService: AuthService, throttle: LoginThrottle = new LoginThrottle()) {
        this.authService = authService;
        this.throttle = throttle;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether anybody could log in with an account of this server: there is one that is not disabled, read in the
    // caller's transaction. A server whose people all log in through providers has none, and shows no password form.
    public async hasAccounts(entityManager: EntityManager): Promise<boolean> {
        const count: number = await UserRecord.countActiveByIssuer(entityManager, AuthService.LOCAL);
        const result: boolean = count > 0;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // logs in with the user name and password of an account of this server. After a few wrong passwords the user name,
    // and the address they came from, are refused for a while. Every failure says the same, so that a person cannot
    // find out which names have accounts. Returning a discriminated outcome commits failed-login audit events in the
    // caller's transaction while doing zero database writes when a key is already locked.
    public async login(
        entityManager: EntityManager,
        username: string,
        password: string,
        address: string,
        userAgent: string | null = null,
    ): Promise<LocalLoginOutcome> {
        let result: LocalLoginOutcome;
        const normalizedUsername: string = username.trim().toLowerCase();
        const userKey: string = `user:${normalizedUsername}`;
        const addressKey: string = `address:${address}`;
        const lockedSeconds: number = Math.max(
            this.throttle.secondsLocked(userKey),
            this.throttle.secondsLocked(addressKey),
        );

        if (lockedSeconds > 0) {
            const lockedMinutes: number = Math.ceil(lockedSeconds / 60);

            result = {
                kind: "throttled",
                retryAfterSeconds: lockedSeconds,
                message: `Too many attempts. Try again in ${lockedMinutes} minute(s).`,
            };
        }
        else {
            const user: UserRecord | null = await UserRecord.findByIssuerAndUsername(
                entityManager,
                AuthService.LOCAL,
                normalizedUsername,
            );
            let credential: LocalCredentialRecord | null = null;

            if (user !== null) {
                credential = await LocalCredentialRecord.findByUser(entityManager, user.id);
            }

            const doesMatch: boolean = await PasswordHasher.isPasswordCorrect(
                credential?.passwordHash ?? null,
                password,
            );
            const canLogIn: boolean = user !== null && doesMatch && !user.isDisabled;

            if (canLogIn && user !== null) {
                this.throttle.recordSuccess(userKey);

                if (credential !== null && PasswordHasher.doesNeedRehash(credential.passwordHash)) {
                    const upgradedHash: string = await PasswordHasher.hash(password);

                    await LocalCredentialRecord.setPassword(entityManager, user, upgradedHash, new Date());
                }

                const loginSession: LoginSessionRecord = await this.authService.createLoginSession(
                    entityManager,
                    user,
                    AuthService.LOCAL,
                    [],
                    {
                        address,
                        userAgent,
                    },
                );

                AuthEventRecord.create(
                    entityManager,
                    {
                        occurredAt: loginSession.createdAt,
                        kind: "login-succeeded",
                        userId: user.id,
                        actingUserId: user.id,
                        address,
                        detail: {
                            username: user.username,
                            issuer: AuthService.LOCAL,
                            sessionId: loginSession.id,
                        },
                    },
                );
                result = {
                    kind: "logged-in",
                    loginSession,
                };
            }
            else {
                this.recordFailedAttempt(entityManager, user, normalizedUsername, address, userKey, addressKey);
                result = {
                    kind: "failed",
                    message: LocalAuthentication.INVALID_CREDENTIALS_MESSAGE,
                };
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes an account of this server for a person, who is let choose their password with the link that is returned.
    // The account cannot be used before that, and is in no role: the server puts it in the ones it is meant for. Only
    // an administrator may do this, or the server itself: the auth tool, and the first administrator that it makes
    // when it starts. The account and its link are made in the caller's transaction.
    public async invite(
        entityManager: EntityManager,
        creator: UserRecord | null,
        request: InviteRequest,
    ): Promise<UserAndInviteLink> {
        const username: string = UserRecord.sanitizeUserName(request.username);
        const existingUser: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            entityManager,
            AuthService.LOCAL,
            username,
        );

        if (existingUser !== null) {
            throw new AuthError("invalid_request", `There is already an account named "${username}".`);
        }

        const user: UserRecord = this.saveNewLocalUser(entityManager, username, request.displayName);
        const link: InviteLink = await this.createLink(entityManager, user, creator, "invite");
        const result: UserAndInviteLink = {
            user,
            link,
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes sure that a server that has nobody who can log in has a first administrator, once, when it starts: the
    // account "admin", made with a link that lets its owner choose a password (a new link on every start, until it is
    // used). Only while there are no accounts at all: nothing is ever changed once there are accounts. It works in the
    // caller's transaction, which the server's startup opens.
    public async ensureFirstAdministrator(entityManager: EntityManager): Promise<FirstAdministratorOutcome> {
        let result: FirstAdministratorOutcome = { kind: "not_needed" };
        const username: string = LocalAuthentication.FIRST_ADMINISTRATOR;
        const userCount: number = await UserRecord.count(entityManager);
        const pendingUser: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            entityManager,
            AuthService.LOCAL,
            username,
        );
        let hasPassword: boolean = false;

        if (pendingUser !== null) {
            const credential: LocalCredentialRecord | null = await LocalCredentialRecord.findByUser(
                entityManager,
                pendingUser.id,
            );

            hasPassword = credential !== null;
        }

        const isSinglePendingUser: boolean = userCount === 1 && pendingUser !== null;
        const isWaiting: boolean = isSinglePendingUser && !hasPassword;

        if (userCount === 0) {
            const userAndInviteLink: UserAndInviteLink = await this.invite(
                entityManager,
                null,
                {
                    username,
                    displayName: "Administrator",
                },
            );

            result = {
                kind: "link",
                user: userAndInviteLink.user,
                link: userAndInviteLink.link,
            };
        }
        else if (isWaiting && pendingUser !== null) {
            // the first start made the account and the link, and nobody has used the link yet
            result = {
                kind: "link",
                user: pendingUser,
                link: await this.createLink(entityManager, pendingUser, null, "reset"),
            };
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes a link for the owner of an account of this server to choose a new password with, in the caller's
    // transaction; for administrators, whom the server alone lets call it, and for the command that is run on the
    // server itself
    public async resetLink(
        entityManager: EntityManager,
        creator: UserRecord | null,
        userId: string,
    ): Promise<InviteLink> {
        const user: UserRecord | null = await UserRecord.findById(entityManager, userId);

        if (user === null || user.issuer !== AuthService.LOCAL) {
            throw new AuthError("invalid_request", "Only accounts of this server have passwords to reset.");
        }

        const result: InviteLink = await this.createLink(entityManager, user, creator, "reset");

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // what the page of an invitation shows, read in the caller's transaction; null for a link that cannot be used
    public async inviteInfo(entityManager: EntityManager, token: string): Promise<InviteInfo | null> {
        let result: InviteInfo | null = null;
        const openInvite: OpenInvite | null = await this.openInvite(entityManager, token);

        if (openInvite !== null) {
            result = {
                username: openInvite.user.username,
                displayName: openInvite.user.displayName,
                purpose: openInvite.invite.purpose,
            };
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // lets the person who holds a link choose the password of the account it is for, uses the link up, ends the logins
    // the account had, and logs the person in, all in the caller's transaction, so that they are stored together or
    // not at all
    public async acceptInvite(
        entityManager: EntityManager,
        token: string,
        password: string,
        context: LoginSessionContext = {},
    ): Promise<LoginSessionRecord> {
        const openInvite: OpenInvite | null = await this.openInvite(entityManager, token);

        if (openInvite === null) {
            throw new AuthError("invalid_invite", "This link has been used, has expired, or is not right.");
        }

        const problem: string | null = PasswordHasher.problemWith(password, openInvite.user.username);

        if (problem !== null) {
            throw new AuthError("weak_password", problem);
        }

        const passwordHash: string = await PasswordHasher.hash(password);
        const now: Date = new Date();

        await LocalCredentialRecord.setPassword(entityManager, openInvite.user, passwordHash, now);
        openInvite.invite.markUsed(now);
        await LoginSessionRecord.deleteByUser(entityManager, openInvite.user.id, null);

        const result: LoginSessionRecord = await this.authService.createLoginSession(
            entityManager,
            openInvite.user,
            AuthService.LOCAL,
            [],
            context,
        );

        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: now,
                kind: "invite-accepted",
                userId: openInvite.user.id,
                actingUserId: openInvite.user.id,
                address: context.address ?? null,
                detail: {
                    username: openInvite.user.username,
                    purpose: openInvite.invite.purpose,
                    sessionId: result.id,
                },
            },
        );
        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: result.createdAt,
                kind: "login-succeeded",
                userId: openInvite.user.id,
                actingUserId: openInvite.user.id,
                address: context.address ?? null,
                detail: {
                    username: openInvite.user.username,
                    issuer: AuthService.LOCAL,
                    sessionId: result.id,
                },
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // changes the password of the account that the login session is of, for which the present one is needed, in the
    // caller's transaction; the other logins of the account end
    public async changePassword(
        entityManager: EntityManager,
        loginSession: LoginSessionRecord,
        currentPassword: string,
        newPassword: string,
    ): Promise<void> {
        const user: UserRecord | null = await UserRecord.findById(entityManager, loginSession.userId);

        if (user === null || user.issuer !== AuthService.LOCAL) {
            throw new AuthError("invalid_request", "Only accounts of this server have a password to change.");
        }

        const credential: LocalCredentialRecord | null = await LocalCredentialRecord.findByUser(entityManager, user.id);
        const isCurrentCorrect: boolean = await PasswordHasher.isPasswordCorrect(
            credential?.passwordHash ?? null,
            currentPassword,
        );

        if (!isCurrentCorrect) {
            throw new AuthError("invalid_credentials", "The present password is not right.");
        }

        const problem: string | null = PasswordHasher.problemWith(newPassword, user.username);

        if (problem !== null) {
            throw new AuthError("weak_password", problem);
        }

        const passwordHash: string = await PasswordHasher.hash(newPassword);
        const now: Date = new Date();

        await LocalCredentialRecord.setPassword(entityManager, user, passwordHash, now);
        await LoginSessionRecord.deleteByUser(entityManager, user.id, loginSession.tokenHash);
        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: now,
                kind: "password-changed",
                userId: user.id,
                actingUserId: user.id,
                detail: {
                    username: user.username,
                    sessionId: loginSession.id,
                },
            },
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the account of this server with the user name, for the command that is run on the server itself, read in the
    // caller's transaction
    public async localUserId(entityManager: EntityManager, username: string): Promise<string | null> {
        const user: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            entityManager,
            AuthService.LOCAL,
            username.trim(),
        );
        const result: string | null = user?.id ?? null;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the ids among the given ones of the accounts that have a password, which the page of users shows, read in the
    // caller's transaction
    public async withPasswords(entityManager: EntityManager, userIds: string[]): Promise<Set<string>> {
        const result: Set<string> = await LocalCredentialRecord.userIdsWithPassword(entityManager, userIds);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // updates the username and address throttles and writes failed-login (and one-time lock-transition) audit events
    private recordFailedAttempt(
        entityManager: EntityManager,
        user: UserRecord | null,
        normalizedUsername: string,
        address: string,
        userKey: string,
        addressKey: string,
    ): void {
        const now: Date = new Date();
        const throttleNow: number = LoginThrottle.monotonicNow();

        this.throttle.recordFailure(userKey, throttleNow);
        this.throttle.recordFailure(addressKey, throttleNow);

        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: now,
                kind: "login-failed",
                userId: user?.id ?? null,
                address,
                detail: {
                    username: normalizedUsername,
                    issuer: AuthService.LOCAL,
                },
            },
        );

        if (this.throttle.secondsLocked(userKey, throttleNow) > 0) {
            AuthEventRecord.create(
                entityManager,
                {
                    occurredAt: now,
                    kind: "login-throttled",
                    userId: user?.id ?? null,
                    address,
                    detail: {
                        username: normalizedUsername,
                        lockedScope: "username",
                    },
                },
            );
        }

        if (this.throttle.secondsLocked(addressKey, throttleNow) > 0) {
            AuthEventRecord.create(
                entityManager,
                {
                    occurredAt: now,
                    kind: "login-throttled",
                    userId: user?.id ?? null,
                    address,
                    detail: {
                        username: normalizedUsername,
                        lockedScope: "address",
                    },
                },
            );
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // records a new account of this server, which can log in once it has a password and not before
    private saveNewLocalUser(entityManager: EntityManager, username: string, displayName: string): UserRecord {
        const id: string = crypto.randomUUID();
        const result: UserRecord = UserRecord.create(
            entityManager,
            {
                id,
                issuer: AuthService.LOCAL,
                subject: id,
                username,
                displayName: displayName.trim() || username,
                email: null,
                isDisabled: false,
                createdAt: new Date(),
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the link for a person to choose their password with, and records it with the hash of its secret only
    private async createLink(
        entityManager: EntityManager,
        user: UserRecord,
        creator: UserRecord | null,
        purpose: "invite" | "reset",
    ): Promise<InviteLink> {
        const token: string = tokenSecretsModule.newToken();
        const hours: number = purpose === "reset" ? RESET_HOURS : INVITE_HOURS;
        const now: Date = new Date();
        const expiresAt: Date = new Date(now.getTime() + hours * 3600 * 1000);

        await InviteRecord.deleteExpired(entityManager, now);
        InviteRecord.create(
            entityManager,
            {
                tokenHash: tokenSecretsModule.hashToken(token),
                userId: user.id,
                purpose,
                createdBy: creator?.id ?? "command",
                createdAt: now,
                expiresAt,
            },
        );
        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: now,
                kind: purpose === "invite" ? "invite-created" : "reset-link-created",
                userId: user.id,
                actingUserId: creator?.id ?? null,
                detail: {
                    username: user.username,
                    purpose,
                },
            },
        );

        const result: InviteLink = {
            path: `/invite/${token}`,
            expiresAt,
        };

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the invitation that the secret in a link stands for, when it can still be used; null when it was used, has run
    // out, or is no invitation
    private async openInvite(
        entityManager: EntityManager,
        token: string,
    ): Promise<OpenInvite | null> {
        let result: OpenInvite | null = null;
        const tokenHash: string = tokenSecretsModule.hashToken(token);
        const invite: InviteRecord | null = await InviteRecord.findByTokenHash(entityManager, tokenHash);
        const isUnused: boolean = invite !== null && invite.usedAt === null;
        const isInTime: boolean = invite !== null && invite.expiresAt.getTime() > Date.now();

        if (isUnused && isInTime && invite !== null) {
            const user: UserRecord | null = await UserRecord.findById(entityManager, invite.userId);

            if (user !== null && !user.isDisabled) {
                result = {
                    invite,
                    user,
                };
            }
        }

        return result;
    }
}
