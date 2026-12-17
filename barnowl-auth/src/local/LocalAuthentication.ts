import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "../AuthError.ts";
import { AuthService } from "../AuthService.ts";
import { InviteRecord } from "./InviteRecord.ts";
import { LocalCredentialRecord } from "./LocalCredentialRecord.ts";
import { LoginThrottle } from "./LoginThrottle.ts";
import { PasswordHasher } from "./PasswordHasher.ts";
import { LoginSessionRecord } from "../LoginSessionRecord.ts";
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
// what a server that has no accounts yet does about its first administrator: nothing (there is one, or accounts of the
// server are not used), or the account that waits for its owner to choose a password with the link, which the server
// makes an administrator of
export type FirstAdministratorOutcome =
    | { kind: "not_needed" }
    | { kind: "link"; user: UserRecord; link: InviteLink };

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
    // find out which names have accounts. The password is checked and the login made in the caller's transaction.
    public async login(
        entityManager: EntityManager,
        username: string,
        password: string,
        address: string,
    ): Promise<LoginSessionRecord> {
        const name: string = username.trim().toLowerCase();
        const userKey: string = `user:${name}`;
        const addressKey: string = `address:${address}`;
        const lockedSeconds: number = Math.max(
            this.throttle.secondsLocked(userKey),
            this.throttle.secondsLocked(addressKey),
        );

        if (lockedSeconds > 0) {
            const lockedMinutes: number = Math.ceil(lockedSeconds / 60);

            throw new AuthError("throttled", `Too many attempts. Try again in ${lockedMinutes} minute(s).`);
        }

        const user: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            entityManager,
            AuthService.LOCAL,
            name,
        );
        let credential: LocalCredentialRecord | null = null;

        if (user !== null) {
            credential = await LocalCredentialRecord.findByUser(entityManager, user.id);
        }

        const doesMatch: boolean = await PasswordHasher.isPasswordCorrect(credential?.passwordHash ?? null, password);

        if (user === null || !doesMatch || user.isDisabled) {
            this.throttle.recordFailure(userKey);
            this.throttle.recordFailure(addressKey);
            throw new AuthError("invalid_credentials", "The user name or the password is not right.");
        }

        this.throttle.recordSuccess(userKey);

        const result: LoginSessionRecord = await this.authService.createLoginSession(
            entityManager,
            user,
            AuthService.LOCAL,
            [],
        );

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

        if ((await UserRecord.findByIssuerAndUsername(entityManager, AuthService.LOCAL, username)) !== null) {
            throw new AuthError("invalid_request", `There is already an account named "${username}".`);
        }

        const user: UserRecord = this.saveNewLocalUser(entityManager, username, request.displayName);
        const result: UserAndInviteLink = {
            user,
            link: this.createLink(entityManager, user, creator?.id ?? "command", "invite"),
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
        const users: number = await UserRecord.count(entityManager);
        const pendingUser: UserRecord | null = await UserRecord.findByIssuerAndUsername(
            entityManager,
            AuthService.LOCAL,
            username,
        );
        let hasPassword: boolean = false;

        if (pendingUser !== null) {
            hasPassword = (await LocalCredentialRecord.findByUser(entityManager, pendingUser.id)) !== null;
        }

        const isWaiting: boolean = users === 1 && pendingUser !== null && !hasPassword;

        if (users === 0) {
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
                link: this.createLink(entityManager, pendingUser, "command", "reset"),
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

        const result: InviteLink = this.createLink(entityManager, user, creator?.id ?? "command", "reset");

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // what the page of an invitation shows, read in the caller's transaction; null for a link that cannot be used
    public async inviteInfo(entityManager: EntityManager, token: string): Promise<InviteInfo | null> {
        let result: InviteInfo | null = null;
        const open: { invite: InviteRecord; user: UserRecord } | null = await this.openInvite(entityManager, token);

        if (open !== null) {
            result = {
                username: open.user.username,
                displayName: open.user.displayName,
                purpose: open.invite.purpose,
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
    ): Promise<LoginSessionRecord> {
        const open: { invite: InviteRecord; user: UserRecord } | null = await this.openInvite(entityManager, token);

        if (open === null) {
            throw new AuthError("invalid_invite", "This link has been used, has expired, or is not right.");
        }

        const problem: string | null = PasswordHasher.problemWith(password, open.user.username);

        if (problem !== null) {
            throw new AuthError("weak_password", problem);
        }

        const passwordHash: string = await PasswordHasher.hash(password);
        const now: Date = new Date();

        await LocalCredentialRecord.setPassword(entityManager, open.user, passwordHash, now);
        open.invite.markUsed(now);
        await LoginSessionRecord.deleteByUser(entityManager, open.user.id, null);

        const result: LoginSessionRecord = await this.authService.createLoginSession(
            entityManager,
            open.user,
            AuthService.LOCAL,
            [],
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

        if (!(await PasswordHasher.isPasswordCorrect(credential?.passwordHash ?? null, currentPassword))) {
            throw new AuthError("invalid_credentials", "The present password is not right.");
        }

        const problem: string | null = PasswordHasher.problemWith(newPassword, user.username);

        if (problem !== null) {
            throw new AuthError("weak_password", problem);
        }

        const passwordHash: string = await PasswordHasher.hash(newPassword);

        await LocalCredentialRecord.setPassword(entityManager, user, passwordHash, new Date());
        await LoginSessionRecord.deleteByUser(entityManager, user.id, loginSession.tokenHash);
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

        return user?.id ?? null;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the ids among the given ones of the accounts that have a password, which the page of users shows, read in the
    // caller's transaction
    public async withPasswords(entityManager: EntityManager, userIds: string[]): Promise<Set<string>> {
        const result: Set<string> = await LocalCredentialRecord.userIdsWithPassword(entityManager, userIds);

        return result;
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
    private createLink(
        entityManager: EntityManager,
        user: UserRecord,
        creatorId: string,
        purpose: "invite" | "reset",
    ): InviteLink {
        const token: string = tokenSecretsModule.newToken();
        let hours: number = INVITE_HOURS;

        if (purpose === "reset") {
            hours = RESET_HOURS;
        }

        const expiresAt: Date = new Date(Date.now() + hours * 3600 * 1000);

        InviteRecord.create(
            entityManager,
            {
                tokenHash: tokenSecretsModule.hashToken(token),
                userId: user.id,
                purpose,
                createdBy: creatorId,
                createdAt: new Date(),
                expiresAt,
            },
        );

        return {
            path: `/invite/${token}`,
            expiresAt,
        };
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the invitation that the secret in a link stands for, when it can still be used; null when it was used, has run
    // out, or is no invitation
    private async openInvite(
        entityManager: EntityManager,
        token: string,
    ): Promise<{ invite: InviteRecord; user: UserRecord } | null> {
        let result: { invite: InviteRecord; user: UserRecord } | null = null;
        const tokenHash: string = tokenSecretsModule.hashToken(token);
        const invite: InviteRecord | null = await InviteRecord.findByTokenHash(entityManager, tokenHash);

        if (invite !== null && invite.usedAt === null && invite.expiresAt.getTime() > Date.now()) {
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
