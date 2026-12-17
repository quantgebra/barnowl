import type { EntityManager } from "@mikro-orm/core";
import { LoginSessionRecord } from "./LoginSessionRecord.ts";
import * as tokenSecretsModule from "./TokenSecrets.ts";
import { UserRecord } from "./UserRecord.ts";

// =====================================================================================================================
// who is making a request, whichever way they logged in: the logins and sessions, and the users. What people may do is
// the server's own, which it works out from who they are and how they logged in. The ways of logging in (an account of
// this server, a provider) are each their own module that makes a login here; this does not know them. It knows nothing
// of requests; the http server asks it who is making one.
export class AuthService {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // the name that accounts of this server are vouched for by, which a provider cannot have
    public static readonly LOCAL: string = UserRecord.LOCAL_ISSUER;
    // the name that service accounts, which are for programs and have no password, are vouched for by; a provider
    // cannot have it either
    public static readonly SERVICE: string = UserRecord.SERVICE_ISSUER;
    // the name that a request with an api key is made by, which is no provider's either
    public static readonly API_KEY: string = "api-key";

    // -----------------------------------------------------------------------------------------------------------------
    // fills in the provider and groups of any provider user from before they were kept on the user, when the user
    // still has a login session that recorded them, in the caller's transaction
    public static async startUp(entityManager: EntityManager): Promise<void> {
        const usersWithoutProvider: UserRecord[] = await UserRecord.listProviderUsersWithoutGroups(entityManager);

        if (usersWithoutProvider.length > 0) {
            const loginSessions: LoginSessionRecord[] = await LoginSessionRecord.listNewestFirst(entityManager);
            const newestSessionByUserId: Map<string, LoginSessionRecord> = new Map();

            for (const loginSession of loginSessions) {
                const isFirstSeenForUser: boolean = !newestSessionByUserId.has(loginSession.userId);
                const isProviderSession: boolean = loginSession.providerId !== AuthService.LOCAL;

                if (isFirstSeenForUser && isProviderSession) {
                    newestSessionByUserId.set(loginSession.userId, loginSession);
                }
            }

            for (const user of usersWithoutProvider) {
                const newestSession: LoginSessionRecord | undefined = newestSessionByUserId.get(user.id);

                if (newestSession !== undefined) {
                    user.recordProviderGroups(newestSession.providerId, newestSession.providerGroupNames);
                }
            }
        }
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // how long a login lasts, which the host decides
    public readonly sessionDurationMinutes: number;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(sessionDurationMinutes: number) {
        this.sessionDurationMinutes = sessionDurationMinutes;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes a login of the user, which lasts as long as the host decided, and which has its secret for the cookie. A
    // method of logging in calls it once it has found out that the person is who they say they are, in the transaction
    // that found or made the user, so that the user and the login are stored together when it commits. The groups are
    // those that the provider said the user is in, none for an account of this server.
    public async createLoginSession(
        entityManager: EntityManager,
        user: UserRecord,
        providerId: string,
        providerGroupNames: string[],
    ): Promise<LoginSessionRecord> {
        const now: Date = new Date();

        await LoginSessionRecord.deleteExpired(entityManager, now);
        user.recordLogin(now, providerId, providerGroupNames);

        const result: LoginSessionRecord = LoginSessionRecord.create(
            entityManager,
            {
                token: tokenSecretsModule.newToken(),
                userId: user.id,
                providerId: providerId,
                providerGroupNames: providerGroupNames,
                csrfToken: tokenSecretsModule.newToken(),
                createdAt: now,
                expiresAt: new Date(now.getTime() + this.sessionDurationMinutes * 60 * 1000),
            },
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the login whose cookie carries the secret, null when there is none, it has run out, or its user is missing or
    // disabled. The caller gets the user from the login when it needs them.
    public async getLoginSessionForToken(
        entityManager: EntityManager,
        token: string,
    ): Promise<LoginSessionRecord | null> {
        let result: LoginSessionRecord | null = null;
        const loginSession: LoginSessionRecord | null = await LoginSessionRecord.findByToken(entityManager, token);

        if (loginSession !== null && loginSession.expiresAt.getTime() > Date.now()) {
            const user: UserRecord | null = await loginSession.getUser(entityManager);

            if (user !== null && !user.isDisabled) {
                result = loginSession;
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // ends the login that a cookie's secret stands for, in the caller's transaction
    public async endLoginSession(entityManager: EntityManager, token: string): Promise<void> {
        await LoginSessionRecord.deleteByToken(entityManager, token);
    }
}
