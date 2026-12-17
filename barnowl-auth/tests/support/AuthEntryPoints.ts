import type { EntityManager } from "@mikro-orm/core";
import type { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import type {
    FirstAdministratorOutcome,
    InviteInfo,
    InviteLink,
    InviteRequest,
    LocalAuthentication,
    UserAndInviteLink,
} from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { ExternalIdentity } from "@quantgebra/barnowl-auth/oidc/ExternalIdentity.ts";
import type { OidcAuthentication } from "@quantgebra/barnowl-auth/oidc/OidcAuthentication.ts";
import type { OidcProviderSettings } from "@quantgebra/barnowl-auth/oidc/OidcProviderSettings.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";

// =====================================================================================================================
// the logins and the accounts as the entry points of a server use them: each call is made in a transaction of its
// own, as a page or a command makes it, so that the tests call them as a server does
export class AuthEntryPoints {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the database that each call opens its transaction on
    private readonly entityManager: EntityManager;
    // the core of authentication
    private readonly authService: AuthService;
    // the accounts of the server
    private readonly localAuthentication: LocalAuthentication;
    // logging in through a provider
    private readonly oidcAuthentication: OidcAuthentication;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(
        entityManager: EntityManager,
        authService: AuthService,
        localAuthentication: LocalAuthentication,
        oidcAuthentication: OidcAuthentication,
    ) {
        this.entityManager = entityManager;
        this.authService = authService;
        this.localAuthentication = localAuthentication;
        this.oidcAuthentication = oidcAuthentication;
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async authenticate(token: string): Promise<UserRecord | null> {
        const result: UserRecord | null = await this.entityManager.transactional(
            (entityManager: EntityManager) => this.authenticateIn(entityManager, token),
        );

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async authenticateIn(entityManager: EntityManager, token: string): Promise<UserRecord | null> {
        let result: UserRecord | null = null;
        const loginSession: LoginSessionRecord | null = await this.authService.getLoginSessionForToken(
            entityManager,
            token,
        );

        if (loginSession !== null) {
            result = await loginSession.getUser(entityManager);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async logout(token: string): Promise<void> {
        await this.entityManager.transactional(
            (entityManager: EntityManager) => this.authService.endLoginSession(entityManager, token),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async listUsers(): Promise<UserRecord[]> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => UserRecord.listAll(entityManager),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // stops the user from logging in, as the route handler of a server's page of users does
    public async disableUser(actingUser: UserRecord, userId: string): Promise<void> {
        await this.entityManager.transactional(
            (entityManager: EntityManager) => this.disableUserIn(entityManager, actingUser, userId),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // lets the user log in again, as the route handler of a server's page of users does
    public async enableUser(userId: string): Promise<void> {
        await this.entityManager.transactional(
            (entityManager: EntityManager) => this.enableUserIn(entityManager, userId),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async login(username: string, password: string, address: string): Promise<LoginSessionRecord> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.login(
                entityManager,
                username,
                password,
                address,
            ),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // invites a person, and gives the link that they choose their password with
    public async invite(creator: UserRecord | null, request: InviteRequest): Promise<InviteLink> {
        const userAndInviteLink: UserAndInviteLink = await this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.invite(entityManager, creator, request),
        );

        return userAndInviteLink.link;
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async inviteInfo(token: string): Promise<InviteInfo | null> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.inviteInfo(entityManager, token),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async acceptInvite(token: string, password: string): Promise<LoginSessionRecord> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.acceptInvite(entityManager, token, password),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async resetLink(creator: UserRecord | null, userId: string): Promise<InviteLink> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.resetLink(entityManager, creator, userId),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async changePassword(
        loginSession: LoginSessionRecord,
        currentPassword: string,
        newPassword: string,
    ): Promise<void> {
        await this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.changePassword(
                entityManager,
                loginSession,
                currentPassword,
                newPassword,
            ),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async withPasswords(userIds: string[]): Promise<Set<string>> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.withPasswords(entityManager, userIds),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async ensureFirstAdministrator(): Promise<FirstAdministratorOutcome> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.ensureFirstAdministrator(entityManager),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async localUserId(username: string): Promise<string | null> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.localAuthentication.localUserId(entityManager, username),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    public async oidcLogin(provider: OidcProviderSettings, identity: ExternalIdentity): Promise<LoginSessionRecord> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.oidcAuthentication.login(entityManager, provider, identity),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async disableUserIn(entityManager: EntityManager, actingUser: UserRecord, userId: string): Promise<void> {
        const user: UserRecord = await UserRecord.findByIdOrRefuse(entityManager, userId);

        await user.disable(entityManager, actingUser);
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async enableUserIn(entityManager: EntityManager, userId: string): Promise<void> {
        const user: UserRecord = await UserRecord.findByIdOrRefuse(entityManager, userId);

        user.enable();
    }
}
