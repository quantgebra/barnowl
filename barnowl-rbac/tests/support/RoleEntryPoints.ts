import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "@quantgebra/barnowl-auth/AuthError.ts";
import type { LoginSessionRecord } from "@quantgebra/barnowl-auth/LoginSessionRecord.ts";
import type { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import type {
    FirstAdministratorOutcome,
    InviteLink,
    InviteRequest,
    LocalAuthentication,
    UserAndInviteLink,
} from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";
import { RoleRecord } from "@quantgebra/barnowl-rbac/RoleRecord.ts";
import { RoleService } from "@quantgebra/barnowl-rbac/RoleService.ts";
import { UserRoleRecord } from "@quantgebra/barnowl-rbac/UserRoleRecord.ts";

// =====================================================================================================================
// the roles as the entry points of a server use them beside the accounts: each call is made in a transaction of its
// own, as a page or a command makes it, so that the tests call them as a server does
export class RoleEntryPoints {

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

    // -----------------------------------------------------------------------------------------------------------------
    constructor(entityManager: EntityManager, authService: AuthService, localAuthentication: LocalAuthentication) {
        this.entityManager = entityManager;
        this.authService = authService;
        this.localAuthentication = localAuthentication;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // invites a person and puts the account in the roles, as the route handler of a server's page of users does
    public async invite(creator: UserRecord | null, request: InviteRequest, roleNames: string[]): Promise<InviteLink> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.inviteIn(entityManager, creator, request, roleNames),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // puts the user in exactly the roles, as the route handler of a server's page of users does
    public async setRoles(userId: string, roleNames: string[]): Promise<void> {
        await this.entityManager.transactional(
            (entityManager: EntityManager) => this.setRolesIn(entityManager, userId, roleNames),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the roles of each of the users, by user id
    public async roleNamesByUsers(userIds: string[]): Promise<Map<string, string[]>> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => UserRoleRecord.roleNamesByUsers(entityManager, userIds),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the roles of the user with the id, as a server works them out for an api key request
    public async roleNamesOfUser(userId: string): Promise<string[]> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.roleNamesOfUserIn(entityManager, userId),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // the roles of the person whose login has the token, as a server works them out for each request; null when the
    // token is not one of a login that is going on
    public async roleNamesOfLogin(token: string): Promise<string[] | null> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.roleNamesOfLoginIn(entityManager, token),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    // makes the first administrator, as a server does when it starts: the roles are started first, and the account is
    // put in the role of the administrators
    public async ensureFirstAdministrator(): Promise<FirstAdministratorOutcome> {
        return this.entityManager.transactional(
            (entityManager: EntityManager) => this.ensureFirstAdministratorIn(entityManager),
        );
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async inviteIn(
        entityManager: EntityManager,
        creator: UserRecord | null,
        request: InviteRequest,
        roleNames: string[],
    ): Promise<InviteLink> {
        const sanitizedRoleNames: string[] = RoleRecord.sanitizeRoleNames(roleNames);
        const roles: RoleRecord[] = await RoleRecord.listByNamesOrRefuse(entityManager, sanitizedRoleNames);
        const userAndInviteLink: UserAndInviteLink = await this.localAuthentication.invite(
            entityManager,
            creator,
            request,
        );

        await UserRoleRecord.setUserRoles(entityManager, userAndInviteLink.user, roles);

        return userAndInviteLink.link;
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async setRolesIn(entityManager: EntityManager, userId: string, roleNames: string[]): Promise<void> {
        const user: UserRecord = await UserRecord.findByIdOrRefuse(entityManager, userId);
        const sanitizedRoleNames: string[] = RoleRecord.sanitizeRoleNames(roleNames);
        const roles: RoleRecord[] = await RoleRecord.listByNamesOrRefuse(entityManager, sanitizedRoleNames);

        await UserRoleRecord.setUserRoles(entityManager, user, roles);
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async roleNamesOfUserIn(entityManager: EntityManager, userId: string): Promise<string[]> {
        const user: UserRecord = await UserRecord.findByIdOrRefuse(entityManager, userId);
        const result: string[] = await RoleService.roleNamesOfUser(entityManager, user);

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async roleNamesOfLoginIn(entityManager: EntityManager, token: string): Promise<string[] | null> {
        let result: string[] | null = null;
        const loginSession: LoginSessionRecord | null = await this.authService.getLoginSessionForToken(
            entityManager,
            token,
        );

        if (loginSession !== null) {
            const user: UserRecord | null = await loginSession.getUser(entityManager);

            if (user !== null) {
                result = await RoleService.roleNamesOfLogin(entityManager, user, loginSession);
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    private async ensureFirstAdministratorIn(entityManager: EntityManager): Promise<FirstAdministratorOutcome> {
        await RoleService.startUp(entityManager);

        const result: FirstAdministratorOutcome = await this.localAuthentication.ensureFirstAdministrator(
            entityManager,
        );

        if (result.kind === "link") {
            const roles: RoleRecord[] = await RoleRecord.listByNamesOrRefuse(
                entityManager,
                [RoleRecord.ADMINISTRATORS],
            );

            await UserRoleRecord.setUserRoles(entityManager, result.user, roles);
        }

        return result;
    }
}
