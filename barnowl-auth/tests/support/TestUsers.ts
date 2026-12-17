import type { EntityManager } from "@mikro-orm/core";
import { AuthService } from "@quantgebra/barnowl-auth/AuthService.ts";
import { LocalAuthentication } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { UserAndInviteLink } from "@quantgebra/barnowl-auth/local/LocalAuthentication.ts";
import type { UserRecord } from "@quantgebra/barnowl-auth/UserRecord.ts";

// =====================================================================================================================
// an account of the server for the tests to act as, made in the caller's transaction as the server itself makes one
// with an invitation, which nobody accepts
export async function createLocalUser(entityManager: EntityManager, username: string): Promise<UserRecord> {
    const localAuthentication: LocalAuthentication = new LocalAuthentication(new AuthService(60));
    const userAndInviteLink: UserAndInviteLink = await localAuthentication.invite(
        entityManager,
        null,
        {
            username,
            displayName: "",
        },
    );

    return userAndInviteLink.user;
}
