import * as crypto from "node:crypto";
import type { EntityManager } from "@mikro-orm/core";
import { AuthError } from "../AuthError.ts";
import { AuthEventRecord } from "../AuthEventRecord.ts";
import { AuthService } from "../AuthService.ts";
import type { LoginSessionContext, LoginSessionRecord } from "../LoginSessionRecord.ts";
import type { ExternalIdentity } from "./ExternalIdentity.ts";
import type { OidcProviderSettings } from "./OidcProviderSettings.ts";
import { ProviderGroupRecord } from "../ProviderGroupRecord.ts";
import { UserRecord } from "../UserRecord.ts";

// =====================================================================================================================
// logging in through an OIDC provider: once the provider has vouched for a person, they are found or recorded as a user
// and logged in with the core of authentication. It knows no other way of logging in.
export class OidcAuthentication {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the core of authentication, which makes the logins
    private readonly authService: AuthService;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(authService: AuthService) {
        this.authService = authService;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // logs in a person that a provider vouches for, in the caller's transaction: the user is found or made, takes what
    // the provider says about them, and is logged in. The person is known by the issuer and what it calls them, never
    // by an email address, and what the provider says about their name and groups is taken anew at every login.
    public async login(
        entityManager: EntityManager,
        provider: OidcProviderSettings,
        identity: ExternalIdentity,
        context: LoginSessionContext = {},
    ): Promise<LoginSessionRecord> {
        let user: UserRecord | null = await UserRecord.findByIssuerAndSubject(
            entityManager,
            identity.issuer,
            identity.subject,
        );

        if (user === null) {
            user = UserRecord.create(
                entityManager,
                {
                    id: crypto.randomUUID(),
                    issuer: identity.issuer,
                    subject: identity.subject,
                    username: identity.username,
                    displayName: identity.displayName,
                    email: identity.email,
                    isDisabled: false,
                    createdAt: new Date(),
                },
            );
        }
        else {
            user.username = identity.username;
            user.displayName = identity.displayName;
            user.email = identity.email;
        }

        if (user.isDisabled) {
            throw new AuthError("disabled", "This account has been disabled.");
        }

        const groupNames: string[] = ProviderGroupRecord.sanitizeGroupNameLengths(identity.groupNames);

        await ProviderGroupRecord.recordSeen(entityManager, provider.id, groupNames, new Date());

        const result: LoginSessionRecord = await this.authService.createLoginSession(
            entityManager,
            user,
            provider.id,
            groupNames,
            context,
        );

        AuthEventRecord.create(
            entityManager,
            {
                occurredAt: result.createdAt,
                kind: "login-succeeded",
                userId: user.id,
                actingUserId: user.id,
                address: context.address ?? null,
                detail: {
                    username: user.username,
                    issuer: identity.issuer,
                    providerName: provider.name,
                    sessionId: result.id,
                },
            },
        );

        return result;
    }
}
