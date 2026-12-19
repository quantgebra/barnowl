import type { EntitySchema } from "@mikro-orm/core";
import { ApiKeyRecordSchema } from "./apikey/ApiKeyRecord.ts";
import { AuthEventRecordSchema } from "./AuthEventRecord.ts";
import { InviteRecordSchema } from "./local/InviteRecord.ts";
import { LocalCredentialRecordSchema } from "./local/LocalCredentialRecord.ts";
import { AuthMigrationRecordSchema } from "./migrations/AuthMigrationRecord.ts";
import { OidcProviderRecordSchema } from "./oidc/OidcProviderRecord.ts";
import { PendingLoginRecordSchema } from "./oidc/PendingLoginRecord.ts";
import { ProviderGroupRecordSchema } from "./ProviderGroupRecord.ts";
import { LoginSessionRecordSchema } from "./LoginSessionRecord.ts";
import { UserRecordSchema } from "./UserRecord.ts";

// =====================================================================================================================
// how every record of this package is stored: users, logins, audit events, the passwords and invitations of accounts of
// the server, the OIDC providers with their secrets, the groups that they sent, and api keys. It is at the root of the
// package since it depends on all of its branches. A server registers these with the schemas of whatever else its
// database keeps.
export const AUTH_SCHEMAS: EntitySchema[] = [
    AuthMigrationRecordSchema,
    UserRecordSchema,
    AuthEventRecordSchema,
    InviteRecordSchema,
    LocalCredentialRecordSchema,
    OidcProviderRecordSchema,
    PendingLoginRecordSchema,
    ProviderGroupRecordSchema,
    LoginSessionRecordSchema,
    ApiKeyRecordSchema,
];
