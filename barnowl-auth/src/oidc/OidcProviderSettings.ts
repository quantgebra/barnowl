import * as z from "zod";

// =====================================================================================================================
// where in the claims of a token to find what the server needs to know about a person. A path is the name of a claim,
// which can be a long name such as https://example.com/roles, or, when there is no claim by that name, names of claims
// inside claims, separated by dots.
const ClaimPathsJsonSchema = z.strictObject({
    groups: z.string().trim().min(1).default("groups"),
    username: z.string().trim().min(1).default("preferred_username"),
    name: z.string().trim().min(1).default("name"),
    email: z.string().trim().min(1).default("email"),
});

// =====================================================================================================================
// one OIDC provider as stored in the auth settings: how to reach it and be known to it, and where it keeps the things
// that are called differently by different providers. Its client secret is never in the settings document: an
// administrator enters it separately and the database keeps it apart on OidcProviderRecord.
export const OidcProviderJsonSchema = z.strictObject({
    name: z.string().trim().regex(/^[a-z0-9][a-z0-9-]*$/, "must be lower case letters, digits and dashes"),
    label: z.string().trim().min(1),
    issuer: z.url(),
    clientId: z.string().trim().min(1),
    scopes: z.array(z.string().trim().min(1)).default(["openid", "profile", "email"]),
    authorizeParameters: z.record(z.string(), z.string()).default({}),
    claims: ClaimPathsJsonSchema.prefault({}),
    logout: z.enum(["none", "standard", "auth0"]).default("none"),
    isInsecureHttpAllowed: z.boolean().default(false),
});

export type OidcProviderJsonType = z.infer<typeof OidcProviderJsonSchema>;

// =====================================================================================================================
// a provider as the server uses it: its settings document, its record id, and the secret that the database keeps apart
// from the document. The secret is null until an administrator enters one.
export type OidcProviderSettings = OidcProviderJsonType & {
    id: string;
    clientSecret: string | null;
};

// =====================================================================================================================
// the settings of one provider, as a document of them says, checked; a failure names every field that is wrong
export function parseOidcProviderJson(value: unknown): OidcProviderJsonType {
    const parsed: z.ZodSafeParseResult<OidcProviderJsonType> = OidcProviderJsonSchema.safeParse(value);

    if (!parsed.success) {
        const problems: string = parsed.error.issues.map(describeIssue).join("; ");

        throw new Error(`Invalid provider: ${problems}`);
    }

    const result: OidcProviderJsonType = parsed.data;

    return result;
}

// =====================================================================================================================
// what is wrong, and in which field of the document
function describeIssue(issue: z.core.$ZodIssue): string {
    let where: string = "(root)";

    if (issue.path.length > 0) {
        where = issue.path.join(".");
    }

    const result: string = `${where}: ${issue.message}`;

    return result;
}
