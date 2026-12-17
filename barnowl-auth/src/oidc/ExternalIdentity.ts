// =====================================================================================================================
// what a provider says about a person who has logged in through it, in the terms of this server: who vouches for them,
// what that one calls them, what they are called, and the groups they are in
export type ExternalIdentity = {
    issuer: string;
    subject: string;
    username: string;
    displayName: string;
    email: string | null;
    groupNames: string[];
};
