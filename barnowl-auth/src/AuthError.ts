// =====================================================================================================================
// why a request about logging in or about users was refused; the message is meant to be shown to the person
export type AuthErrorReason =
    | "invalid_credentials"
    | "throttled"
    | "disabled"
    | "invalid_invite"
    | "weak_password"
    | "forbidden"
    | "invalid_request"
    | "not_found"
    | "conflict";

// =====================================================================================================================
// a refusal that the person who asked can be told about, as opposed to a failure of the server
export class AuthError extends Error {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // what kind of refusal it is
    public readonly reason: AuthErrorReason;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(reason: AuthErrorReason, message: string) {
        super(message);
        this.reason = reason;
    }
}
