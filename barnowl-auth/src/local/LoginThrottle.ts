// =====================================================================================================================
// how many wrong passwords are allowed before logging in is refused for a while, for a user name and for an address,
// which may be many people behind one, and for how long
const ALLOWED_FAILURE_COUNT: number = 5;
const ALLOWED_FAILURE_COUNT_PER_ADDRESS: number = 30;
const LOCKED_MILLISECONDS: number = 15 * 60 * 1000;

// =====================================================================================================================
// what is remembered about the failed attempts under one key
type Failures = {
    count: number;
    lockedUntil: number;
};

// =====================================================================================================================
// slows down guessing of passwords: after a few failures under a key, a user name or an address (whose keys start with
// "address:" and which get more, since many people can be behind one), the key is refused for a while. It is kept in
// memory, so a restart forgets it, which is fine for a defence against guessing.
export class LoginThrottle {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the failures by key
    private readonly failures: Map<string, Failures> = new Map();
    // how many failures a key of a user name is allowed
    private readonly allowedFailures: number;
    // how many failures a key of an address is allowed
    private readonly allowedPerAddress: number;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(
        allowedFailures: number = ALLOWED_FAILURE_COUNT,
        allowedPerAddress: number = ALLOWED_FAILURE_COUNT_PER_ADDRESS,
    ) {
        this.allowedFailures = allowedFailures;
        this.allowedPerAddress = allowedPerAddress;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // how many seconds the key is refused for, 0 when attempts are allowed
    public secondsLocked(key: string, now: number = Date.now()): number {
        let result: number = 0;
        const entry: Failures | undefined = this.failures.get(key);

        if (entry !== undefined && entry.lockedUntil > now) {
            result = Math.ceil((entry.lockedUntil - now) / 1000);
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // notes a wrong password under the key, which locks the key once it has had too many
    public recordFailure(key: string, now: number = Date.now()): void {
        const entry: Failures = this.failures.get(key) ?? {
            count: 0,
            lockedUntil: 0,
        };

        entry.count += 1;

        const allowedFailureCount: number = key.startsWith("address:") ? this.allowedPerAddress : this.allowedFailures;

        if (entry.count >= allowedFailureCount) {
            entry.lockedUntil = now + LOCKED_MILLISECONDS;
            entry.count = 0;
        }

        this.failures.set(key, entry);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the failures under the key, after a right password
    public recordSuccess(key: string): void {
        this.failures.delete(key);
    }
}
