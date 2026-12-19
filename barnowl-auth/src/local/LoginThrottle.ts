import * as crypto from "node:crypto";
import * as perfHooks from "node:perf_hooks";

// =====================================================================================================================
// how many wrong passwords are allowed before logging in is refused for a while, for a user name and for an address,
// which may be many people behind one, how long the failure window and lock last, and the caps on key count and length
const ALLOWED_FAILURE_COUNT: number = 5;
const ALLOWED_FAILURE_COUNT_PER_ADDRESS: number = 30;
const FAILURE_WINDOW_MILLISECONDS: number = 15 * 60 * 1000;
const LOCKED_MILLISECONDS: number = 15 * 60 * 1000;
const SWEEP_INTERVAL_MILLISECONDS: number = 5 * 60 * 1000;
const MAXIMUM_TRACKED_KEY_COUNT: number = 10_000;
const MAXIMUM_KEY_LENGTH: number = 280;

// =====================================================================================================================
// what is remembered about the failed attempts under one key within the current failure window
type FailureBucket = {
    count: number;
    firstFailureAt: number;
    lockedUntil: number;
};

// =====================================================================================================================
// slows down guessing of passwords: after a few failures within a window under a key, a user name or an address (whose
// keys start with "address:" and which get more, since many people can be behind one), the key is refused for a while.
// Timing uses a monotonic clock by default so system clock adjustments cannot shorten or extend locks; oversized keys
// are SHA-256 normalized and total tracked keys are capped so sprayed inputs cannot grow memory. State is per-process
// in memory: move the buckets to a database table if the server ever runs across multiple nodes.
export class LoginThrottle {

    // =================================================================================================================
    // CLASS
    // =================================================================================================================
    // -----------------------------------------------------------------------------------------------------------------
    // current monotonic timestamp in milliseconds, immune to wall-clock adjustments
    public static monotonicNow(): number {
        const result: number = perfHooks.performance.now();

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // bounds individual key length with SHA-256 while preserving the "address:" or "user:" scope prefix
    private static normalizeKey(key: string): string {
        let result: string = key;

        if (key.length > MAXIMUM_KEY_LENGTH) {
            const prefix: string = key.startsWith("address:") ? "address:" : "user:";
            const digest: string = crypto.createHash("sha256").update(key).digest("hex");

            result = `${prefix}sha256:${digest}`;
        }

        return result;
    }

    // =================================================================================================================
    // INSTANCE
    // =================================================================================================================
    // the failure buckets by normalized key, ordered from oldest update to newest
    private readonly failures: Map<string, FailureBucket> = new Map();
    // how many failures a key of a user name is allowed within one window
    private readonly allowedFailures: number;
    // how many failures a key of an address is allowed within one window
    private readonly allowedPerAddress: number;
    // the most keys kept in memory at once during a username or address spray
    private readonly maximumTrackedKeyCount: number;
    // when expired buckets were last swept across the map, or null before the first sweep
    private lastSweptAt: number | null = null;

    // -----------------------------------------------------------------------------------------------------------------
    constructor(
        allowedFailures: number = ALLOWED_FAILURE_COUNT,
        allowedPerAddress: number = ALLOWED_FAILURE_COUNT_PER_ADDRESS,
        maximumTrackedKeyCount: number = MAXIMUM_TRACKED_KEY_COUNT,
    ) {
        this.allowedFailures = allowedFailures;
        this.allowedPerAddress = allowedPerAddress;
        this.maximumTrackedKeyCount = maximumTrackedKeyCount;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // how many seconds the key is refused for, 0 when attempts are allowed
    public secondsLocked(key: string, now: number = LoginThrottle.monotonicNow()): number {
        let result: number = 0;
        const normalizedKey: string = LoginThrottle.normalizeKey(key);
        const bucket: FailureBucket | undefined = this.failures.get(normalizedKey);

        if (bucket !== undefined) {
            if (this.isBucketExpired(bucket, now)) {
                this.failures.delete(normalizedKey);
            }
            else if (bucket.lockedUntil > now) {
                result = Math.ceil((bucket.lockedUntil - now) / 1000);
            }
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // notes a wrong password under the key, locking the key once it reaches its allowed count within the window
    public recordFailure(key: string, now: number = LoginThrottle.monotonicNow()): void {
        this.sweepExpiredIfDue(now);

        const normalizedKey: string = LoginThrottle.normalizeKey(key);
        const existingBucket: FailureBucket | undefined = this.failures.get(normalizedKey);
        let bucket: FailureBucket;

        if (existingBucket !== undefined && !this.isBucketExpired(existingBucket, now)) {
            bucket = existingBucket;
        }
        else {
            bucket = {
                count: 0,
                firstFailureAt: now,
                lockedUntil: 0,
            };
        }

        bucket.count += 1;

        const allowedFailureCount: number = normalizedKey.startsWith("address:")
            ? this.allowedPerAddress
            : this.allowedFailures;

        if (bucket.count >= allowedFailureCount) {
            bucket.lockedUntil = now + LOCKED_MILLISECONDS;
            bucket.count = 0;
        }

        this.failures.delete(normalizedKey);
        this.failures.set(normalizedKey, bucket);
        this.evictOldestIfOverCapacity(now);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // forgets the failures under the key, after a right password
    public recordSuccess(key: string): void {
        const normalizedKey: string = LoginThrottle.normalizeKey(key);

        this.failures.delete(normalizedKey);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // how many active (non-expired) keys are currently tracked
    public trackedKeyCount(now: number = LoginThrottle.monotonicNow()): number {
        this.sweepExpired(now);
        const result: number = this.failures.size;

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // whether a bucket's lock or unlocked failure window has passed
    private isBucketExpired(bucket: FailureBucket, now: number): boolean {
        let result: boolean;

        if (bucket.lockedUntil > 0) {
            result = bucket.lockedUntil <= now;
        }
        else {
            result = now - bucket.firstFailureAt >= FAILURE_WINDOW_MILLISECONDS;
        }

        return result;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // sweeps expired buckets periodically so stale keys do not sit in memory
    private sweepExpiredIfDue(now: number): void {
        const isIntervalElapsed: boolean = this.lastSweptAt === null
            || now - this.lastSweptAt >= SWEEP_INTERVAL_MILLISECONDS;
        const isAtCapacity: boolean = this.failures.size >= this.maximumTrackedKeyCount;

        if (isIntervalElapsed || isAtCapacity) {
            this.sweepExpired(now);
        }
    }

    // -----------------------------------------------------------------------------------------------------------------
    // drops every expired bucket from the map
    private sweepExpired(now: number): void {
        for (const [trackedKey, bucket] of this.failures.entries()) {
            if (this.isBucketExpired(bucket, now)) {
                this.failures.delete(trackedKey);
            }
        }

        this.lastSweptAt = now;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // bounds memory strictly by dropping the oldest tracked keys when capacity is exceeded
    private evictOldestIfOverCapacity(now: number): void {
        if (this.failures.size > this.maximumTrackedKeyCount) {
            this.sweepExpired(now);
        }

        while (this.failures.size > this.maximumTrackedKeyCount) {
            const oldestKey: string | undefined = this.failures.keys().next().value;

            if (oldestKey !== undefined) {
                this.failures.delete(oldestKey);
            }
        }
    }
}
