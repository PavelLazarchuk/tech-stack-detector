const WINDOW_MS = 60_000;
const MAX_REQUESTS_PER_WINDOW = 5;
const MAX_TRACKED_KEYS = 10_000;

const hits = new Map<string, number[]>();

export function checkRateLimit(key: string): {
    allowed: boolean;
    retryAfterSeconds: number;
} {
    const now = Date.now();
    const windowStart = now - WINDOW_MS;
    const timestamps = (hits.get(key) ?? []).filter(t => t > windowStart);

    if (timestamps.length >= MAX_REQUESTS_PER_WINDOW) {
        hits.set(key, timestamps);

        return {
            allowed: false,
            retryAfterSeconds: Math.ceil((timestamps[0] + WINDOW_MS - now) / 1000),
        };
    }

    timestamps.push(now);
    hits.set(key, timestamps);

    if (hits.size > MAX_TRACKED_KEYS) {
        for (const [k, ts] of hits) {
            if (ts.every(t => t <= windowStart)) hits.delete(k);
            if (hits.size <= MAX_TRACKED_KEYS / 2) break;
        }
    }

    return { allowed: true, retryAfterSeconds: 0 };
}
