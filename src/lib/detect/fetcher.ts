import { assertPublicHost } from './ssrf';
import type { RedirectHop } from './types';

const USER_AGENT =
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 ' +
    '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const BROWSER_HEADERS: Record<string, string> = {
    'user-agent': USER_AGENT,
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'accept-language': 'en-US,en;q=0.9',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"macOS"',
    'upgrade-insecure-requests': '1',
};

export const PAGE_TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 8;
const MAX_HTML_BYTES = 3 * 1024 * 1024;

export class TooManyRedirectsError extends Error {
    constructor() {
        super(`Stopped after ${MAX_REDIRECTS} redirects.`);
        this.name = 'TooManyRedirectsError';
    }
}

export interface FetchedPage {
    finalUrl: string;
    statusCode: number;
    responseTimeMs: number;
    redirectChain: RedirectHop[];
    headers: Headers;
    cookies: Map<string, string>;
    html: string;
    htmlBytes: number;
}

function collectCookies(headers: Headers, into: Map<string, string>): void {
    for (const raw of headers.getSetCookie()) {
        const [pair] = raw.split(';');
        const eq = pair.indexOf('=');

        if (eq > 0) into.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
}

async function readBodyCapped(res: Response, cap: number): Promise<Buffer> {
    if (!res.body) return Buffer.alloc(0);

    const chunks: Uint8Array[] = [];
    let total = 0;

    const reader = res.body.getReader();
    for (;;) {
        const { done, value } = await reader.read();

        if (done) break;

        total += value.byteLength;

        if (total > cap) {
            chunks.push(value.subarray(0, value.byteLength - (total - cap)));
            await reader.cancel().catch(() => {});

            break;
        }

        chunks.push(value);
    }

    return Buffer.concat(chunks);
}

export async function fetchPage(startUrl: URL): Promise<FetchedPage> {
    const deadline = AbortSignal.timeout(PAGE_TIMEOUT_MS);
    const redirectChain: RedirectHop[] = [];
    const cookies = new Map<string, string>();
    const startedAt = performance.now();

    let current = startUrl;

    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        await assertPublicHost(current);

        const res = await fetch(current, {
            headers: BROWSER_HEADERS,
            redirect: 'manual',
            signal: deadline,
        });

        collectCookies(res.headers, cookies);

        const location = res.headers.get('location');

        if (res.status >= 300 && res.status < 400 && location) {
            redirectChain.push({ url: current.href, statusCode: res.status });
            await res.body?.cancel().catch(() => {});
            current = new URL(location, current);

            continue;
        }

        const body = await readBodyCapped(res, MAX_HTML_BYTES);

        return {
            finalUrl: current.href,
            statusCode: res.status,
            responseTimeMs: Math.round(performance.now() - startedAt),
            redirectChain,
            headers: res.headers,
            cookies,
            html: body.toString('utf8'),
            htmlBytes: body.byteLength,
        };
    }

    throw new TooManyRedirectsError();
}

export async function fetchAsset(
    url: URL,
    maxBytes: number,
    timeoutMs = 8_000
): Promise<Buffer | null> {
    try {
        const deadline = AbortSignal.timeout(timeoutMs);
        let current = url;

        for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
            if (current.protocol !== 'http:' && current.protocol !== 'https:') {
                return null;
            }

            await assertPublicHost(current);

            const res = await fetch(current, {
                headers: { 'user-agent': USER_AGENT, accept: '*/*' },
                redirect: 'manual',
                signal: deadline,
            });
            const location = res.headers.get('location');

            if (res.status >= 300 && res.status < 400 && location) {
                await res.body?.cancel().catch(() => {});
                current = new URL(location, current);
                continue;
            }
            if (!res.ok) return null;

            return await readBodyCapped(res, maxBytes);
        }
        return null;
    } catch {
        return null;
    }
}
