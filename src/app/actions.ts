'use server';

import { headers } from 'next/headers';

import { runAnalysis } from '@/lib/detect/analyze';
import { TooManyRedirectsError } from '@/lib/detect/fetcher';
import { BlockedUrlError, InvalidUrlError } from '@/lib/detect/ssrf';
import type { AnalyzeResponse } from '@/lib/detect/types';
import { checkRateLimit } from '@/lib/rate-limit';

const MAX_INPUT_LENGTH = 2048;

async function clientIp(): Promise<string> {
    const h = await headers();

    return h.get('x-forwarded-for')?.split(',')[0]?.trim() || h.get('x-real-ip') || 'unknown';
}

export async function analyzeSite(url: string): Promise<AnalyzeResponse> {
    const limit = checkRateLimit(await clientIp());

    if (!limit.allowed) {
        return {
            ok: false,
            error: {
                code: 'rate_limited',
                message: `Too many requests — try again in ${limit.retryAfterSeconds}s.`,
            },
        };
    }

    if (typeof url !== 'string' || url.length > MAX_INPUT_LENGTH) {
        return {
            ok: false,
            error: { code: 'invalid_url', message: 'URL is missing or too long.' },
        };
    }

    try {
        return { ok: true, result: await runAnalysis(url) };
    } catch (err) {
        if (err instanceof InvalidUrlError) {
            return {
                ok: false,
                error: { code: 'invalid_url', message: err.message },
            };
        }
        if (err instanceof BlockedUrlError) {
            return {
                ok: false,
                error: { code: 'blocked_url', message: err.message },
            };
        }
        if (err instanceof TooManyRedirectsError) {
            return {
                ok: false,
                error: { code: 'too_many_redirects', message: err.message },
            };
        }
        if (err instanceof Error && err.name === 'TimeoutError') {
            return {
                ok: false,
                error: {
                    code: 'timeout',
                    message: 'The site did not respond within 10 seconds.',
                },
            };
        }

        return {
            ok: false,
            error: {
                code: 'unreachable',
                message:
                    'Could not reach the site (connection refused, TLS failure, or network error).',
            },
        };
    }
}

export async function analyzeAction(
    _prev: AnalyzeResponse | null,
    formData: FormData
): Promise<AnalyzeResponse> {
    const url = formData.get('url');

    return analyzeSite(typeof url === 'string' ? url : '');
}
