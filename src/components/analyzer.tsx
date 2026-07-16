'use client';

import { startTransition, useActionState, useEffect, useRef, useState } from 'react';

import { analyzeAction } from '@/app/actions';
import type { AnalyzeErrorCode, AnalyzeResponse } from '@/lib/detect/types';
import { Results } from './results';

const ERROR_TITLES: Record<AnalyzeErrorCode, string> = {
    invalid_url: 'Invalid URL',
    blocked_url: 'Blocked for safety',
    rate_limited: 'Slow down',
    timeout: 'Timed out',
    unreachable: 'Site unreachable',
    too_many_redirects: 'Too many redirects',
};

const PROGRESS_STEPS = [
    'Fetching page…',
    'Inspecting HTTP headers…',
    'Parsing HTML with cheerio…',
    'Matching 7,500+ signatures…',
    'Downloading JS bundles…',
    'Analyzing source maps…',
    'Checking known CVEs on OSV.dev…',
];

function ProgressSteps() {
    const [step, setStep] = useState(0);

    useEffect(() => {
        const timer = setInterval(
            () => setStep(s => Math.min(s + 1, PROGRESS_STEPS.length - 1)),
            1100
        );
        return () => clearInterval(timer);
    }, []);

    return (
        <div
            className="flex flex-col gap-2 rounded-lg border border-zinc-200 p-4 dark:border-zinc-800"
            role="status"
            aria-live="polite"
        >
            {PROGRESS_STEPS.map((label, i) => (
                <div
                    key={label}
                    className={`flex items-center gap-2 text-sm transition-opacity ${
                        i <= step ? 'opacity-100' : 'opacity-30'
                    }`}
                >
                    {i < step ? (
                        <span className="text-emerald-600 dark:text-emerald-400">✓</span>
                    ) : i === step ? (
                        <span className="inline-block h-3 w-3 animate-spin rounded-full border-2 border-zinc-400 border-t-transparent" />
                    ) : (
                        <span className="inline-block h-3 w-3 rounded-full border-2 border-zinc-300 dark:border-zinc-700" />
                    )}
                    <span
                        className={i === step ? 'font-medium' : 'text-zinc-500 dark:text-zinc-400'}
                    >
                        {label}
                    </span>
                </div>
            ))}
        </div>
    );
}

function ErrorBanner({ error }: { error: Extract<AnalyzeResponse, { ok: false }>['error'] }) {
    return (
        <div
            className="rounded-lg border border-red-300 bg-red-50 p-4 dark:border-red-900 dark:bg-red-950/40"
            role="alert"
        >
            <p className="font-medium text-red-800 dark:text-red-300">{ERROR_TITLES[error.code]}</p>
            <p className="mt-1 text-sm text-red-700 dark:text-red-400">{error.message}</p>
        </div>
    );
}

export function Analyzer({ initialUrl }: { initialUrl?: string }) {
    const [state, formAction, isPending] = useActionState<AnalyzeResponse | null, FormData>(
        analyzeAction,
        null
    );
    const autoRan = useRef(false);
    const [copied, setCopied] = useState(false);

    useEffect(() => {
        if (!initialUrl || autoRan.current) return;

        autoRan.current = true;
        const formData = new FormData();
        formData.set('url', initialUrl);

        startTransition(() => formAction(formData));
    }, [initialUrl, formAction]);

    function onSubmit(event: React.SubmitEvent<HTMLFormElement>) {
        const input = event.currentTarget.elements.namedItem('url') as HTMLInputElement;
        const value = input.value.trim();

        if (value) {
            window.history.replaceState(null, '', `?url=${encodeURIComponent(value)}`);
        }
    }

    async function copyShareLink() {
        await navigator.clipboard.writeText(window.location.href);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
    }

    return (
        <div className="flex flex-col gap-6">
            <form action={formAction} onSubmit={onSubmit} className="flex gap-2">
                <input
                    type="text"
                    name="url"
                    defaultValue={initialUrl}
                    placeholder="example.com or https://example.com"
                    autoComplete="off"
                    spellCheck={false}
                    required
                    className="min-w-0 flex-1 rounded-lg border border-zinc-300 bg-white px-4 py-2.5 text-sm outline-none placeholder:text-zinc-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-200 dark:border-zinc-700 dark:bg-zinc-900 dark:focus:border-indigo-400 dark:focus:ring-indigo-900/50"
                />
                <button
                    type="submit"
                    disabled={isPending}
                    className="cursor-pointer rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-indigo-500 dark:hover:bg-indigo-400"
                >
                    {isPending ? 'Analyzing…' : 'Analyze'}
                </button>
            </form>

            {isPending && <ProgressSteps />}

            {!isPending && state && !state.ok && <ErrorBanner error={state.error} />}

            {!isPending && state?.ok && (
                <>
                    <div className="flex justify-end">
                        <button
                            type="button"
                            onClick={copyShareLink}
                            className="cursor-pointer text-xs text-indigo-600 underline-offset-2 hover:text-indigo-500 hover:underline dark:text-indigo-400 dark:hover:text-indigo-300"
                        >
                            {copied ? 'Link copied ✓' : 'Copy shareable link'}
                        </button>
                    </div>
                    <Results result={state.result} />
                </>
            )}
        </div>
    );
}
