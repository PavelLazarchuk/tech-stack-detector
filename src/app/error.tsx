'use client';

export default function ErrorPage({ reset }: { reset: () => void }) {
    return (
        <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col items-center justify-center gap-4 px-4 py-24 text-center">
            <p className="text-6xl font-semibold tracking-tight">500</p>
            <h1 className="text-lg font-medium">Something went wrong</h1>
            <p className="text-sm text-zinc-500 dark:text-zinc-400">
                An unexpected error occurred while rendering this page.
            </p>
            <button
                type="button"
                onClick={reset}
                className="cursor-pointer rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-indigo-500 dark:bg-indigo-500 dark:hover:bg-indigo-400"
            >
                Try again
            </button>
        </main>
    );
}
