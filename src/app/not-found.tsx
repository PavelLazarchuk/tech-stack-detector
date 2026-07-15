import Link from 'next/link';

export default function NotFound() {
    return (
        <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col items-center justify-center gap-4 px-4 py-24 text-center">
            <p className="text-6xl font-semibold tracking-tight">404</p>
            <h1 className="text-lg font-medium">This page does not exist</h1>
            <Link
                href="/"
                className="rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-indigo-500 dark:bg-indigo-500 dark:hover:bg-indigo-400"
            >
                Back to Home
            </Link>
        </main>
    );
}
