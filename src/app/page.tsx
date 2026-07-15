import { Analyzer } from '@/components/analyzer';

export default async function Home({
    searchParams,
}: {
    searchParams: Promise<{ url?: string | string[] }>;
}) {
    const params = await searchParams;
    const initialUrl = typeof params.url === 'string' ? params.url : undefined;

    return (
        <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col gap-8 px-4 py-12 sm:py-16">
            <header className="flex flex-col gap-2">
                <h1 className="text-3xl font-semibold tracking-tight">Tech Stack Detector</h1>
                <p className="text-sm text-zinc-600 dark:text-zinc-400">
                    Paste a URL to see which frameworks, libraries, CMS, hosting and analytics the
                    site is built with. Detection runs server-side across HTTP headers, HTML, script
                    sources and JS bundles.
                </p>
            </header>
            <Analyzer initialUrl={initialUrl} />
        </main>
    );
}
