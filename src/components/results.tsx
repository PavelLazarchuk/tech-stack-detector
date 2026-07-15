import { GROUP_ORDER } from '@/lib/detect/category-groups';
import type {
    AnalysisResult,
    DetectedTech,
    DetectionLayer,
    ScriptBundleReport,
} from '@/lib/detect/types';

const LAYER_LABELS: Record<DetectionLayer, string> = {
    headers: 'HTTP header',
    cookies: 'Cookie',
    html: 'HTML',
    meta: 'Meta tag',
    scriptSrc: 'Script URL',
    url: 'Page URL',
    dom: 'DOM element',
    js: 'JS global',
    heuristic: 'Heuristic',
    implied: 'Implied',
    bundle: 'Bundle code',
    sourcemap: 'Source map',
};

function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function ConfidenceBadge({ confidence }: { confidence: number }) {
    const tier =
        confidence >= 90
            ? 'border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-400'
            : confidence >= 60
              ? 'border-amber-300 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-400'
              : 'border-zinc-300 bg-zinc-50 text-zinc-600 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-400';

    return (
        <span
            className={`rounded-full border px-2 py-0.5 text-xs font-medium tabular-nums ${tier}`}
            title="Detection confidence"
        >
            {confidence}%
        </span>
    );
}

function TechCard({ tech }: { tech: DetectedTech }) {
    return (
        <details className="group rounded-lg border border-zinc-200 bg-white transition-colors open:border-zinc-300 dark:border-zinc-800 dark:bg-zinc-900/50 dark:open:border-zinc-700">
            <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 [&::-webkit-details-marker]:hidden">
                <span className="font-medium">{tech.name}</span>
                {tech.version && (
                    <span className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-xs text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300">
                        v{tech.version}
                    </span>
                )}
                <span className="text-xs text-zinc-400 dark:text-zinc-500">
                    {tech.categoryName}
                </span>
                <span className="ml-auto flex items-center gap-2">
                    <ConfidenceBadge confidence={tech.confidence} />
                    <span className="text-zinc-400 transition-transform group-open:rotate-90">
                        ›
                    </span>
                </span>
            </summary>
            <div className="border-t border-zinc-100 px-4 py-3 dark:border-zinc-800">
                <p className="mb-2 text-xs font-medium uppercase tracking-wide text-zinc-400 dark:text-zinc-500">
                    Evidence
                </p>
                <ul className="flex flex-col gap-1.5">
                    {tech.evidence.map((e, i) => (
                        <li key={i} className="flex gap-2 text-xs">
                            <span className="shrink-0 rounded bg-zinc-100 px-1.5 py-0.5 font-medium text-zinc-500 dark:bg-zinc-800 dark:text-zinc-400">
                                {LAYER_LABELS[e.layer]}
                            </span>
                            <span className="break-all text-zinc-600 dark:text-zinc-300">
                                {e.detail}
                            </span>
                        </li>
                    ))}
                </ul>
                {tech.website && (
                    <p className="mt-3 text-xs text-zinc-400">
                        <a
                            href={tech.website}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-indigo-600 underline-offset-2 hover:underline dark:text-indigo-400"
                        >
                            {tech.website}
                        </a>
                    </p>
                )}
            </div>
        </details>
    );
}

function MetaBar({ meta }: { meta: AnalysisResult['meta'] }) {
    return (
        <div className="rounded-lg border border-zinc-200 bg-zinc-50 px-4 py-3 text-sm dark:border-zinc-800 dark:bg-zinc-900/50">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                <span className="break-all font-medium">{meta.finalUrl}</span>
                <span
                    className={
                        meta.statusCode < 400
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-red-600 dark:text-red-400'
                    }
                >
                    HTTP {meta.statusCode}
                </span>
                <span className="text-zinc-500">{meta.responseTimeMs} ms</span>
                <span className="text-zinc-500">{formatBytes(meta.htmlBytes)} HTML</span>
            </div>
            {meta.redirectChain.length > 0 && (
                <details className="mt-2">
                    <summary className="cursor-pointer text-xs text-zinc-500">
                        {meta.redirectChain.length} redirect
                        {meta.redirectChain.length === 1 ? '' : 's'}
                    </summary>
                    <ol className="mt-1 flex flex-col gap-0.5 text-xs text-zinc-500">
                        {meta.redirectChain.map((hop, i) => (
                            <li key={i} className="break-all">
                                {hop.statusCode} ← {hop.url}
                            </li>
                        ))}
                        <li className="break-all">200 → {meta.finalUrl}</li>
                    </ol>
                </details>
            )}
        </div>
    );
}

function BundleSection({ bundles }: { bundles: ScriptBundleReport[] }) {
    const withFindings = bundles.filter(b => b.libraries.length > 0 || b.sourceMap);

    return (
        <section className="flex flex-col gap-3">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
                JS bundle analysis · {bundles.length} script
                {bundles.length === 1 ? '' : 's'} inspected
            </h2>
            {withFindings.length === 0 && (
                <p className="text-sm text-zinc-500">
                    No library banners or source maps found inside the downloaded scripts.
                </p>
            )}
            {withFindings.map(bundle => (
                <div
                    key={bundle.url}
                    className="rounded-lg border border-zinc-200 px-4 py-3 dark:border-zinc-800"
                >
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                        <span className="break-all font-mono text-xs text-zinc-600 dark:text-zinc-300">
                            {bundle.url}
                        </span>
                        <span className="text-xs text-zinc-400">
                            {formatBytes(bundle.sizeBytes)}
                        </span>
                    </div>
                    {bundle.libraries.length > 0 && (
                        <ul className="mt-2 flex flex-wrap gap-1.5">
                            {bundle.libraries.map(lib => (
                                <li
                                    key={lib.name}
                                    className="rounded bg-zinc-100 px-2 py-0.5 text-xs dark:bg-zinc-800"
                                    title={lib.evidence}
                                >
                                    {lib.name}
                                    {lib.version && (
                                        <span className="text-zinc-500"> v{lib.version}</span>
                                    )}
                                </li>
                            ))}
                        </ul>
                    )}
                    {bundle.sourceMap && (
                        <details className="mt-2">
                            <summary className="cursor-pointer text-xs text-zinc-500">
                                Source map: {bundle.sourceMap.packages.length} npm package
                                {bundle.sourceMap.packages.length === 1 ? '' : 's'} reconstructed
                            </summary>
                            <table className="mt-2 w-full text-left text-xs">
                                <thead>
                                    <tr className="text-zinc-400">
                                        <th className="py-1 pr-4 font-medium">package</th>
                                        <th className="py-1 pr-4 font-medium">files</th>
                                        <th className="py-1 font-medium">approx. source size</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {bundle.sourceMap.packages.slice(0, 40).map(pkg => (
                                        <tr
                                            key={pkg.name}
                                            className="border-t border-zinc-100 dark:border-zinc-800"
                                        >
                                            <td className="break-all py-1 pr-4 font-mono">
                                                {pkg.name}
                                            </td>
                                            <td className="py-1 pr-4 tabular-nums">
                                                {pkg.fileCount}
                                            </td>
                                            <td className="py-1 tabular-nums">
                                                {pkg.approxBytes !== undefined
                                                    ? formatBytes(pkg.approxBytes)
                                                    : '—'}
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                            {bundle.sourceMap.packages.length > 40 && (
                                <p className="mt-1 text-xs text-zinc-400">
                                    …and {bundle.sourceMap.packages.length - 40} more
                                </p>
                            )}
                        </details>
                    )}
                </div>
            ))}
        </section>
    );
}

export function Results({ result }: { result: AnalysisResult }) {
    const { technologies, bundles, meta } = result;
    const groups = GROUP_ORDER.map(group => ({
        group,
        techs: technologies.filter(t => t.category === group),
    })).filter(({ techs }) => techs.length > 0);

    return (
        <div className="flex flex-col gap-6">
            <MetaBar meta={meta} />

            {meta.botProtection && (
                <div
                    className="rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm dark:border-amber-900 dark:bg-amber-950/40"
                    role="alert"
                >
                    <p className="font-medium text-amber-800 dark:text-amber-300">
                        Bot protection detected ({meta.botProtection})
                    </p>
                    <p className="mt-1 text-amber-700 dark:text-amber-400">
                        The site answered with HTTP {meta.statusCode} and looks like a challenge
                        page — results below are likely incomplete.
                    </p>
                </div>
            )}

            {technologies.length === 0 ? (
                <p className="text-sm text-zinc-500">
                    No known technologies detected. The site may render everything at runtime or
                    hide its stack.
                </p>
            ) : (
                groups.map(({ group, techs }) => (
                    <section key={group} className="flex flex-col gap-3">
                        <h2 className="text-sm font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
                            {group} · {techs.length}
                        </h2>
                        <div className="flex flex-col gap-2">
                            {techs.map(tech => (
                                <TechCard key={tech.name} tech={tech} />
                            ))}
                        </div>
                    </section>
                ))
            )}

            {bundles.length > 0 && <BundleSection bundles={bundles} />}
        </div>
    );
}
