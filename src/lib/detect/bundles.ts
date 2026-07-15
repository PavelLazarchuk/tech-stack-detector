import { fetchAsset } from './fetcher';
import type { Detection } from './matcher';
import { sanitizeForDisplay } from './matcher';
import type { BundleLibrary, ScriptBundleReport, SourceMapPackage, SourceMapReport } from './types';

const MAX_SCRIPTS = 10;
const MAX_SCRIPT_BYTES = 2 * 1024 * 1024;
const MAX_SOURCEMAP_BYTES = 20 * 1024 * 1024;
const FETCH_CONCURRENCY = 5;
const SCRIPT_FETCH_TIMEOUT_MS = 6_000;

interface CodeSignature {
    tech: string;
    pattern: RegExp;
    evidence: string;
    versionGroup?: number;
}

const CODE_SIGNATURES: CodeSignature[] = [
    {
        tech: 'Webpack',
        pattern: /__webpack_require__|webpackChunk|webpackJsonp/,
        evidence: 'webpack runtime marker (__webpack_require__ / webpackChunk)',
    },
    {
        tech: 'Vite',
        pattern: /__vite__mapDeps|__vite__base|vite\/modulepreload-polyfill/,
        evidence: 'Vite runtime marker (__vite__mapDeps)',
    },
    {
        tech: 'React',
        pattern: /Minified React error #\d|react\.production\.min\.js/,
        evidence: 'production React marker ("Minified React error")',
    },
    {
        tech: 'React',
        pattern: /@license React[\s*]+react(?:-dom)?\.production(?:\.min)?\.js[\s*]+v(\d[\w.-]*)/,
        evidence: 'React license banner',
        versionGroup: 1,
    },
    {
        tech: 'Vue.js',
        pattern: /__VUE_OPTIONS_API__|__VUE_PROD_DEVTOOLS__/,
        evidence: 'Vue 3 feature-flag marker (__VUE_OPTIONS_API__)',
    },
    {
        tech: 'Angular',
        pattern: /\$localize|ngDevMode|platform-browser/,
        evidence: 'Angular runtime marker ($localize / ngDevMode)',
    },
    {
        tech: 'Zone.js',
        pattern: /Zone\.assertZonePatched|zone\.js/,
        evidence: 'zone.js marker',
    },
    {
        tech: 'Svelte',
        pattern: /SvelteComponent|svelte\/internal/,
        evidence: 'Svelte runtime marker (SvelteComponent)',
    },
    {
        tech: 'core-js',
        pattern: /core-js\/(?:modules|internals)|__core-js_shared__/,
        evidence: 'core-js polyfill marker',
    },
    {
        tech: 'regenerator-runtime',
        pattern: /regeneratorRuntime/,
        evidence: 'regenerator-runtime marker',
    },
];

/** "/*! lodash v4.17.21", "/** @license React v17.0.2", "jQuery v3.6.0" … */
const BANNER_REGEX =
    /\/\*[!*][\s*]{0,10}(?:@license\s+)?([A-Za-z@][A-Za-z0-9@/._ -]{1,40}?)[\s*]+v(?:ersion)?[\s:]*(\d+\.\d+[\w.-]*)/g;

const BANNER_NAME_ALIASES: Record<string, string> = {
    jquery: 'jQuery',
    'jquery javascript library': 'jQuery',
    lodash: 'Lodash',
    'lodash <https://lodash.com/>': 'Lodash',
    react: 'React',
    'react-dom': 'React',
    vue: 'Vue.js',
    bootstrap: 'Bootstrap',
    'popper.js': 'Popper',
    swiper: 'Swiper',
    gsap: 'GSAP',
};

function canonicalBannerName(raw: string): string {
    const cleaned = raw.replace(/\s+/g, ' ').trim();

    return BANNER_NAME_ALIASES[cleaned.toLowerCase()] ?? cleaned;
}

function detectBannerLibraries(code: string): BundleLibrary[] {
    const found = new Map<string, BundleLibrary>();

    BANNER_REGEX.lastIndex = 0;

    let match: RegExpExecArray | null;
    let guard = 0;

    while ((match = BANNER_REGEX.exec(code)) !== null && guard++ < 25) {
        const name = canonicalBannerName(match[1]);

        if (name.length < 2) continue;
        if (!found.has(name)) {
            found.set(name, {
                name,
                version: match[2],
                evidence: `license banner "${sanitizeForDisplay(match[0].slice(0, 80))}"`,
            });
        }
    }

    return [...found.values()];
}

function detectCodeSignatures(code: string): BundleLibrary[] {
    const found = new Map<string, BundleLibrary>();

    for (const sig of CODE_SIGNATURES) {
        const match = sig.pattern.exec(code);

        if (!match) continue;

        const version = sig.versionGroup ? match[sig.versionGroup] : undefined;
        const existing = found.get(sig.tech);

        if (!existing || (version && !existing.version)) {
            found.set(sig.tech, { name: sig.tech, version, evidence: sig.evidence });
        }
    }

    return [...found.values()];
}

const SOURCEMAP_URL_REGEX = /\/\/[#@]\s*sourceMappingURL=(\S+)/g;

function findSourceMapUrl(code: string): string | null {
    let last: string | null = null;

    SOURCEMAP_URL_REGEX.lastIndex = 0;

    let match: RegExpExecArray | null;

    while ((match = SOURCEMAP_URL_REGEX.exec(code)) !== null) {
        last = match[1];
    }

    return last;
}

const PACKAGE_PATH_REGEX = /node_modules\/((?:@[^/]+\/)?[^/]+)\//;

function packagesFromSources(
    sources: string[],
    sourcesContent: Array<string | null> | undefined
): SourceMapPackage[] {
    const byName = new Map<string, { bytes: number; files: number; hasContent: boolean }>();

    sources.forEach((source, i) => {
        const match = PACKAGE_PATH_REGEX.exec(source);

        if (!match) return;

        const name = match[1];
        const entry = byName.get(name) ?? { bytes: 0, files: 0, hasContent: false };
        entry.files += 1;

        const content = sourcesContent?.[i];
        if (typeof content === 'string') {
            entry.bytes += Buffer.byteLength(content, 'utf8');
            entry.hasContent = true;
        }

        byName.set(name, entry);
    });

    return [...byName.entries()]
        .map(([name, { bytes, files, hasContent }]) => ({
            name,
            approxBytes: hasContent ? bytes : undefined,
            fileCount: files,
        }))
        .sort((a, b) => (b.approxBytes ?? 0) - (a.approxBytes ?? 0) || b.fileCount - a.fileCount);
}

async function analyzeSourceMap(
    scriptUrl: URL,
    code: string
): Promise<SourceMapReport | undefined> {
    const ref = findSourceMapUrl(code);

    if (!ref) return undefined;

    let raw: string;
    let mapUrl: string;

    if (ref.startsWith('data:')) {
        const base64 = ref.match(/^data:application\/json[^,]*;base64,(.*)$/);

        if (!base64) return undefined;

        try {
            raw = Buffer.from(base64[1], 'base64').toString('utf8');
        } catch {
            return undefined;
        }

        mapUrl = '(inline data: URI)';
    } else {
        let resolved: URL;

        try {
            resolved = new URL(ref, scriptUrl);
        } catch {
            return undefined;
        }

        const body = await fetchAsset(resolved, MAX_SOURCEMAP_BYTES);

        if (!body) return undefined;

        raw = body.toString('utf8');
        mapUrl = resolved.href;
    }

    let parsed: { sources?: unknown; sourcesContent?: unknown };

    try {
        parsed = JSON.parse(raw);
    } catch {
        return undefined;
    }

    if (!Array.isArray(parsed.sources)) return undefined;

    const sources = parsed.sources.filter((s): s is string => typeof s === 'string');
    const sourcesContent = Array.isArray(parsed.sourcesContent)
        ? (parsed.sourcesContent as Array<string | null>)
        : undefined;

    const packages = packagesFromSources(sources, sourcesContent);

    if (packages.length === 0) return undefined;

    return { url: mapUrl, packages };
}

async function analyzeOneScript(src: string): Promise<ScriptBundleReport | null> {
    let url: URL;

    try {
        url = new URL(src);
    } catch {
        return null;
    }

    const body = await fetchAsset(url, MAX_SCRIPT_BYTES, SCRIPT_FETCH_TIMEOUT_MS);

    if (!body || body.byteLength === 0) return null;

    const code = body.toString('utf8');
    const libraries = new Map<string, BundleLibrary>();

    for (const lib of [...detectBannerLibraries(code), ...detectCodeSignatures(code)]) {
        const existing = libraries.get(lib.name);

        if (!existing || (lib.version && !existing.version)) {
            libraries.set(lib.name, lib);
        }
    }

    return {
        url: src,
        sizeBytes: body.byteLength,
        libraries: [...libraries.values()],
        sourceMap: await analyzeSourceMap(url, code),
    };
}

export async function analyzeBundles(scriptSrcs: string[]): Promise<ScriptBundleReport[]> {
    const targets = [...new Set(scriptSrcs)].slice(0, MAX_SCRIPTS);
    const reports: Array<ScriptBundleReport | null> = [];

    for (let i = 0; i < targets.length; i += FETCH_CONCURRENCY) {
        const batch = targets.slice(i, i + FETCH_CONCURRENCY);

        reports.push(...(await Promise.all(batch.map(analyzeOneScript))));
    }

    return reports.filter((r): r is ScriptBundleReport => r !== null);
}

const NOTABLE_PACKAGES: Record<string, string> = {
    react: 'React',
    'react-dom': 'React',
    vue: 'Vue.js',
    '@angular/core': 'Angular',
    svelte: 'Svelte',
    'solid-js': 'Solid.js',
    preact: 'Preact',
    next: 'Next.js',
    nuxt: 'Nuxt.js',
    '@remix-run/react': 'Remix',
    '@sveltejs/kit': 'SvelteKit',
    jquery: 'jQuery',
    lodash: 'Lodash',
    'lodash-es': 'Lodash',
    moment: 'Moment.js',
    dayjs: 'Day.js',
    axios: 'Axios',
    'core-js': 'core-js',
    gsap: 'GSAP',
    three: 'three.js',
    d3: 'D3',
    'chart.js': 'Chart.js',
    swiper: 'Swiper',
    bootstrap: 'Bootstrap',
    tailwindcss: 'Tailwind CSS',
};

export function bundleDetections(reports: ScriptBundleReport[]): Detection[] {
    const out: Detection[] = [];

    for (const report of reports) {
        const shortUrl = sanitizeForDisplay(report.url);

        for (const lib of report.libraries) {
            out.push({
                techName: lib.name,
                confidence: lib.version ? 100 : 75,
                version: lib.version,
                evidence: { layer: 'bundle', detail: `${lib.evidence} in ${shortUrl}` },
            });
        }

        for (const pkg of report.sourceMap?.packages ?? []) {
            const techName = NOTABLE_PACKAGES[pkg.name];

            if (!techName) continue;

            out.push({
                techName,
                confidence: 100,
                evidence: {
                    layer: 'sourcemap',
                    detail: `"${pkg.name}" (${pkg.fileCount} file${pkg.fileCount === 1 ? '' : 's'}) in source map of ${shortUrl}`,
                },
            });
        }
    }

    return out;
}
