import type {
    DetectedTech,
    PackageVulnerabilities,
    Vulnerability,
    VulnerabilityReport,
    VulnSeverity,
} from './types';

const OSV_QUERY_URL = 'https://api.osv.dev/v1/query';
const MAX_TARGETS = 25;
const MAX_VULNS_PER_PACKAGE = 30;
const QUERY_CONCURRENCY = 5;
const SCAN_DEADLINE_MS = 6_000;

const NPM_NAME_BY_DISPLAY: Record<string, string> = {
    React: 'react',
    'Vue.js': 'vue',
    Angular: '@angular/core',
    AngularJS: 'angular',
    Svelte: 'svelte',
    SvelteKit: '@sveltejs/kit',
    'Solid.js': 'solid-js',
    Preact: 'preact',
    'Next.js': 'next',
    'Nuxt.js': 'nuxt',
    Remix: '@remix-run/react',
    Gatsby: 'gatsby',
    Astro: 'astro',
    jQuery: 'jquery',
    'jQuery UI': 'jquery-ui',
    'jQuery Migrate': 'jquery-migrate',
    Lodash: 'lodash',
    'Underscore.js': 'underscore',
    'Backbone.js': 'backbone',
    'Ember.js': 'ember-source',
    'Alpine.js': 'alpinejs',
    htmx: 'htmx.org',
    'Moment.js': 'moment',
    'Day.js': 'dayjs',
    Axios: 'axios',
    'core-js': 'core-js',
    'regenerator-runtime': 'regenerator-runtime',
    'Zone.js': 'zone.js',
    GSAP: 'gsap',
    'three.js': 'three',
    D3: 'd3',
    'Chart.js': 'chart.js',
    Swiper: 'swiper',
    Bootstrap: 'bootstrap',
    'Tailwind CSS': 'tailwindcss',
    'Socket.io': 'socket.io-client',
    Handlebars: 'handlebars',
    'Mustache.js': 'mustache',
    DOMPurify: 'dompurify',
    'Video.js': 'video.js',
    'Hls.js': 'hls.js',
    PDF_js: 'pdfjs-dist',
    'PDF.js': 'pdfjs-dist',
    Marked: 'marked',
    'Highlight.js': 'highlight.js',
    PrismJS: 'prismjs',
    'Prism.js': 'prismjs',
    Select2: 'select2',
    FullCalendar: 'fullcalendar',
    Slick: 'slick-carousel',
};

function npmNameFor(displayName: string, version: string): string | undefined {
    if (displayName === 'Popper') {
        return version.startsWith('2') ? '@popperjs/core' : 'popper.js';
    }

    return NPM_NAME_BY_DISPLAY[displayName];
}

const EXACT_VERSION_REGEX = /^\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?$/;

export interface QueryTarget {
    displayName: string;
    packageName: string;
    version: string;
}

export function collectQueryTargets(technologies: DetectedTech[]): QueryTarget[] {
    const seen = new Set<string>();
    const targets: QueryTarget[] = [];

    for (const tech of technologies) {
        const version = tech.version?.replace(/^v/i, '').trim();

        if (!version || !EXACT_VERSION_REGEX.test(version)) continue;

        const packageName = npmNameFor(tech.name, version);

        if (!packageName) continue;

        const key = `${packageName}@${version}`;

        if (seen.has(key)) continue;

        seen.add(key);
        targets.push({ displayName: tech.name, packageName, version });

        if (targets.length >= MAX_TARGETS) break;
    }

    return targets;
}

const SEVERITY_RANK: Record<VulnSeverity, number> = {
    CRITICAL: 4,
    HIGH: 3,
    MODERATE: 2,
    LOW: 1,
    UNKNOWN: 0,
};

function normalizeSeverity(raw: unknown): VulnSeverity {
    if (typeof raw !== 'string') return 'UNKNOWN';

    const upper = raw.toUpperCase();

    if (upper === 'MEDIUM') return 'MODERATE';
    if (upper in SEVERITY_RANK) return upper as VulnSeverity;

    return 'UNKNOWN';
}

interface OsvVulnRecord {
    id?: unknown;
    summary?: unknown;
    aliases?: unknown;
    database_specific?: { severity?: unknown };
}

function parseVuln(record: OsvVulnRecord): Vulnerability | null {
    if (typeof record.id !== 'string' || record.id.length === 0) return null;

    const aliases = Array.isArray(record.aliases)
        ? record.aliases.filter((a): a is string => typeof a === 'string')
        : [];

    return {
        id: record.id,
        aliases,
        summary: typeof record.summary === 'string' ? record.summary : undefined,
        severity: normalizeSeverity(record.database_specific?.severity),
        referenceUrl: `https://osv.dev/vulnerability/${encodeURIComponent(record.id)}`,
    };
}

async function queryOne(
    target: QueryTarget,
    signal: AbortSignal
): Promise<PackageVulnerabilities | null> {
    try {
        const res = await fetch(OSV_QUERY_URL, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
                package: { ecosystem: 'npm', name: target.packageName },
                version: target.version,
            }),
            signal,
        });

        if (!res.ok) return null;

        const data: { vulns?: unknown } = await res.json();
        const records = Array.isArray(data.vulns) ? (data.vulns as OsvVulnRecord[]) : [];

        const vulns = records
            .map(parseVuln)
            .filter((v): v is Vulnerability => v !== null)
            .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
            .slice(0, MAX_VULNS_PER_PACKAGE);

        return { ecosystem: 'npm', ...target, vulns };
    } catch {
        return null;
    }
}

function maxSeverityRank(pkg: PackageVulnerabilities): number {
    return pkg.vulns.length === 0 ? -1 : SEVERITY_RANK[pkg.vulns[0].severity];
}

export async function scanVulnerabilities(
    technologies: DetectedTech[]
): Promise<VulnerabilityReport> {
    const targets = collectQueryTargets(technologies);

    if (targets.length === 0) return { packages: [], failedQueries: 0 };

    const deadline = AbortSignal.timeout(SCAN_DEADLINE_MS);
    const results: Array<PackageVulnerabilities | null> = [];

    for (let i = 0; i < targets.length; i += QUERY_CONCURRENCY) {
        const batch = targets.slice(i, i + QUERY_CONCURRENCY);

        results.push(...(await Promise.all(batch.map(t => queryOne(t, deadline)))));
    }

    const packages = results
        .filter((p): p is PackageVulnerabilities => p !== null)
        .sort(
            (a, b) =>
                maxSeverityRank(b) - maxSeverityRank(a) ||
                b.vulns.length - a.vulns.length ||
                a.displayName.localeCompare(b.displayName)
        );

    return { packages, failedQueries: targets.length - packages.length };
}
