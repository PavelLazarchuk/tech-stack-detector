import * as cheerio from 'cheerio';

import { analyzeBundles, bundleDetections } from './bundles';
import { categoryGroup } from './category-groups';
import { fetchPage } from './fetcher';
import { runHeuristics } from './heuristics';
import type { Detection, PageInput } from './matcher';
import { matchSignatures } from './matcher';
import { scanVulnerabilities } from './osv';
import type { SignatureDb } from './signatures';
import { loadSignatures } from './signatures';
import { normalizeUrl } from './ssrf';
import type { AnalysisResult, DetectedTech, Evidence } from './types';

const MAX_HTML_MATCH_BYTES = 500 * 1024;
const MAX_INLINE_SCRIPT_BYTES = 300 * 1024;

function buildPageInput(
    finalUrl: string,
    headers: Headers,
    cookies: Map<string, string>,
    html: string
): PageInput {
    const $ = cheerio.load(html);
    const metas = new Map<string, string[]>();

    $('meta[name], meta[property]').each((_, el) => {
        const key = ($(el).attr('name') ?? $(el).attr('property'))?.toLowerCase();
        const content = $(el).attr('content');

        if (!key || content === undefined) return;

        const list = metas.get(key) ?? [];

        list.push(content);
        metas.set(key, list);
    });

    const scriptSrcs: string[] = [];
    let inlineScripts = '';

    $('script').each((_, el) => {
        const src = $(el).attr('src');

        if (src) {
            try {
                scriptSrcs.push(new URL(src, finalUrl).href);
            } catch {
                // empty
            }
        } else if (inlineScripts.length < MAX_INLINE_SCRIPT_BYTES) {
            inlineScripts += `\n${$(el).text()}`;
        }
    });

    return {
        url: finalUrl,
        headers,
        cookies,
        html: html.slice(0, MAX_HTML_MATCH_BYTES),
        $,
        metas,
        scriptSrcs,
        inlineScripts: inlineScripts.slice(0, MAX_INLINE_SCRIPT_BYTES),
    };
}

interface MergedTech {
    name: string;
    confidence: number;
    version?: string;
    evidence: Evidence[];
}

function preferVersion(a: string | undefined, b: string | undefined): string | undefined {
    if (!a) return b;
    if (!b) return a;

    return b.length > a.length ? b : a;
}

function mergeDetections(detections: Detection[]): Map<string, MergedTech> {
    const merged = new Map<string, MergedTech>();

    for (const detection of detections) {
        const existing = merged.get(detection.techName);

        if (existing) {
            existing.confidence = Math.min(100, existing.confidence + detection.confidence);
            existing.version = preferVersion(existing.version, detection.version);

            if (existing.evidence.length < 20) existing.evidence.push(detection.evidence);
        } else {
            merged.set(detection.techName, {
                name: detection.techName,
                confidence: Math.min(100, detection.confidence),
                version: detection.version,
                evidence: [detection.evidence],
            });
        }
    }

    return merged;
}

function applyImplies(merged: Map<string, MergedTech>, db: SignatureDb): void {
    for (let pass = 0; pass < 5; pass++) {
        let changed = false;

        for (const tech of [...merged.values()]) {
            const spec = db.techs.get(tech.name);

            if (!spec) continue;

            for (const implied of spec.implies) {
                if (!db.techs.has(implied.name)) continue;

                const confidence = Math.min(tech.confidence, implied.confidence);
                const existing = merged.get(implied.name);

                if (existing) {
                    if (confidence > existing.confidence) {
                        existing.confidence = confidence;
                        changed = true;
                    }
                    if (!existing.evidence.some(e => e.layer === 'implied')) {
                        existing.evidence.push({
                            layer: 'implied',
                            detail: `implied by ${tech.name}`,
                        });
                    }
                } else {
                    merged.set(implied.name, {
                        name: implied.name,
                        confidence,
                        evidence: [{ layer: 'implied', detail: `implied by ${tech.name}` }],
                    });
                    changed = true;
                }
            }
        }

        if (!changed) break;
    }
}

function applyExcludes(merged: Map<string, MergedTech>, db: SignatureDb): void {
    for (const tech of [...merged.values()]) {
        if (!merged.has(tech.name)) continue;

        const spec = db.techs.get(tech.name);

        for (const excluded of spec?.excludes ?? []) {
            merged.delete(excluded);
        }
    }
}

function toDetectedTech(merged: MergedTech, db: SignatureDb): DetectedTech {
    const spec = db.techs.get(merged.name);
    let categoryName = 'Unknown';
    let category = categoryGroup(categoryName);

    for (const catId of spec?.cats ?? []) {
        const cat = db.categories.get(catId);

        if (!cat) continue;

        categoryName = cat.name;
        category = categoryGroup(cat.name);

        if (category !== 'Other') break;
    }

    return {
        name: merged.name,
        category,
        categoryName,
        version: merged.version,
        confidence: merged.confidence,
        website: spec?.website,
        evidence: merged.evidence,
    };
}

const BOT_PROTECTION_MARKERS: Array<{
    vendor: string;
    test: (i: PageInput) => boolean;
}> = [
    {
        vendor: 'Cloudflare',
        test: i =>
            i.headers.has('cf-mitigated') ||
            i.html.includes('_cf_chl_opt') ||
            i.html.includes('Just a moment...') ||
            ((i.headers.get('server') ?? '').toLowerCase() === 'cloudflare' &&
                i.html.includes('challenge')),
    },
    { vendor: 'DataDome', test: i => i.headers.has('x-datadome') },
    {
        vendor: 'PerimeterX / HUMAN',
        test: i => i.html.includes('_pxAppId') || i.html.includes('px-captcha'),
    },
    {
        vendor: 'Akamai',
        test: i => (i.headers.get('server') ?? '') === 'AkamaiGHost',
    },
];

function detectBotProtection(input: PageInput, statusCode: number): string | undefined {
    if (statusCode !== 403 && statusCode !== 503 && statusCode !== 429) {
        return undefined;
    }
    for (const marker of BOT_PROTECTION_MARKERS) {
        if (marker.test(input)) return marker.vendor;
    }

    return 'unknown vendor';
}

export async function runAnalysis(inputUrl: string): Promise<AnalysisResult> {
    const url = normalizeUrl(inputUrl);

    const [db, page] = await Promise.all([loadSignatures(), fetchPage(url)]);

    const input = buildPageInput(page.finalUrl, page.headers, page.cookies, page.html);

    const detections: Detection[] = [...matchSignatures(db, input), ...runHeuristics(input)];

    const bundles = await analyzeBundles(input.scriptSrcs);
    detections.push(...bundleDetections(bundles));

    const merged = mergeDetections(detections);
    applyImplies(merged, db);
    applyExcludes(merged, db);

    const technologies = [...merged.values()]
        .map(m => toDetectedTech(m, db))
        .sort((a, b) => b.confidence - a.confidence || a.name.localeCompare(b.name));

    const vulnerabilities = await scanVulnerabilities(technologies);

    for (const pkg of vulnerabilities.packages) {
        if (pkg.vulns.length === 0) continue;

        const tech = technologies.find(t => t.name === pkg.displayName);

        if (tech) tech.vulnCount = (tech.vulnCount ?? 0) + pkg.vulns.length;
    }

    return {
        technologies,
        bundles,
        vulnerabilities,
        meta: {
            inputUrl,
            finalUrl: page.finalUrl,
            statusCode: page.statusCode,
            responseTimeMs: page.responseTimeMs,
            redirectChain: page.redirectChain,
            htmlBytes: page.htmlBytes,
            botProtection: detectBotProtection(input, page.statusCode),
        },
    };
}
