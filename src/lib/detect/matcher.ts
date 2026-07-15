import type { CheerioAPI } from 'cheerio';

import type { CompiledPattern, CompiledTech, SignatureDb } from './signatures';
import { resolveVersion } from './signatures';
import type { DetectionLayer, Evidence } from './types';

export interface PageInput {
    url: string;
    headers: Headers;
    cookies: Map<string, string>;
    html: string;
    $: CheerioAPI;
    metas: Map<string, string[]>;
    scriptSrcs: string[];
    inlineScripts: string;
}

export interface Detection {
    techName: string;
    confidence: number;
    version?: string;
    evidence: Evidence;
}

const VALUE_PREVIEW_LENGTH = 160;

export function sanitizeForDisplay(value: string): string {
    const cleaned = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();

    return cleaned.length > VALUE_PREVIEW_LENGTH
        ? `${cleaned.slice(0, VALUE_PREVIEW_LENGTH)}…`
        : cleaned;
}

function tryPattern(
    pattern: CompiledPattern,
    value: string
): { version?: string; matched: string } | null {
    if (!pattern.regex) return { matched: '' };

    const match = pattern.regex.exec(value);

    if (!match) return null;

    return {
        matched: match[0],
        version: pattern.versionTemplate
            ? resolveVersion(pattern.versionTemplate, match)
            : undefined,
    };
}

function evidenceDetail(what: string, pattern: CompiledPattern, matched: string): string {
    const patternPart = pattern.regex ? ` matched /${pattern.source}/` : ' present';
    const valuePart = matched ? ` — "${sanitizeForDisplay(matched)}"` : '';

    return `${what}${patternPart}${valuePart}`;
}

function matchNamedValues(
    tech: CompiledTech,
    layer: DetectionLayer,
    entries: Array<{ name: string; patterns: CompiledPattern[] }> | undefined,
    getValues: (name: string) => string[],
    label: string,
    out: Detection[]
): void {
    if (!entries) return;
    for (const { name, patterns } of entries) {
        for (const value of getValues(name)) {
            for (const pattern of patterns) {
                const hit = tryPattern(pattern, value);

                if (!hit) continue;

                out.push({
                    techName: tech.name,
                    confidence: pattern.confidence,
                    version: hit.version,
                    evidence: {
                        layer,
                        detail: evidenceDetail(
                            `${label} "${name}: ${sanitizeForDisplay(value)}"`,
                            pattern,
                            hit.matched
                        ),
                    },
                });
            }
        }
    }
}

function matchStringList(
    tech: CompiledTech,
    layer: DetectionLayer,
    patterns: CompiledPattern[] | undefined,
    values: string[],
    label: string,
    out: Detection[]
): void {
    if (!patterns) return;

    for (const pattern of patterns) {
        if (!pattern.regex) continue;

        for (const value of values) {
            const hit = tryPattern(pattern, value);

            if (!hit) continue;

            out.push({
                techName: tech.name,
                confidence: pattern.confidence,
                version: hit.version,
                evidence: {
                    layer,
                    detail: evidenceDetail(
                        `${label} "${sanitizeForDisplay(value)}"`,
                        pattern,
                        hit.matched
                    ),
                },
            });

            break;
        }
    }
}

const JS_KEY_MIN_LENGTH = 6;
const JS_HEURISTIC_MAX_CONFIDENCE = 50;

function isDistinctiveJsKey(key: string): boolean {
    if (key.length < JS_KEY_MIN_LENGTH) return false;
    if (!/^[A-Za-z_$][\w.$-]*$/.test(key)) return false;

    return /[A-Z_.]/.test(key);
}

function matchJsGlobals(tech: CompiledTech, input: PageInput, out: Detection[]): void {
    if (!tech.js) return;

    for (const { key, patterns } of tech.js) {
        if (!isDistinctiveJsKey(key)) continue;
        if (patterns.some(p => p.regex !== null)) continue;
        if (!input.inlineScripts.includes(key)) continue;

        const confidence = Math.min(JS_HEURISTIC_MAX_CONFIDENCE, patterns[0]?.confidence ?? 100);

        out.push({
            techName: tech.name,
            confidence,
            evidence: {
                layer: 'js',
                detail: `JavaScript global "${key}" referenced in inline script (static heuristic)`,
            },
        });

        break;
    }
}

function matchDom(tech: CompiledTech, input: PageInput, out: Detection[]): void {
    if (!tech.dom) return;

    for (const check of tech.dom) {
        let elements;

        try {
            elements = input.$(check.selector);
        } catch {
            continue;
        }

        if (elements.length === 0) continue;

        if (check.exists && !check.text && !check.attributes) {
            out.push({
                techName: tech.name,
                confidence: 100,
                evidence: {
                    layer: 'dom',
                    detail: `element matching selector "${sanitizeForDisplay(check.selector)}" found`,
                },
            });

            continue;
        }

        if (check.text?.regex) {
            const text = elements.first().text();
            const hit = tryPattern(check.text, text);

            if (hit) {
                out.push({
                    techName: tech.name,
                    confidence: check.text.confidence,
                    version: hit.version,
                    evidence: {
                        layer: 'dom',
                        detail: evidenceDetail(
                            `text of "${sanitizeForDisplay(check.selector)}"`,
                            check.text,
                            hit.matched
                        ),
                    },
                });
            }
        }

        if (check.attributes) {
            for (const { attribute, pattern } of check.attributes) {
                let matchedValue: string | undefined;
                elements.each((_, el) => {
                    const value = input.$(el).attr(attribute);
                    if (value === undefined) return;
                    if (!pattern.regex) {
                        matchedValue = value;
                        return false;
                    }
                    if (pattern.regex.test(value)) {
                        matchedValue = value;
                        return false;
                    }
                });

                if (matchedValue === undefined) continue;

                const hit = tryPattern(pattern, matchedValue);

                out.push({
                    techName: tech.name,
                    confidence: pattern.confidence,
                    version: hit?.version,
                    evidence: {
                        layer: 'dom',
                        detail: evidenceDetail(
                            `attribute "${attribute}" on "${sanitizeForDisplay(check.selector)}"`,
                            pattern,
                            matchedValue
                        ),
                    },
                });
            }
        }
    }
}

export function matchSignatures(db: SignatureDb, input: PageInput): Detection[] {
    const detections: Detection[] = [];

    const headerValues = (name: string): string[] => {
        try {
            const value = input.headers.get(name);
            return value === null ? [] : [value];
        } catch {
            return [];
        }
    };

    const cookieValues = (name: string): string[] => {
        for (const [cookieName, value] of input.cookies) {
            if (cookieName.toLowerCase() === name) return [value];
        }

        return [];
    };

    const metaValues = (name: string): string[] => input.metas.get(name) ?? [];

    for (const tech of db.techs.values()) {
        matchNamedValues(tech, 'headers', tech.headers, headerValues, 'header', detections);
        matchNamedValues(tech, 'cookies', tech.cookies, cookieValues, 'cookie', detections);
        matchNamedValues(tech, 'meta', tech.meta, metaValues, 'meta', detections);
        matchStringList(tech, 'html', tech.html, [input.html], 'HTML', detections);
        matchStringList(
            tech,
            'scriptSrc',
            tech.scriptSrc,
            input.scriptSrcs,
            'script src',
            detections
        );
        matchStringList(tech, 'url', tech.url, [input.url], 'page URL', detections);
        matchJsGlobals(tech, input, detections);
        matchDom(tech, input, detections);
    }

    return detections;
}
