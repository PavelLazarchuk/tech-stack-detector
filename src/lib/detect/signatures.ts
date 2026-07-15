import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';

export interface CompiledPattern {
    regex: RegExp | null;
    source: string;
    confidence: number;
    versionTemplate?: string;
}

export interface CompiledDomCheck {
    selector: string;
    text?: CompiledPattern;
    attributes?: Array<{ attribute: string; pattern: CompiledPattern }>;
    exists: boolean;
}

export interface CompiledTech {
    name: string;
    cats: number[];
    website?: string;
    implies: Array<{ name: string; confidence: number }>;
    excludes: string[];
    headers?: Array<{ name: string; patterns: CompiledPattern[] }>;
    cookies?: Array<{ name: string; patterns: CompiledPattern[] }>;
    meta?: Array<{ name: string; patterns: CompiledPattern[] }>;
    html?: CompiledPattern[];
    scriptSrc?: CompiledPattern[];
    url?: CompiledPattern[];
    js?: Array<{ key: string; patterns: CompiledPattern[] }>;
    dom?: CompiledDomCheck[];
}

export interface SignatureDb {
    techs: Map<string, CompiledTech>;
    categories: Map<number, { name: string; priority: number }>;
}

export function parsePattern(raw: string): CompiledPattern {
    const [source, ...tags] = raw.split('\\;');
    let confidence = 100;
    let versionTemplate: string | undefined;

    for (const tag of tags) {
        const colon = tag.indexOf(':');

        if (colon === -1) continue;

        const key = tag.slice(0, colon);
        const value = tag.slice(colon + 1);

        if (key === 'confidence') {
            const parsed = Number.parseInt(value, 10);

            if (Number.isFinite(parsed)) confidence = Math.min(100, parsed);
        } else if (key === 'version') {
            versionTemplate = value;
        }
    }

    let regex: RegExp | null = null;

    if (source !== '') {
        try {
            regex = new RegExp(source, 'i');
        } catch {
            try {
                regex = new RegExp(source.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
            } catch {
                regex = null;
            }
        }
    }
    return { regex, source, confidence, versionTemplate };
}

export function resolveVersion(template: string, match: RegExpMatchArray): string | undefined {
    let resolved = template;
    const refs = template.match(/\\(\d+)/g);

    if (refs) {
        for (const ref of refs) {
            const index = Number.parseInt(ref.slice(1), 10);
            const group = match[index] ?? '';
            const ternary = new RegExp(`\\\\${index}\\?([^:]*):(.*)$`).exec(resolved);

            if (ternary) {
                const branch = group ? ternary[1] : ternary[2];
                resolved = resolved.replace(ternary[0], () => branch);
            }

            resolved = resolved.replace(ref, () => group);
        }
    }
    const version = resolved.trim();

    return version || undefined;
}

type RawPatterns = string | string[];

interface RawTech {
    cats?: number[];
    website?: string;
    implies?: RawPatterns;
    excludes?: RawPatterns;
    headers?: Record<string, string>;
    cookies?: Record<string, string>;
    meta?: Record<string, RawPatterns>;
    html?: RawPatterns;
    scriptSrc?: RawPatterns;
    scripts?: RawPatterns;
    url?: RawPatterns;
    js?: Record<string, string>;
    dom?:
        | string
        | string[]
        | Record<
              string,
              {
                  exists?: string;
                  text?: RawPatterns;
                  attributes?: Record<string, string>;
                  properties?: Record<string, string>;
              }
          >;
}

function toArray(value: RawPatterns | undefined): string[] {
    if (value === undefined) return [];

    return Array.isArray(value) ? value : [value];
}

function compilePatterns(value: RawPatterns | undefined): CompiledPattern[] {
    return toArray(value).map(parsePattern);
}

function compileNamed(
    record: Record<string, RawPatterns> | undefined,
    lowercaseNames: boolean
): Array<{ name: string; patterns: CompiledPattern[] }> | undefined {
    if (!record) return undefined;

    const entries = Object.entries(record).map(([name, patterns]) => ({
        name: lowercaseNames ? name.trim().toLowerCase() : name.trim(),
        patterns: compilePatterns(patterns),
    }));

    return entries.length > 0 ? entries : undefined;
}

function compileImplies(
    value: RawPatterns | undefined
): Array<{ name: string; confidence: number }> {
    return toArray(value).map(raw => {
        const { source, confidence } = parsePattern(raw);

        return { name: source, confidence };
    });
}

function compileDom(raw: RawTech['dom']): CompiledDomCheck[] | undefined {
    if (!raw) return undefined;

    const checks: CompiledDomCheck[] = [];

    if (typeof raw === 'string' || Array.isArray(raw)) {
        for (const selector of toArray(raw)) {
            checks.push({ selector, exists: true });
        }
    } else {
        for (const [selector, spec] of Object.entries(raw)) {
            const textPatterns = compilePatterns(spec.text);
            const attributes = spec.attributes
                ? Object.entries(spec.attributes).map(([attribute, pattern]) => ({
                      attribute,
                      pattern: parsePattern(pattern),
                  }))
                : undefined;
            checks.push({
                selector,
                exists:
                    spec.exists !== undefined ||
                    (textPatterns.length === 0 && !attributes && !spec.properties),
                text: textPatterns[0],
                attributes,
            });
        }
    }

    return checks.length > 0 ? checks : undefined;
}

function compileTech(name: string, raw: RawTech): CompiledTech {
    return {
        name,
        cats: raw.cats ?? [],
        website: raw.website,
        implies: compileImplies(raw.implies),
        excludes: toArray(raw.excludes),
        headers: compileNamed(raw.headers, true),
        cookies: compileNamed(raw.cookies, true),
        meta: compileNamed(raw.meta, true),
        html: raw.html !== undefined ? compilePatterns(raw.html) : undefined,
        scriptSrc:
            raw.scriptSrc !== undefined || raw.scripts !== undefined
                ? [...compilePatterns(raw.scriptSrc), ...compilePatterns(raw.scripts)]
                : undefined,
        url: raw.url !== undefined ? compilePatterns(raw.url) : undefined,
        js: compileNamed(raw.js, false)?.map(({ name: key, patterns }) => ({
            key,
            patterns,
        })),
        dom: compileDom(raw.dom),
    };
}

const DATA_DIR = path.join(process.cwd(), 'src', 'data');

async function build(): Promise<SignatureDb> {
    const categoriesRaw = JSON.parse(
        await readFile(path.join(DATA_DIR, 'categories.json'), 'utf8')
    ) as Record<string, { name: string; priority: number }>;
    const categories = new Map(
        Object.entries(categoriesRaw).map(([id, cat]) => [
            Number.parseInt(id, 10),
            { name: cat.name, priority: cat.priority },
        ])
    );

    const techs = new Map<string, CompiledTech>();
    const techDir = path.join(DATA_DIR, 'technologies');
    const files = (await readdir(techDir)).filter(f => f.endsWith('.json'));

    for (const file of files.sort()) {
        const raw = JSON.parse(await readFile(path.join(techDir, file), 'utf8')) as Record<
            string,
            RawTech
        >;

        for (const [name, tech] of Object.entries(raw)) {
            techs.set(name, compileTech(name, tech));
        }
    }

    return { techs, categories };
}

let dbPromise: Promise<SignatureDb> | null = null;

export function loadSignatures(): Promise<SignatureDb> {
    dbPromise ??= build().catch(err => {
        dbPromise = null;
        throw err;
    });

    return dbPromise;
}
