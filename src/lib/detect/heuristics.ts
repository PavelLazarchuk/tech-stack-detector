import type { Detection, PageInput } from './matcher';
import { sanitizeForDisplay } from './matcher';

function push(
    out: Detection[],
    techName: string,
    confidence: number,
    detail: string,
    version?: string
): void {
    out.push({
        techName,
        confidence,
        version,
        evidence: { layer: 'heuristic', detail },
    });
}

export function runHeuristics(input: PageInput): Detection[] {
    const out: Detection[] = [];
    const { $, html, scriptSrcs } = input;

    if ($('#__next').length > 0) {
        push(out, 'Next.js', 50, 'root element with id "__next" found');
    }
    if ($('#___gatsby').length > 0) {
        push(out, 'Gatsby', 75, 'root element with id "___gatsby" found');
    }
    if ($('[data-reactroot],[data-reactid]').length > 0) {
        push(out, 'React', 90, 'data-reactroot / data-reactid attribute found');
    }

    const ngVersion = $('[ng-version]').first().attr('ng-version');

    if (ngVersion !== undefined) {
        push(
            out,
            'Angular',
            100,
            `ng-version attribute found — "${sanitizeForDisplay(ngVersion)}"`,
            ngVersion || undefined
        );
    }

    if (/\sdata-v-[0-9a-f]{6,8}[\s=>]/.test(html)) {
        push(out, 'Vue.js', 60, 'scoped-CSS attribute data-v-<hash> found in markup');
    }
    if (/\sdata-server-rendered="true"/.test(html)) {
        push(out, 'Vue.js', 80, 'data-server-rendered="true" attribute found');
    }

    const assetPathRules: Array<{
        pattern: RegExp;
        tech: string;
        label: string;
    }> = [
        { pattern: /\/_next\//, tech: 'Next.js', label: '/_next/ asset path' },
        { pattern: /\/_nuxt\//, tech: 'Nuxt.js', label: '/_nuxt/ asset path' },
        {
            pattern: /\/wp-(?:content|includes)\//,
            tech: 'WordPress',
            label: '/wp-content/ or /wp-includes/ asset path',
        },
    ];

    for (const rule of assetPathRules) {
        const src = scriptSrcs.find(s => rule.pattern.test(s));

        if (src) {
            push(out, rule.tech, 80, `${rule.label} — "${sanitizeForDisplay(src)}"`);
        } else if (rule.pattern.test(html)) {
            push(out, rule.tech, 60, `${rule.label} referenced in HTML`);
        }
    }

    // A bare #root container plus at least one bundled script is the classic
    // create-react-app / Vite-React shape, but the id alone is weak evidence.
    if (
        $('#root').length > 0 &&
        $('#root').children().length === 0 &&
        scriptSrcs.length > 0 &&
        out.every(d => d.techName !== 'React')
    ) {
        push(
            out,
            'React',
            25,
            'empty root element with id "root" plus bundled scripts (weak SPA signal)'
        );
    }

    return out;
}
