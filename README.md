# Tech Stack Detector

Paste a URL, get a report of the technologies the site is built with —
frameworks, libraries, CMS, hosting/CDN, analytics. All detection runs
server-side (no CORS issues, the browser never touches the target site).

**Live app:** https://tech-stack-detector-rust.vercel.app

## Stack

- **Next.js 16** (App Router) + **TypeScript 6** + **Tailwind CSS 4**
- **Server Actions** for the analysis endpoint
- **cheerio** for HTML parsing
- Signature database: vendored [webappanalyzer](https://github.com/enthec/webappanalyzer)
  JSON (Wappalyzer format, ~7,500 technologies) in `src/data/`

## Getting started

```bash
npm install
npm run dev        # http://localhost:3000
```

Other scripts: `npm run lint`, `npm run typecheck`, `npm run format`,
`npm run format:check`, `npm run build`.

## How detection works

`runAnalysis` (`src/lib/detect/analyze.ts`) orchestrates the pipeline:

1. **Fetch** (`fetcher.ts`) — realistic browser User-Agent, 10 s deadline,
   redirects followed manually so every hop is recorded and SSRF-checked.
2. **Signature matching** (`matcher.ts` + `signatures.ts`) — every
   technology's `headers`, `cookies`, `html`, `meta`, `scriptSrc`, `url` and
   `dom` patterns run against the page. Versions are extracted via the
   Wappalyzer `\;version:\1` syntax (ternaries included). `js` globals are
   approximated by searching inline script text for distinctive names at
   reduced confidence.
3. **Heuristics** (`heuristics.ts`) — hand-written high-signal checks: root
   element ids (`__next`, `___gatsby`, `root`), `data-reactroot`,
   `ng-version`, Vue scoped-CSS attributes, `/_next/`, `/_nuxt/`,
   `/wp-content/` asset paths.
4. **Bundle analysis** (`bundles.ts`) — downloads up to 10 script
   files (≤ 2 MB each) and looks for license banners
   (`/*! lodash v4.17.21 */`), bundler/framework code markers
   (`__webpack_require__`, `__vite__mapDeps`, …) and `sourceMappingURL`.
   Accessible source maps are parsed to reconstruct the `node_modules`
   dependency list with approximate per-package source sizes.
5. **Merge** — confidences from matched patterns are summed and capped at
   100, `implies` are expanded (Next.js → React + Webpack), `excludes`
   applied, and every detection carries its evidence (layer + matched
   pattern + value) shown in the expandable UI section.
6. **Vulnerability scan** (`osv.ts`) — every detected technology
   that maps to a known npm package **and** has an exact version is queried
   against [OSV.dev](https://osv.dev) (`POST /v1/query`, npm ecosystem,
   no API key). Advisories are shown with severity, CVE aliases and links.
   Scope and limits:
    - npm ecosystem only; server software (nginx, PHP, WordPress) is skipped.
    - Version-dependent: no exact version detected → package not checked.
    - The display-name → npm-name map in `osv.ts` is curated; unmapped
      libraries are never queried (precision over recall).
    - Fails open: OSV outages or the 6 s scan deadline reduce coverage
      (surfaced as "N lookups failed") but never break the analysis.
    - This is the only outbound request that goes to a fixed trusted host
      and therefore intentionally bypasses the SSRF guard.
