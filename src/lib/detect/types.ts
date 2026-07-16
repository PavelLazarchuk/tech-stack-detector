export type DetectionLayer =
    | 'headers'
    | 'cookies'
    | 'html'
    | 'meta'
    | 'scriptSrc'
    | 'url'
    | 'dom'
    | 'js'
    | 'heuristic'
    | 'implied'
    | 'bundle'
    | 'sourcemap';

export interface Evidence {
    layer: DetectionLayer;
    detail: string;
}

export type TechCategoryGroup =
    'Framework' | 'UI Library' | 'CMS' | 'Hosting/CDN' | 'Analytics' | 'Other';

export interface DetectedTech {
    name: string;
    category: TechCategoryGroup;
    categoryName: string;
    version?: string;
    confidence: number;
    website?: string;
    evidence: Evidence[];
    vulnCount?: number;
}

export type VulnSeverity = 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW' | 'UNKNOWN';

export interface Vulnerability {
    id: string;
    aliases: string[];
    summary?: string;
    severity: VulnSeverity;
    referenceUrl: string;
}

export interface PackageVulnerabilities {
    ecosystem: 'npm';
    packageName: string;
    displayName: string;
    version: string;
    vulns: Vulnerability[];
}

export interface VulnerabilityReport {
    packages: PackageVulnerabilities[];
    failedQueries: number;
}

export interface RedirectHop {
    url: string;
    statusCode: number;
}

export interface ScriptBundleReport {
    url: string;
    sizeBytes: number;
    libraries: BundleLibrary[];
    sourceMap?: SourceMapReport;
}

export interface BundleLibrary {
    name: string;
    version?: string;
    evidence: string;
}

export interface SourceMapReport {
    url: string;
    packages: SourceMapPackage[];
}

export interface SourceMapPackage {
    name: string;
    approxBytes?: number;
    fileCount: number;
}

export interface AnalysisMeta {
    inputUrl: string;
    finalUrl: string;
    statusCode: number;
    responseTimeMs: number;
    redirectChain: RedirectHop[];
    htmlBytes: number;
    botProtection?: string;
}

export interface AnalysisResult {
    technologies: DetectedTech[];
    bundles: ScriptBundleReport[];
    vulnerabilities: VulnerabilityReport;
    meta: AnalysisMeta;
}

export type AnalyzeErrorCode =
    | 'invalid_url'
    | 'blocked_url'
    | 'rate_limited'
    | 'timeout'
    | 'unreachable'
    | 'too_many_redirects';

export type AnalyzeResponse =
    | { ok: true; result: AnalysisResult }
    | { ok: false; error: { code: AnalyzeErrorCode; message: string } };
