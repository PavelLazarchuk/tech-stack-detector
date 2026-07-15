import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

/**
 * URL validation and SSRF protection.
 *
 * Every fetched URL (including each redirect hop) must pass through
 * `assertPublicHost` so the server never connects to private/internal
 * address space on behalf of a user.
 */

export class BlockedUrlError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'BlockedUrlError';
    }
}

export class InvalidUrlError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'InvalidUrlError';
    }
}

export function normalizeUrl(input: string): URL {
    const trimmed = input.trim();

    if (!trimmed) throw new InvalidUrlError('Enter a URL to analyze.');

    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

    let url: URL;
    try {
        url = new URL(withScheme);
    } catch {
        throw new InvalidUrlError(`"${trimmed}" is not a valid URL.`);
    }

    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        throw new InvalidUrlError('Only http:// and https:// URLs are supported.');
    }
    if (!url.hostname.includes('.') && url.hostname !== 'localhost') {
        throw new InvalidUrlError(`"${url.hostname}" is not a valid public host.`);
    }

    url.username = '';
    url.password = '';
    url.hash = '';

    return url;
}

/**
 * Private/reserved ranges that must never be fetched. `net.BlockList`
 * canonicalizes each address before comparing, so IPv4-mapped IPv6 forms
 * (`::ffff:7f00:1`, `::ffff:127.0.0.1`, …) are matched against the IPv4
 * subnets automatically — the hand-rolled parser this replaced missed the
 * hex-encoded mapped forms and let `http://[::ffff:7f00:1]/` reach loopback.
 */
const blockedRanges = new BlockList();
const BLOCKED_IPV4_RANGES: Array<[string, number]> = [
    ['0.0.0.0', 8], // "this" network
    ['10.0.0.0', 8], // private
    ['100.64.0.0', 10], // CGNAT
    ['127.0.0.0', 8], // loopback
    ['169.254.0.0', 16], // link-local / cloud metadata
    ['172.16.0.0', 12], // private
    ['192.0.0.0', 24], // IETF protocol assignments
    ['192.0.2.0', 24], // TEST-NET-1
    ['192.168.0.0', 16], // private
    ['198.18.0.0', 15], // benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24], // TEST-NET-3
    ['224.0.0.0', 3], // multicast + reserved + broadcast
];
const BLOCKED_IPV6_RANGES: Array<[string, number]> = [
    ['::', 128], // unspecified
    ['::1', 128], // loopback
    ['fc00::', 7], // unique local
    ['fe80::', 10], // link-local
    ['ff00::', 8], // multicast
    ['64:ff9b::', 96], // NAT64
    ['2001:db8::', 32], // documentation
    ['2002::', 16], // 6to4 (deprecated; may embed private IPv4)
];
for (const [base, bits] of BLOCKED_IPV4_RANGES) {
    blockedRanges.addSubnet(base, bits, 'ipv4');
}
for (const [base, bits] of BLOCKED_IPV6_RANGES) {
    blockedRanges.addSubnet(base, bits, 'ipv6');
}

export function isBlockedIp(ip: string): boolean {
    const family = isIP(ip);

    if (family === 0) return true; // not an IP literal — refuse

    return blockedRanges.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

const BLOCKED_HOSTNAMES = new Set(['localhost', 'localhost.localdomain']);

export async function assertPublicHost(url: URL): Promise<void> {
    const hostname = url.hostname.replace(/^\[|\]$/g, '');

    if (
        BLOCKED_HOSTNAMES.has(hostname.toLowerCase()) ||
        hostname.toLowerCase().endsWith('.localhost') ||
        hostname.toLowerCase().endsWith('.internal') ||
        hostname.toLowerCase().endsWith('.local')
    ) {
        throw new BlockedUrlError(`Requests to "${hostname}" are not allowed.`);
    }

    if (isIP(hostname)) {
        if (isBlockedIp(hostname)) {
            throw new BlockedUrlError(`"${hostname}" is a private or reserved address.`);
        }

        return;
    }

    let addresses: Array<{ address: string }>;
    try {
        addresses = await lookup(hostname, { all: true, verbatim: true });
    } catch {
        throw new InvalidUrlError(`Could not resolve host "${hostname}".`);
    }

    if (addresses.length === 0) {
        throw new InvalidUrlError(`Could not resolve host "${hostname}".`);
    }

    for (const { address } of addresses) {
        if (isBlockedIp(address)) {
            throw new BlockedUrlError(`"${hostname}" resolves to a private or reserved address.`);
        }
    }
}
