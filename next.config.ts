import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
    output: 'standalone',
    reactStrictMode: true,
    outputFileTracingIncludes: {
        '/': ['./src/data/**/*'],
    },
};

export default nextConfig;
