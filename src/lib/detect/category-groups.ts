import type { TechCategoryGroup } from './types';

const GROUP_BY_CATEGORY_NAME: Record<string, TechCategoryGroup> = {
    'JavaScript frameworks': 'Framework',
    'Web frameworks': 'Framework',
    'Mobile frameworks': 'Framework',
    'Static site generator': 'Framework',
    'Programming languages': 'Framework',

    'UI frameworks': 'UI Library',
    'JavaScript libraries': 'UI Library',
    'JavaScript graphics': 'UI Library',
    'Font scripts': 'UI Library',

    CMS: 'CMS',
    Blogs: 'CMS',
    Ecommerce: 'CMS',
    Wikis: 'CMS',
    LMS: 'CMS',
    'Page builders': 'CMS',
    'Message boards': 'CMS',

    CDN: 'Hosting/CDN',
    PaaS: 'Hosting/CDN',
    IaaS: 'Hosting/CDN',
    Hosting: 'Hosting/CDN',
    'Web servers': 'Hosting/CDN',
    'Reverse proxies': 'Hosting/CDN',
    'Load balancers': 'Hosting/CDN',
    Containers: 'Hosting/CDN',
    Caching: 'Hosting/CDN',

    Analytics: 'Analytics',
    'Tag managers': 'Analytics',
    RUM: 'Analytics',
};

export function categoryGroup(categoryName: string): TechCategoryGroup {
    return GROUP_BY_CATEGORY_NAME[categoryName] ?? 'Other';
}

export const GROUP_ORDER: TechCategoryGroup[] = [
    'Framework',
    'UI Library',
    'CMS',
    'Hosting/CDN',
    'Analytics',
    'Other',
];
