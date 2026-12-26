export const SITE = {
  title: 'Arthur T.',
  brand: 'Arkknight',
  description:
    'Senior Threat Intelligence Analyst — threat intelligence, threat hunting, SOAR automation and the RedKuppi Series.',
  url: 'https://arkknight.si',
  social: {
    linkedin: 'https://www.linkedin.com/in/arthur-t-a47967213',
    github: 'https://github.com/arthurgt2020',
    youtube: 'https://www.youtube.com/channel/UCT5QS3JX3npvh5QnHpaCJXg',
    instagram: 'https://www.instagram.com/arthur2031_8/',
    tiktok: 'https://www.tiktok.com/@redkuppi',
  },
};

// Footer links, in display order.
export const SOCIAL_LINKS = [
  { href: SITE.social.linkedin, label: 'LinkedIn' },
  { href: SITE.social.github, label: 'GitHub' },
  { href: SITE.social.youtube, label: 'YouTube' },
  { href: SITE.social.instagram, label: 'Instagram' },
  { href: SITE.social.tiktok, label: 'TikTok' },
];

export const NAV = [
  { href: '/about/', label: 'About' },
  { href: '/redkuppi/', label: 'RedKuppi Series' },
  { href: '/intel/', label: 'Threat Intel Drop' },
  { href: '/hunting/', label: 'Threat Hunting Drop' },
  { href: '/weekly/', label: 'Threat Landscape' },
  { href: '/research/', label: 'Threat Actor Research' },
  { href: '/projects/', label: 'Projects' },
];

// Second row of links under the menu.
export const RESOURCES = [
  { href: '/techniques/', label: 'ATT&CK explorer' },
  { href: '/library/', label: 'Report library' },
  { href: '/method/', label: 'Methodology' },
];
