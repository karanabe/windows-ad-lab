// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { unified } from '@astrojs/markdown-remark';
import { visit } from 'unist-util-visit';
import { pathToFileURL } from 'node:url';

const repository = 'https://github.com/karanabe/windows-ad-lab';
const guides = new URL('./src/content/docs/', import.meta.url);

// Keep relative file links on GitHub and use the localized routes in Starlight.
/** @type {import('@astrojs/markdown-remark').RemarkPlugin} */
const guideLinks = () => (tree, file) => {
	visit(tree, 'link', (node) => {
		if (!node.url.startsWith('.')) return;
		const target = new URL(node.url, pathToFileURL(file.path));
		if (!target.href.startsWith(guides.href) || !target.pathname.endsWith('.md')) return;
		const route = target.pathname.replace(guides.pathname, '/').replace(/\.md$/, '/');
		node.url = route + target.hash;
	});
};

export default defineConfig({
	site: process.env.SITE_URL?.trim() || undefined,
	markdown: { processor: unified({ remarkPlugins: [guideLinks] }) },
	integrations: [
		starlight({
			title: 'Windows AD Lab',
			disable404Route: true,
			logo: { src: './public/favicon.svg' },
			locales: {
				root: { label: 'English', lang: 'en' },
				ja: { label: '日本語', lang: 'ja' },
			},
			social: [{ icon: 'github', label: 'GitHub', href: repository }],
			editLink: { baseUrl: `${repository}/edit/master/docs/` },
			customCss: ['./src/styles/theme.css', './src/styles/site.css'],
			components: {
				Header: './src/components/SiteHeader.astro',
				SiteTitle: './src/components/SiteNavigation.astro',
				Sidebar: './src/components/SiteSidebar.astro',
				PageTitle: './src/components/PageTitle.astro',
			},
			expressiveCode: {
				themes: ['slack-ochin', 'tokyo-night'],
				useStarlightUiThemeColors: true,
				styleOverrides: { borderRadius: '0.75rem' },
			},
			tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
			sidebar: [
				'setup/quick-start',
				'setup/powershell-direct',
				{
					label: 'Setup details',
					translations: { ja: '構築の詳細' },
					items: ['setup/wsl2', 'setup/windows-server', 'setup/active-directory', 'setup/baseline'],
				},
				{
					label: 'Verification and recovery',
					translations: { ja: '検証と復旧' },
					items: ['verification/logs', 'verification/guest-logs', 'verification/events', 'verification/recovery'],
				},
				{
					label: 'Optional scenarios',
					translations: { ja: 'シナリオ（任意）' },
					items: ['scenarios/usage', 'scenarios/adding'],
				},
				{
					label: 'Optional clients',
					translations: { ja: 'クライアント（任意）' },
					items: ['clients/debian-client-network', 'clients/ldap'],
				},
			],
		}),
	],
});
