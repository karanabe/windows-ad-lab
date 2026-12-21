import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, sep } from 'node:path';
import test from 'node:test';

const pages = new Map();
for (const file of readdirSync('dist', { recursive: true })) {
	if (!file.endsWith('index.html')) continue;
	const route = '/' + file.slice(0, -'index.html'.length).split(sep).join('/');
	pages.set(route, readFileSync(join('dist', file), 'utf8'));
}

test('each guide has English and Japanese pages indexed by Pagefind', () => {
	const { languages } = JSON.parse(readFileSync('dist/pagefind/pagefind-entry.json', 'utf8'));
	const routes = [...pages.keys()].filter((route) => !route.startsWith('/ja/'));
	assert.ok(routes.includes('/setup/quick-start/'));
	assert.ok(routes.includes('/setup/powershell-direct/'));
	assert.ok(routes.includes('/setup/wsl2/'));
	assert.ok(routes.includes('/setup/baseline/'));
	assert.ok(routes.includes('/verification/logs/'));
	assert.ok(routes.includes('/verification/guest-logs/'));
	assert.ok(routes.includes('/scenarios/usage/'));
	assert.ok(routes.includes('/scenarios/adding/'));
	assert.equal(pages.size, routes.length * 2);
	for (const route of routes) {
		assert.match(pages.get(route), /<html [^>]*lang="en"/);
		assert.match(pages.get('/ja' + route), /<html [^>]*lang="ja"/);
	}
	assert.equal(languages.en.page_count, routes.length);
	assert.equal(languages.ja.page_count, routes.length);
});

test('home links straight to Direct and both log locations', () => {
	for (const root of ['/', '/ja/']) {
		const cards = pages.get(root).match(/<nav class="landing-links[^>]*>([\s\S]*?)<\/nav>/)?.[1];
		assert.ok(cards, root);
		for (const path of ['setup/powershell-direct/', 'verification/logs/', 'verification/guest-logs/']) {
			assert.ok(cards.includes('href="' + root + path + '"'), root + path);
		}
		assert.ok(cards.includes('.\\logs\\'));
		assert.ok(cards.includes('C:\\ProgramData\\ADLabBootstrap\\Logs\\'));
	}
});

test('the scenario shortcuts reach install, validation and restore in order', () => {
	for (const root of ['/', '/ja/']) {
		const html = pages.get(root + 'scenarios/usage/');
		const shortcuts = html.match(/<nav class="scenario-steps[^>]*>([\s\S]*?)<\/nav>/)?.[1];
		assert.ok(shortcuts, root);
		const targets = [...shortcuts.matchAll(/href="#([^"]+)"/g)].map((m) => m[1].split('-')[0]);
		assert.deepEqual(targets, ['1', '2', '3']);
		const preview = html.indexOf('Restore-LabBaseline.ps1 -WhatIf');
		const warning = html.indexOf('starlight-aside--danger');
		const restore = html.indexOf('Restore-LabBaseline.ps1 -AcknowledgeDataLoss');
		assert.ok(preview > 0 && preview < warning && warning < restore, root + ' restore sequence');
	}
});

test('the home page separates quick start and setup details in both languages', () => {
	for (const root of ['/', '/ja/']) {
		const actions = [...pages.get(root).matchAll(/<a [^>]*class="sl-link-button [^"]*"[^>]*href="([^"]+)"/g)];
		assert.deepEqual(actions.map((a) => a[1]), [root + 'setup/quick-start/', root + 'setup/wsl2/']);
	}
});

test('the quick start follows the same setup sequence in both languages', () => {
	const commands = ['', 'ja/'].map((locale) => {
		const source = readFileSync('src/content/docs/' + locale + 'setup/quick-start.md', 'utf8');
		return [...source.matchAll(/^`{3}(?:bash|powershell).*\n([\s\S]*?)^`{3}/gm)].map((match) => match[1]).join('');
	});
	assert.equal(commands[0], commands[1]);
	const scripts = [...commands[0].matchAll(/\.\\scripts\\host\\([\w-]+\.ps1)/g)].map((m) => m[1]);
	assert.deepEqual(scripts, ['New-LabVm.ps1', 'Set-VMNetwork.ps1', 'New-LabBaseCheckpoint.ps1', 'Invoke-ValidatedLabSetup.ps1']);
	for (const script of scripts) assert.ok(existsSync(join('../scripts/host', script)), script);
	assert.match(commands[0], /pwsh\.exe\n[\s\S]*Get-VMSwitch/);
	assert.doesNotMatch(commands[0], /-WhatIf|Set-ExecutionPolicy/);
});

test('relative guide links work in the repository and point to localized HTML after the build', () => {
	for (const [route, html] of pages) {
		if (route === '/' || route === '/ja/') continue;
		const file = 'src/content/docs' + route.slice(0, -1) + '.md';
		const source = readFileSync(file, 'utf8');
		for (const [, href] of source.matchAll(/\]\((\.{1,2}\/[^)#]+\.md)\)/g)) {
			assert.ok(existsSync(join(dirname(file), href)), file + ' links to missing ' + href);
			const target = new URL(href, 'http://localhost' + route.slice(0, -1) + '.md');
			assert.ok(html.includes('href="' + target.pathname.replace(/\.md$/, '/') + '"'), route + ' lost ' + href);
		}
	}
});

test('scenario documentation is limited to the two shared workflows', () => {
	for (const [route, html] of pages) {
		assert.match(route, /^\/(?:ja\/)?(?:(?:setup|verification|clients)\/[^/]+\/|scenarios\/(?:usage|adding)\/)?$/);
		assert.doesNotMatch(html, /scenarios[\\/][\w.-]+[\\/][\w.-]+|docs\.example\.com/i, route);
	}
});

test('both Debian guides use the same Sidereal route for the lab domain', () => {
	for (const locale of ['', 'ja/']) {
		const source = readFileSync('src/content/docs/' + locale + 'clients/debian-client-network.md', 'utf8');
		assert.match(source, /\/etc\/sidereal\/sidereal\.toml/);
		assert.ok(source.includes('[[route]]\ndomain = "ad.lab.exceeds.test"\nservers = ["10.10.6.10"]'));
		assert.doesNotMatch(source, /dnsmasq|dns-nameservers 10\.10\.6\.10/i);
	}
});

test('internal page links and heading anchors resolve', () => {
	for (const [route, html] of pages) {
		for (const [, href] of html.matchAll(/<a\b[^>]*\bhref="([./#][^"]*)"/g)) {
			const { pathname, hash } = new URL(href, 'http://localhost' + route);
			const page = pages.get(pathname.endsWith('/') ? pathname : pathname + '/');
			assert.ok(page, route + ' links to missing ' + href);
			if (hash) {
				const id = decodeURIComponent(hash.slice(1));
				assert.ok(page.includes('id="' + id + '"'), route + ' links to missing ' + href);
			}
		}
	}
});
