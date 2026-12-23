'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

class TFile {}
class TFolder {}
class Base { constructor(app) { this.app = app; } }
const obsidian = {
	Plugin: Base, Modal: Base, PluginSettingTab: Base, Setting: class {}, Notice: class {}, TFile, TFolder,
	normalizePath: (value) => value.replace(/\/+/g, '/').replace(/^\/|\/$/g, '')
};

// main.js only exports the plugin class: expose its helpers for testing.
const source = fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8');
const names = ['DEFAULT_SETTINGS', 'SECRET_PATTERNS', 'PLUGIN_VERSION', 'sanitizeContent', 'matchSecretPatterns', 'getEnabledSecretPatterns',
	'parseFrontmatter', 'setFrontmatterField', 'stripFrontmatter', 'templateOverview', 'makeWikiLink', 'getToday'];
const loaded = { exports: {} };
new Function('module', 'require', `${source}\nmodule.helpers = { ${names.join(', ')} };`)(loaded, () => obsidian);
const VulnReportKit = loaded.exports;
const h = loaded.helpers;
const settings = h.DEFAULT_SETTINGS;
const scan = (line) => h.matchSecretPatterns(line, h.getEnabledSecretPatterns(settings), settings).map((item) => item.name);
const sanitize = (text, extra) => h.sanitizeContent(text, { ...settings, ...extra });

async function setup() {
	const files = new Map();
	const folders = new Set();
	let active = null;
	const vault = {
		getAbstractFileByPath: (p) => files.has(p) ? files.get(p).file
			: folders.has(p) ? Object.assign(new TFolder(), { path: p, name: p.split('/').pop() }) : null,
		create: async (p, content) => {
			const name = p.split('/').pop();
			const parent = p.split('/').slice(0, -1).join('/');
			const file = Object.assign(new TFile(), {
				path: p, name, basename: name.replace(/\.[^.]+$/, ''), extension: name.split('.').pop(),
				parent: { path: parent, name: parent.split('/').pop() }, stat: { mtime: Date.now(), size: content.length }
			});
			files.set(p, { file, content });
			return file;
		},
		modify: async (file, content) => { files.get(file.path).content = content; },
		read: async (file) => files.get(file.path).content,
		createFolder: async (p) => { folders.add(p); },
		getFiles: () => [...files.values()].map((item) => item.file),
		getMarkdownFiles: () => [...files.values()].map((item) => item.file).filter((file) => file.extension === 'md')
	};
	const workspace = { getActiveFile: () => active, getLeaf: () => ({ openFile: async (file) => { active = file; } }) };
	const plugin = new VulnReportKit({ vault, workspace });
	plugin.settings = { ...settings };
	plugin.askReportSource = async () => { throw new Error('Unexpected question'); };
	const { caseFolder, overviewFile } = await plugin.createVulnerabilityCase({ title: 'Demo', category: 'idor', severity: 'High', status: 'idea' });
	return {
		plugin, vault, caseFolder, files,
		read: (p) => files.get(p).content,
		write: (p, content) => files.has(p) ? vault.modify(files.get(p).file, content) : vault.create(p, content),
		focus: () => { active = overviewFile; },
		open: (p) => { active = files.get(p).file; }
	};
}

const SECRET = 'Zx9secretZx9secretZx9secret0123456789';
const secretLines = [
	`password=${SECRET}`, `{"password": "${SECRET}"}`, `{\\"password\\":\\"${SECRET}\\"}`, `password="${SECRET} with spaces"`,
	`password: '${SECRET} with spaces'`, `"password": "${SECRET} cut`, `DB_PASSWORD=${SECRET}`, `userPassword: ${SECRET}`, `**Password:** ${SECRET}`,
	`{"access_token": "${SECRET}"}`, `X-Api-Key: ${SECRET}`, `\`client_secret\`: \`${SECRET}\``, `token=${SECRET}`,
	`Authorization: Bearer ${SECRET}`, `"Authorization": "Bearer ${SECRET}"`, `Authorization: ${SECRET}`, `Authorization: Custom ${SECRET}`,
	`Authorization: Digest username="${SECRET}", response="${SECRET}"`, `Authorization: AWS4-HMAC-SHA256 Credential=a, Signature=${SECRET}`,
	`Cookie: a="b"; c=${SECRET}`, `{"Cookie": "a=${SECRET}"}`, `Set-Cookie: x=${SECRET}; HttpOnly`, `PHPSESSID=${SECRET}`,
	`${'glp'}at-${SECRET}`, `${'np'}m_${SECRET}`, `${'sk'}-ant-api03-${SECRET}`, `https://hooks.slack.com/services/T0/B0/${SECRET}`,
	`https://bob:${SECRET}@example.com/x`, `-----BEGIN RSA PRIVATE KEY-----\\n${SECRET}`,
	`Authorization: Bearer <REDACTED_TOKEN> api_key=${SECRET}`
];

test('secrets are detected, removed, and not detected again', () => {
	for (const line of secretLines) {
		const output = sanitize(line);
		assert.notDeepEqual(scan(line), [], `not detected: ${line}`);
		assert.ok(!output.includes(SECRET), `not removed: ${line} -> ${output}`);
		assert.deepEqual(scan(output), [], `still detected: ${output}`);
		assert.equal(sanitize(output), output, `not idempotent: ${output}`);
	}
	assert.equal(sanitize('password=short1'), 'password=<REDACTED_PASSWORD>');
});

test('sanitized JSON stays valid', () => {
	const input = JSON.stringify({ password: 'a "quoted" one', access_token: SECRET, Cookie: `a=${SECRET}`, Authorization: `Bearer ${SECRET}`, inner: JSON.stringify({ password: SECRET }), id: 7 });
	const output = sanitize(input);
	assert.ok(!output.includes(SECRET) && !output.includes('quoted'), output);
	assert.equal(JSON.parse(output).id, 7);
	assert.deepEqual(JSON.parse(JSON.parse(output).inner), { password: '<REDACTED_PASSWORD>' });
});

test('ordinary text is left alone', () => {
	for (const line of ['Authorization: missing ownership validation', 'Auth bypass: the endpoint trusts the client', '{"password": null, "id": 1}',
		'- [ ] Remove Cookie and Set-Cookie headers', 'Token leakage checked', 'The cookie is not set.', 'Password:', 'risk-based scoring']) {
		assert.deepEqual(scan(line), [], line);
		assert.equal(sanitize(line), line);
	}
	assert.equal(sanitize('Password:\n\nNext paragraph here'), 'Password:\n\nNext paragraph here');
});

test('private keys are removed without touching the following text', () => {
	const begin = '-----BEGIN RSA PRIVATE KEY-----';
	const end = '-----END RSA PRIVATE KEY-----';
	assert.equal(sanitize(`a\n${begin}\nMIIE\nabc=\n${end}\nb c`), 'a\n<REDACTED_PRIVATE_KEY>\nb c');
	assert.equal(sanitize(`${begin}\nMIIEabc\nQUJD\n(truncated)\n## Impact`), '<REDACTED_PRIVATE_KEY>\n(truncated)\n## Impact');
	assert.equal(sanitize(`${begin}\r\nMIIEabc\r\n## Impact text\r\n${begin}\r\nQUJD\r\n${end}`), '<REDACTED_PRIVATE_KEY>\r\n## Impact text\r\n<REDACTED_PRIVATE_KEY>');
});

test('password and generic secret settings are independent', () => {
	const output = sanitize(`password=${SECRET}\napi_key=${SECRET}`, { sanitizePasswords: false });
	assert.equal(output, `password=${SECRET}\napi_key=<REDACTED_SECRET>`);
});

test('every rule refers to existing settings', () => {
	for (const rule of h.SECRET_PATTERNS) {
		assert.equal(settings[rule.settingKey], true, rule.name);
		assert.equal(settings[rule.sanitizeKey], true, rule.name);
	}
});

test('long lines are processed quickly', () => {
	const start = Date.now();
	for (const unit of ['a', 'a-', 'a.', 'a+', 'aws secret ', 'password', '"', '\\"', 'https://a:']) {
		const line = unit.repeat(Math.ceil(100000 / unit.length));
		scan(line);
		sanitize(line);
	}
	assert.ok(Date.now() - start < 10000, `${Date.now() - start} ms`);
});

test('the scan covers subfolders and attachments and lists unsupported files', async () => {
	const t = await setup();
	await t.write(`${t.caseFolder}/attachments/request.http`, `password=${SECRET}`);
	await t.write(`${t.caseFolder}/notes/extra.md`, `password=${SECRET}`);
	await t.write(`${t.caseFolder}/attachments/shot.png`, 'binary');
	const result = await t.plugin.runSecretScanForCase(t.caseFolder);
	assert.deepEqual(result.findings.map((item) => item.file), ['attachments/request.http', 'notes/extra.md']);
	assert.deepEqual(result.unscannedFiles, ['attachments/shot.png']);
	const report = t.read(`${t.caseFolder}/secret-scan-report.md`);
	assert.ok(report.includes('attachments/shot.png') && !report.includes(SECRET));
});

test('the public copy follows the notes and respects manual edits', async () => {
	const t = await setup();
	const final = `${t.caseFolder}/99-final-report.md`;
	const publish = async () => { t.focus(); await t.plugin.createSanitizedPublicCopy(); return t.read(`${t.caseFolder}/99-public-report.md`); };
	await t.plugin.generateFinalReport();

	await t.write(`${t.caseFolder}/03-impact.md`, 'FIRST');
	let output = await publish();
	assert.ok(output.includes('FIRST') && !output.includes('vrk-report'));

	await t.write(final, t.read(final).replace('FIRST', 'FIRST EDITED'));
	assert.ok((await publish()).includes('FIRST EDITED'));

	await t.write(`${t.caseFolder}/03-impact.md`, 'SECOND');
	t.plugin.askReportSource = async () => null;
	const before = t.read(`${t.caseFolder}/99-public-report.md`);
	assert.equal(await publish(), before);
	t.plugin.askReportSource = async () => 'keep';
	assert.ok((await publish()).includes('FIRST EDITED'));
	assert.ok(t.read(final).includes('FIRST EDITED'));
	t.plugin.askReportSource = async () => 'rebuild';
	assert.ok((await publish()).includes('SECOND'));
});

test('reports without a marker are not replaced silently', async () => {
	const t = await setup();
	await t.write(`${t.caseFolder}/99-final-report.md`, '# Old report');
	let asked = 0;
	t.plugin.askReportSource = async () => { asked += 1; return 'keep'; };
	t.focus();
	await t.plugin.createSanitizedPublicCopy();
	assert.equal(asked, 1);
	assert.equal(t.read(`${t.caseFolder}/99-public-report.md`), '# Old report');
});

test('shareable archives exclude the scan report and exports are not cases', async () => {
	const t = await setup();
	t.focus();
	await t.plugin.createShareableCaseArchive();
	const names = [...t.files.keys()].filter((p) => p.includes('-shareable/')).map((p) => p.split('/').pop()).sort();
	assert.deepEqual(names, ['00-overview.md', '99-public-report.md', '_shareable-readme.md']);
	assert.equal(t.plugin.getCurrentCaseFolder(), null);
	t.focus();
	await t.plugin.exportCurrentCaseBundle();
	assert.deepEqual((await t.plugin.collectCases()).map((item) => item.folder), [t.caseFolder]);
	await t.plugin.openTemplatesFolder();
	assert.equal(t.plugin.getCurrentCaseFolder(), null);
	t.focus();
	assert.equal(t.plugin.getCurrentCaseFolder(), t.caseFolder);
});

test('frontmatter keeps Windows line endings and escapes backslashes', () => {
	const crlf = '---\r\nstatus:\r\ntitle: "x"\r\n---\r\nbody';
	assert.equal(h.setFrontmatterField(crlf, 'status', 'fixed'), '---\r\nstatus: "fixed"\r\ntitle: "x"\r\n---\r\nbody');
	assert.equal(h.setFrontmatterField(crlf, 'cwe', '1'), '---\r\nstatus:\r\ntitle: "x"\r\ncwe: "1"\r\n---\r\nbody');
	assert.equal(h.setFrontmatterField('---\na: 1\n---\nb', 'a', '2'), '---\na: "2"\n---\nb');
	assert.equal(h.stripFrontmatter(crlf), 'body');
	const title = 'C:\\new "dir"';
	const overview = h.templateOverview({ title, category: 'xss' });
	assert.ok(overview.includes('title: "C:\\\\new \\"dir\\""'));
	assert.equal(h.parseFrontmatter(overview).title, title);
});

test('dashboard links are safe in tables and dates are local', () => {
	assert.equal(h.makeWikiLink('a/00-overview.md', 'T'), '[[a/00-overview\\|T]]');
	const now = new Date();
	assert.equal(h.getToday(), [now.getFullYear(), String(now.getMonth() + 1).padStart(2, '0'), String(now.getDate()).padStart(2, '0')].join('-'));
});

test('versions are aligned', () => {
	const read = (file) => JSON.parse(fs.readFileSync(path.join(__dirname, '..', file), 'utf8'));
	const { version, minAppVersion } = read('manifest.json');
	assert.equal(h.PLUGIN_VERSION, version);
	assert.equal(read('package.json').version, version);
	assert.equal(read('package-lock.json').version, version);
	assert.equal(read('versions.json')[version], minAppVersion);
});
