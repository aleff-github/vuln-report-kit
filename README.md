# Vuln Report Kit

**Vuln Report Kit** is a free, local-first toolkit for vulnerability research notes, disclosure reports, secret review, sanitization, templates, dashboards, timelines, and portable exports.

Everything is stored as Markdown files inside your vault.

## What it is

Vuln Report Kit helps you keep vulnerability research documentation structured and repeatable. It is designed for responsible disclosure notes, bug bounty writeups, CVE research notes, public article drafts, and sanitized report preparation.

It does **not** automate scanning or exploitation. The focus is documentation, reporting, organization, and safer sharing.

The plugin does not require any server, account, cloud database, API key, external AI service, telemetry, or license server.

## Interface modes

Vuln Report Kit has two modes.

### Light mode

Light mode is the default. It shows only the essential workflow commands:

```text
Vuln Report Kit: Create vulnerability case
Vuln Report Kit: Open quick start guide
Vuln Report Kit: Run local health check
Vuln Report Kit: Open vulnerability dashboard
Vuln Report Kit: Update current case status
Vuln Report Kit: Generate final Markdown report for current case
Vuln Report Kit: Scan current case for secrets
Vuln Report Kit: Create sanitized public copy
```

### Advanced mode

Advanced mode enables extra tools for templates, exports, backups, demos, and utilities:

```text
Vuln Report Kit: Create demo vulnerability case
Vuln Report Kit: Open templates folder
Vuln Report Kit: Install starter template pack
Vuln Report Kit: Import template pack from vault folder
Vuln Report Kit: Create note from template
Vuln Report Kit: Insert template into current note
Vuln Report Kit: Insert report section
Vuln Report Kit: Open exports folder
Vuln Report Kit: Export current case bundle
Vuln Report Kit: Create shareable case archive
Vuln Report Kit: Export all cases index
Vuln Report Kit: Backup templates
```

You can switch mode from the plugin settings. After changing mode, reload the plugin to refresh the visible commands.

## Core workflow

1. Create a vulnerability case.
2. Document target, reproduction, impact, evidence, remediation, and timeline.
3. Track cases with a local dashboard.
4. Generate a final Markdown report.
5. Scan locally for possible secrets.
6. Create a sanitized public copy.
7. In Advanced mode, use template packs, exports, backups, and shareable archives.

## Generated case structure

A new case is created under the configured root folder, by default:

```text
Vulnerability Research/
└── 2026-07-02-example-vulnerability/
    ├── 00-overview.md
    ├── 01-target.md
    ├── 02-reproduction.md
    ├── 03-impact.md
    ├── 04-evidence.md
    ├── 05-remediation.md
    ├── 06-timeline.md
    ├── 08-article-draft.md
    └── attachments/
```

Generated outputs include:

```text
99-final-report.md
99-public-report.md
secret-scan-report.md
```

## Template packs

The plugin includes a starter template pack and supports importing optional custom or advanced local template packs into:

```text
Vulnerability Research/_templates/
```

Supported template variables include:

```text
{{title}}
{{target}}
{{vendor}}
{{category}}
{{severity}}
{{status}}
{{cwe}}
{{cvss}}
{{disclosure}}
{{created}}
{{last_updated}}
{{today}}
{{case_folder}}
```

## Advanced Template Pack

An optional **Advanced Template Pack** can be imported in Advanced mode. It extends the built-in starter templates with specialized report formats, disclosure communication templates, review checklists, CMS/API templates, vulnerability-specific reports, and publication drafts.

The pack is still completely local and does not require a server, account, API key, or license check.

To import it:

1. Enable **Advanced** mode in the plugin settings and reload the plugin.
2. Extract the template pack inside your vault.
3. Run `Vuln Report Kit: Import template pack from vault folder`.
4. Select the pack's `templates` folder.

You can also build and import your own custom template packs.

## Secret scanner and sanitizer

The scanner is local and regex-based. It can flag possible:

```text
private keys
Authorization headers
Bearer tokens
JWTs
AWS keys
GitHub tokens
Google API keys
GitLab, npm and Anthropic tokens
Slack tokens and webhook URLs
Stripe secret keys
generic API keys / client secrets / access tokens
cookies
session IDs
password-like assignments
emails
private IPs
localhost URLs
basic-auth URLs
```

The scan covers Markdown notes and text attachments in the whole case folder. Images, other binary files, unsupported formats and files over 5 MB are listed in the report as not scanned.

The sanitizer creates a public copy with placeholders such as:

```text
<REDACTED_TOKEN>
<REDACTED_COOKIE>
<REDACTED_JWT>
<REDACTED_GITHUB_TOKEN>
<REDACTED_AWS_ACCESS_KEY>
<EMAIL>
<PRIVATE_IP>
<LOCAL_URL>
```

## Local-only design

The plugin does not require:

- server;
- account;
- login;
- cloud database;
- API key;
- external AI service;
- telemetry;
- license server.

Everything is stored as local files inside the vault.

## Important security note

Secret scanning and sanitization are helper features, not a guarantee that a report is safe to publish. Always manually review public reports, screenshots, attachments, and shareable archives before sending or publishing them.

## Recommended first test

Use a clean test vault and run:

```text
Vuln Report Kit: Create vulnerability case
Vuln Report Kit: Open vulnerability dashboard
Vuln Report Kit: Generate final Markdown report for current case
Vuln Report Kit: Scan current case for secrets
Vuln Report Kit: Create sanitized public copy
```

Then enable Advanced mode and test:

```text
Vuln Report Kit: Install starter template pack
Vuln Report Kit: Create note from template
Vuln Report Kit: Export all cases index
```

## License

GPL-3.0.
