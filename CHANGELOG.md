# Changelog

## 1.1.1

Security fixes:

- The scanner and the sanitizer now share one set of rules and also cover JSON secrets, quoted passwords with spaces, short passwords, prefixed names such as `db_password`, more `Authorization` formats, Slack webhooks, truncated private keys, and GitLab, npm and Anthropic tokens.
- Public copies and shareable archives no longer use an outdated final report. If the report may contain manual edits, the plugin asks before replacing it.
- Shareable archives no longer include the secret scan report. **Archives created with earlier versions may contain secrets in `secret-scan-report.md`: check any you have shared.**
- The scanner now covers subfolders and text attachments, and lists the files it could not scan.
- Lines that already contain a placeholder are still scanned for other secrets.

Other fixes:

- "Sanitize generic secrets" is now a separate setting, enabled by default. It was previously controlled by "Sanitize passwords".
- Exported copies are no longer counted as cases, and the exports and templates folders are no longer treated as a case.
- Notes with Windows line endings keep a single, valid frontmatter block.
- Backslashes in case fields produce valid YAML.
- Dates use the local time zone instead of UTC.
- Dashboard links no longer break the table.
- Removed the Italian language option, which had no effect on generated text.
- Added automated tests (`npm test`).

## 1.1.0

- Added Light / Advanced interface mode.
- Light mode is now the default and shows only the essential workflow commands.
- Advanced mode enables template management, exports, backups, demo utilities, and extra helpers.
- Renamed template-pack messaging from professional/paid wording to custom/advanced wording.
- Aligned `manifest.json`, `package.json`, and `versions.json` to 1.1.0.
- Refreshed README documentation for the new mode-based workflow.

## 1.0.1

- Community Directory cleanup release.
- Fixed plugin description requirements for publishing.

## 1.0.0

- First stable release.
- Vulnerability case creation.
- Dashboard, status update, timeline, final report generation.
- Secret scanner and sanitized public copy.
- Local templates, exports, backups, and shareable archives.
