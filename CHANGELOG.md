# Changelog

## 1.2.0 (2026-12-30)

### Added

- Detectors for classic GitLab personal access tokens and DigitalOcean personal access tokens. Thank you, @Michelle632.
- GitLab's longer personal access tokens (a payload, dots and a checksum) are found whole and reported once. A general detector often reported only the part before the first dot, so a baseline can report such a token once more.
- GitLab deploy tokens and runner tokens have their own detectors, for the short and the long form, with or without the prefix an instance can set. A token is reported once, whole. A baseline that knew only a piece of it reports it once more.
- `--show-skipped` lists the skipped files and the reasons after the text summary, and `--min-severity` is a second name for `--severity`. Thank you, @Michelle632.

### Changed

- When a detector that names the provider and a generic detector find the same secret, the report now names the provider, with its severity: `GITHUB_TOKEN=ghp_...` is a GitHub token of severity high, no longer a "High-entropy secret assignment" of severity medium. The SARIF rule ids of these findings change with the name. Baselines written by 1.1.0 still cover them. A baseline written by this version reports them again when an older version reads it.
- A private key keeps its fingerprint when the line endings of its file change between LF and CRLF. A key in a CRLF file that stands in a baseline is therefore reported once more. Thank you, @Michelle632.

### Fixed

- The words of a `secretsweep:ignore` comment are no longer reported as a general secret when only detector names follow the marker up to the end of the line, up to `-->`, or up to a `*/` that has a space before it. Suppression itself is unchanged, and still only `#`, `//` and `/*` comments silence a line.
- The installed `secretsweep` command (`npx secretsweep`, or a script in `package.json`) now runs on macOS and Linux. npm starts it through a link, which the command did not recognise, so it printed nothing, scanned nothing and exited with code 0. If you relied on it in a check, run it again with this version. The library functions were not affected.
- Checksums in lock files (`sha512-...` of npm, yarn, pnpm and bun, `h1:...` in `go.sum`) and in `integrity` attributes are no longer reported as unlabelled tokens. A `package-lock.json` gave one finding for each package.
- Type declarations now cover the CommonJS entry point and pattern-only detectors under node16 module resolution.
- The two generic detectors report far fewer things that are no secret: names such as `author` or `tokenizer`, variables and calls in program code (`token = config.value`), a colon at the end of a sentence, Rust paths (`Token::Name`), markers such as `${NAME}`, pictures and fonts in base64, package names in `package.json` and lock files, and database addresses on `example.com`, `.org` and `.net`.
- Quoted keys, as in JSON (`"dbpassword": "..."`), are now found by the generic assignment detector.
- A token whose provider is known, with a full stop behind it, is reported once. With more text after the dot both findings stay.
