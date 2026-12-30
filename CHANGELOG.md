# Changelog

## 1.1.1 (2026-12-30)

### Fixed

- The installed `secretsweep` command (`npx secretsweep`, or a script in `package.json`) now runs on macOS and Linux. npm starts it through a link, which the command did not recognise, so it printed nothing, scanned nothing and exited with code 0. If you relied on it in a check, run it again with this version. The library functions were not affected.
- Checksums in lock files (`sha512-...` of npm, yarn, pnpm and bun, `h1:...` in `go.sum`) and in `integrity` attributes are no longer reported as unlabelled tokens. A `package-lock.json` gave one finding for each package.
- Type declarations now cover the CommonJS entry point and pattern-only detectors under node16 module resolution.
- Secret assignment checks keep ordinary secret names, dotted token values, passwords containing brackets, and quoted values written on the next line.
- Compact secret names such as `dbpassword`, quoted object keys in JSON, and unquoted values in env and properties-style files are still reported.
