# Good first issues

These are starter tasks for new contributors. Each should fit in a single pull request. Comment on the issue before starting so work is not duplicated.

### 1. Detect routable GitLab tokens

Newer GitLab tokens put a dot and nine more characters behind a longer part. Take the exact form from the GitLab documentation, and keep the classic `glpat-` detector as it is.

### 2. Add a Hugging Face refresh token detector

Distinguish refresh tokens from the existing access token detector.

### 3. Detect Jenkins API tokens

Match the common Jenkins user plus API token assignment form. Add a test that ignores placeholder values.

### 4. Add a `.secretsweepignore` documentation example

Add a short example file section to the README showing common ignore patterns.

### 5. Add a SARIF `helpUri` per rule

Point each generated rule at a documentation anchor for that provider.

### 6. Add a detector for Firebase service account files

Detect the service account JSON shape without matching a generic JSON object.

### 7. Add a detector for SQLite database URIs with passwords

Extend the existing database URI detector to cover the sqlite variant.

### 8. Add an `--only-file` CLI filter

Allow scanning a single relative path inside a directory scan.

### 9. Add a JSON baseline schema description

Document the baseline file format in the README.

### 10. Add a test for Unicode separators in entropy values

Verify that Shannon entropy handles non-ASCII characters consistently.

### 11. Add a detector for Vercel tokens

Use a bounded character-class pattern and add a negative test for a short value.

### 12. Add a detector for Fly.io tokens

Support the `FlyV1` token prefix. Keep the pattern linear-time.

### 13. Add a detector for Render API keys

Match the provider prefix and add a placeholder test.

### 14. Add a contributor video walkthrough script

Write a short script outline for adding a detector, linking to the five minute guide.

### 15. Add a benchmark for large monorepo scans

Create a script under `scripts/` that generates synthetic files and times `scanPath`.
