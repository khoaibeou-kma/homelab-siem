# Local data review

These originals were preserved in the ignored `_review/` directory. Do not
include that directory in Git or distribution archives.

- `siem-env-before-release.env` — local settings before adding the generated Dashboards service credential.
- `siem-plan-before-release.md` — historical work notes with a user-specific local path.

A credential-migration rehearsal also wrote a timestamped
`siem-internal-users-*.yml` export of the disposable validation cluster under
`_review/`. Never publish this credential-hash backup.

- `siem-license-before-attribution-redaction.txt` — original MIT notice with the local account identifier.

The public tree uses a collective copyright attribution. Original Git history
and commit authorship remain in the private working repository.

Publication cleanup is preserved under `_review/publication-cleanup/`:

- `.pytest_cache/` (5 files)
- `.ruff_cache/` (10 files)
- `__pycache__/` (1 files)
- `detector/__pycache__/` (8 files)
- `homelab_siem.egg-info/` (5 files)
- `scripts/__pycache__/` (1 files)
- `tests/__pycache__/` (9 files)
