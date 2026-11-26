# Contributing to homelab-siem

Thanks for your interest! This project is a portfolio-grade mini SIEM, so
quality gates are strict but simple.

## Development setup

```bash
# Clone your fork with GitHub's Code button, or extract the source ZIP.
cd homelab-siem
make init     # .env with random password + .venv with dev tools
make up       # full stack + demo data
make test     # pytest
make lint     # ruff
```

## Ground rules

- Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `ci:`...).
- Python: type hints everywhere, `ruff check` and `ruff format` must pass.
- New Sigma rules need: MITRE ATT&CK tag, a matching fixture AND a
  non-matching fixture under `tests/fixtures/<rule-id>/`.
- Never commit `.env`, passwords, webhook URLs or real log data.
- Only simulate attacks against your own localhost/containers.

## Pull request checklist

- [ ] `make test` and `make lint` pass locally
- [ ] New rules include positive + negative fixtures
- [ ] `CHANGELOG.md` updated (user-facing changes)
- [ ] No secrets or personal data in the diff

## Adding a detection rule (short version)

1. Copy an existing rule in `rules/sigma/`, keep ECS field names
   (`user.name`, `process.command_line`, `event.action`, ...).
2. Use only modifiers supported by the engine (see `detector/query_builder.py`
   docstring): `contains`, `startswith`, `endswith`, `gte/lte/gt/lt`,
   `all`, and count aggregations.
3. Add fixtures, run `make test`, then `make simulate` and confirm the rule
   fires.

## Changes for public review

Use a short Conventional Commit subject, such as `docs: clarify startup`.
Attach sanitized evidence or a synthetic fixture when reporting a problem.
Keep .env, private captures, runtime logs, and credential material local.
