## What and why

<!-- What does this change, and why? Link the issue: Fixes #123 -->

## Checklist

- [ ] Tests added or updated (bug fixes include a test that fails without the fix)
- [ ] `uv run ruff check src tests examples` and `uv run ruff format --check src tests examples` pass
- [ ] `uv run mypy` passes
- [ ] `uv run pytest` passes
- [ ] README / `docs/ARCHITECTURE.md` / `CHANGELOG.md` updated if behaviour changed
- [ ] No personal data, keys or real user files added
- [ ] Security invariants kept (embedded key never trusted, everything visible is signed, inputs not modified)
