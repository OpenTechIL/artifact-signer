# CLAUDE.md

@AGENTS.md

Claude Code specifics:

- Use `uv run ...` for every Python command; never `pip install` into the system.
- For manual CLI runs, always set a throwaway `SIGN_ARTIFACTS_HOME` (see AGENTS.md rule 1). The
  user's real key lives in `~/.config/sign-artifacts/keys/`: never open it.
- The `sign-artifacts:sign` skill in this repo is for *using* the tool; when *developing* it,
  follow AGENTS.md instead.
