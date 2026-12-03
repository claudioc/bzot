# bzot Workspace Rules

## Versioning and ChangeLog

- **Single source of truth**: The version is defined in `lib/version.h` (`BZOT_VERSION`), referenced in `README.md` (default `-s` value), and asserted in `tests/test_server.py`. Update all of them together when changing the version.
- **Always update `ChangeLog`**: Any version change MUST add a corresponding dated section (`## X.Y.Z - YYYY-MM-DD`) to `ChangeLog` summarizing the changes.
- **When to bump the version**:
  - Proactively bump the version (SemVer: patch for fixes, minor for new features or significant hardening, major for breaking changes) when completing a notable set of changes.
  - Always bump the version immediately when the user says **"bump version"**.

## User Preferences
- Everything committed to repositories (code, comments, documentation, TODO files, commit messages, etc.) must be written in English.
- Any change to user-facing functionality (build steps, CLI flags, how to run tests, new features, etc.) must be documented in the repository's `README.md`, in English.
- Every non-trivial function in code must have a concise comment (in English) explaining its purpose and any non-obvious behavior.
- **Git workflow**: Always assume the git working tree/index is clean when starting new work. Handle feature branch creation/switching as needed, but never run `git commit`, `git merge`, or `git push` (the user manages those).
