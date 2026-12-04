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
- **Build & test workflow**: Only edit code, docs, and test files; never run `make`, compilers, or test suites (the user compiles and runs tests manually and will paste any compiler or test errors).
- **File headers**: New source, header, and test files must use the header tagline `Bzot - Built with Zero Overhead & Tracking`.

## Architecture and DRY
- **Module ownership first**: Before creating a new `lib/*.{h,c}` file, check whether an existing module already owns that domain (`config` for settings and CLI/file validators, `fs` for safe bounded file I/O, `http` for URL/header/response primitives) and extend it instead of adding a parallel file.
- **Promote on second use**: Never copy a `static` helper from another `.c` file (or write `matches lib/foo.c` comments). When two modules need the same validation, security check, file I/O, or URL/header helper, export and share it from the owning module.
- **Pre-completion DRY pass**: Before wrapping up a feature or bumping the version, review the diff for duplicated CLI vs. config validation, repeated resource teardown (prefer a single `cleanup:` path), and duplicated parsing/formatting loops across `main.c` and `lib/*`.
