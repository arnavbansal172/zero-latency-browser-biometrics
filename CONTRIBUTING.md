# Contributing

Thank you for your interest in contributing! All contributions are welcome.

## Development Standards
- **Language:** Pure C (C99/C11) unless the repository explicitly documents otherwise.
- **Compiler Flags:** Code must compile cleanly with `-Wall -Wextra -Werror -O2`.
- **Memory & Safety:** Prefer bounded slices/arenas over dynamic heap allocation in hot paths; avoid unsafe string/memory functions (`strcpy`, `sprintf`, `gets`).
- **No Placeholders:** Do not submit `TODO` stubs or unimplemented functions.

## Pull Request Workflow
1. Fork the repository and create a feature branch (`git checkout -b feat/your-change`).
2. Follow Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
3. Run the test suite and sanitizers (`make test`, `make sanitize`, or `make check` where available).
4. Keep changes focused and update documentation (`README.md`, `CHANGELOG.md`) if behavior changes.
5. Open a Pull Request describing the change, rationale, and verification results.
