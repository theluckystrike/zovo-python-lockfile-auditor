# Changelog

## 0.1.0

- Initial release of Python Lock & Env Auditor.
- Offline parser for `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`, `pyproject.toml` and `environment.yml`.
- Package table showing resolved versions, sources, transitive dependencies and SHA-256 hash counts.
- Static supply-chain checks for unpinned versions, missing hashes, `--extra-index-url`, `--trusted-host`, plain HTTP indexes, embedded URL credentials, unpinned VCS commits, editable installs and duplicate packages.
- Pro tools (1 free try each): Markdown supply-chain audit for one file or a folder, Markdown diff of two Python lockfiles, and local Markdown + CSV dependency inventory export.
