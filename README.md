# Python Lock & Env Auditor for VS Code

Inspect `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `pyproject.toml` and `environment.yml` in VS Code with zero network calls. Python repositories accumulate unpinned dependencies, missing SHA-256 hashes, `--extra-index-url` dependency confusion risks, plain HTTP package indexes and embedded index credentials. This extension parses Python lockfiles and environment files locally in plain JavaScript with no cloud service and no subprocess calls.

![Python Lock & Env Auditor showing package dependency tree, SHA-256 hash pins, index URLs and supply-chain findings](https://github.com/theluckystrike/zovo-python-lockfile-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Lockfiles: `uv.lock`, `poetry.lock` and `Pipfile.lock`.
- Pip requirements: `requirements.txt`, `requirements-*.txt` and `requirements_*.txt`.
- Project and Conda manifests: `pyproject.toml`, `environment.yml` and `environment.yaml`.

## The free part

- Summary bar: shows format, package count, hash-pinned count, custom index count and static findings.
- Dependencies table: lists every package, version constraint, source registry or VCS URL, hash count and risk status with line numbers.
- Indexes & Sources view: lists `--index-url`, `--extra-index-url`, `--trusted-host`, Conda channels and `[tool.uv.index]` / `[tool.poetry.source]` entries.
- Hash Coverage view: shows which packages include `sha256:` artifact hashes and which entries lack hash verification.
- Supply-Chain Hygiene view: flags unpinned versions, missing hashes, `--extra-index-url` confusion risk, non-HTTPS index URLs, embedded credentials in URLs, unpinned VCS commits, editable local paths and duplicate package entries.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown supply-chain and hash-pinning audit for one Python file or a folder, compare two Python lockfiles in Markdown, or export Markdown and CSV dependency inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Multi-thousand-line `uv.lock` and `poetry.lock` files hide unhashed VCS packages, secondary index URLs and duplicate version constraints. A local auditor puts packages, hashes, indexes and supply-chain findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-python-lockfile-auditor/](https://vscode.zovo.one/extensions/zovo-python-lockfile-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).
