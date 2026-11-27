'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parsePylock,
  normPkg,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/pylock');
const { PylockViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Python Lock & Env Auditor parser and model', () => {
  const uvLock = fs.readFileSync(path.join(__dirname, '..', 'samples', 'uv.lock'));
  const reqTxt = fs.readFileSync(path.join(__dirname, '..', 'samples', 'requirements.txt'));
  const pipfileLock = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Pipfile.lock'));

  it('parses uv.lock packages, sha256 hashes, unpinned git source and HTTP registry', () => {
    const parsed = parsePylock(uvLock, 'uv.lock');
    assert.equal(parsed.meta.format, 'uv.lock (TOML)');
    assert.equal(parsed.stats.packageCount, 4);
    assert.equal(parsed.stats.hashedCount, 2);
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-missing-hash'));
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-unpinned-vcs'));
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-insecure-http-index'));
  });

  it('parses requirements.txt and flags extra-index-url, credentials, trusted-host, unpinned dep and editable', () => {
    const parsed = parsePylock(reqTxt, 'requirements.txt');
    assert.equal(parsed.meta.format, 'pip requirements.txt');
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-extra-index-url'));
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-index-credentials'));
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-insecure-http-index'));
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-unpinned-dep'));
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-editable-local'));
    assert.ok(parsed.findings.some((f) => f.rule === 'pylock-unpinned-vcs'));
  });

  it('parses clean Pipfile.lock with zero findings', () => {
    const parsed = parsePylock(pipfileLock, 'Pipfile.lock');
    assert.equal(parsed.meta.format, 'Pipfile.lock (JSON)');
    assert.equal(parsed.stats.packageCount, 2);
    assert.equal(parsed.stats.hashedCount, 2);
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('parses pyproject.toml and environment.yml cleanly', () => {
    const pyproject = '[project]\ndependencies = [\n  "httpx>=0.27",\n  "pydantic==2.9.2"\n]\n';
    const p1 = parsePylock(pyproject, 'pyproject.toml');
    assert.equal(p1.stats.packageCount, 2);
    assert.ok(p1.findings.some((f) => f.rule === 'pylock-unpinned-dep'));

    const envYml = 'name: ml\nchannels:\n  - conda-forge\ndependencies:\n  - python=3.11\n  - numpy\n  - pip:\n    - torch>=2.4\n';
    const p2 = parsePylock(envYml, 'environment.yml');
    assert.equal(p2.stats.packageCount, 3);
    assert.equal(p2.stats.indexCount, 1);
  });

  it('supports PylockViewModel filtering, pagination and detail', () => {
    const parsed = parsePylock(uvLock, 'uv.lock');
    const vm = new PylockViewModel(parsed, 'uv.lock', uvLock.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 2);
    const rows = vm.rows(0, 10);
    assert.equal(rows.length, Math.min(10, fCount));
    const det = vm.detail(rows[0].index);
    assert.ok(det && det.attrs.length > 0);
  });

  it('builds Markdown audit, diff, CSV and Markdown inventory', () => {
    const p1 = parsePylock(uvLock, 'uv.lock');
    const p2 = parsePylock(pipfileLock, 'Pipfile.lock');
    const audit = buildAuditMarkdown([{ fileName: 'uv.lock', parsed: p1 }]);
    assert.match(audit, /Python Lockfile & Supply-Chain Audit/);
    const diff = buildDiffMarkdown('uv.lock', p1, 'Pipfile.lock', p2);
    assert.match(diff, /Python Lockfile Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /^line,kind,name,scope,value,risk/m);
    const inv = buildInventoryMarkdown(p1, 'uv.lock');
    assert.match(inv, /Python Dependency Inventory/);
    assert.equal(normPkg('My_Pkg.Name'), 'my-pkg-name');
  });

  it('generates strict CSP HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'uv.lock' });
    assert.match(html, /default-src 'none'/);
    assert.match(csp('vscode-webview://x', 'abc'), /script-src 'nonce-abc'/);
  });
});
