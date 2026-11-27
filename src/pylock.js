'use strict';
// Offline Python lockfile and environment parser: uv.lock, poetry.lock, Pipfile.lock, requirements*.txt, pyproject.toml, environment.yml.
// Pure JavaScript, zero dependencies, zero network calls, zero subprocesses.

const HTTP_URL_RE = /\bhttp:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\])[^\s'"`]+/i;
const URL_CRED_RE = /https?:\/\/[^/\s:@'"]+:[^/\s@'"]+@[^\s'"]+/i;
const VCS_RE = /\b(git\+https?:\/\/|hg\+https?:\/\/|svn\+https?:\/\/|git@)/i;
const COMMIT_SHA_RE = /@[0-9a-f]{40}\b/i;

function normPkg(name) {
  return String(name || '').trim().toLowerCase().replace(/[-_.]+/g, '-');
}

function parsePylock(input, fileName = 'uv.lock') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const base = String(fileName || '').toLowerCase();

  const rows = [];
  const findings = [];
  const indexItems = [];
  const hashItems = [];
  const hygieneItems = [];
  const seenVersions = new Map();

  function addFinding(f) {
    findings.push(f);
    hygieneItems.push({ line: f.line, target: f.target, check: f.rule, status: f.severity, detail: f.message });
  }

  function addRow(entry) {
    const idx = rows.length;
    const rf = entry.findings || [];
    const errorCount = rf.filter((f) => f.severity === 'error').length;
    const warningCount = rf.filter((f) => f.severity === 'warning').length;
    const risk = errorCount > 0 ? 'error' : (warningCount > 0 ? 'warning' : 'ok');
    rows.push({
      index: idx,
      line: entry.line || 1,
      name: entry.name,
      scope: entry.scope || 'default',
      kind: entry.kind,
      value: entry.value || '',
      security: entry.security || risk,
      badge: entry.badge || entry.kind,
      risk,
      errorCount,
      warningCount,
      raw: entry.raw || '',
      findings: rf,
      attrs: entry.attrs || [],
    });
  }

  function trackDup(pkgName, ver, line, rf) {
    const key = normPkg(pkgName);
    if (!key) return;
    const prev = seenVersions.get(key);
    if (prev && ver && prev.ver && prev.ver !== ver) {
      const f = { severity: 'warning', rule: 'pylock-duplicate-package', line, target: pkgName, message: `Package "${pkgName}" appears with conflicting versions (${prev.ver} at line ${prev.line} vs ${ver} at line ${line}).` };
      addFinding(f);
      rf.push(f);
    } else if (!prev) {
      seenVersions.set(key, { ver, line });
    }
  }

  function checkUrlHygiene(url, line, target, isExtra, rf) {
    if (URL_CRED_RE.test(url)) {
      const f = { severity: 'error', rule: 'pylock-index-credentials', line, target, message: `Embedded credentials detected in URL for ${target}.` };
      addFinding(f); rf.push(f);
    }
    if (HTTP_URL_RE.test(url)) {
      const f = { severity: 'error', rule: 'pylock-insecure-http-index', line, target, message: `Plain HTTP package index or source URL: ${url}` };
      addFinding(f); rf.push(f);
    }
    if (isExtra) {
      const f = { severity: 'warning', rule: 'pylock-extra-index-url', line, target, message: `Secondary --extra-index-url (${url}) risks dependency confusion if internal package names collide with PyPI.` };
      addFinding(f); rf.push(f);
    }
  }

  let format = 'Python Dependencies';

  if (base === 'pipfile.lock' || (text.trimStart().startsWith('{') && /"_meta"/.test(text))) {
    format = 'Pipfile.lock (JSON)';
    let data;
    try { data = JSON.parse(text); } catch (e) { throw new Error(`Invalid Pipfile.lock JSON: ${e.message}`); }
    const findLine = (needle) => {
      for (let i = 0; i < lines.length; i += 1) if (lines[i].includes(needle)) return i + 1;
      return 1;
    };
    const sources = (data._meta && Array.isArray(data._meta.sources)) ? data._meta.sources : [];
    sources.forEach((src, i) => {
      const line = findLine(src.url || src.name || 'sources');
      const rf = [];
      checkUrlHygiene(src.url || '', line, src.name || `source[${i}]`, i > 0, rf);
      if (src.verify_ssl === false) {
        const f = { severity: 'error', rule: 'pylock-insecure-http-index', line, target: src.name || 'source', message: `Source "${src.name}" disables SSL verification (verify_ssl: false).` };
        addFinding(f); rf.push(f);
      }
      indexItems.push({ line, kind: 'pipfile-source', name: src.name || 'pypi', url: src.url || '', tls: src.verify_ssl === false ? 'no-verify' : (String(src.url || '').startsWith('https://') ? 'HTTPS' : 'HTTP') });
      addRow({ line, name: src.name || 'pypi', scope: '_meta', kind: 'index', value: src.url || '', badge: 'source', raw: JSON.stringify(src), findings: rf, attrs: Object.entries(src).map(([k, v]) => [k, String(v)]) });
    });
    for (const section of ['default', 'develop']) {
      const pkgs = data[section];
      if (!pkgs || typeof pkgs !== 'object') continue;
      for (const [name, info] of Object.entries(pkgs)) {
        const line = findLine(`"${name}"`);
        const ver = info.version || (info.git ? `git:${info.ref || 'HEAD'}` : (info.path || 'unpinned'));
        const hashes = Array.isArray(info.hashes) ? info.hashes : [];
        const rf = [];
        if (hashes.length === 0) {
          const f = { severity: 'warning', rule: 'pylock-missing-hash', line, target: name, message: `Package "${name}" (${ver}) has no sha256 hashes in Pipfile.lock.` };
          addFinding(f); rf.push(f);
        }
        if (info.editable || info.path) {
          const f = { severity: 'warning', rule: 'pylock-editable-local', line, target: name, message: `Package "${name}" references an editable or local path.` };
          addFinding(f); rf.push(f);
        }
        if (info.git && !/^[0-9a-f]{40}$/i.test(String(info.ref || ''))) {
          const f = { severity: 'warning', rule: 'pylock-unpinned-vcs', line, target: name, message: `Git package "${name}" is not pinned to a 40-char commit SHA.` };
          addFinding(f); rf.push(f);
        }
        trackDup(name, ver, line, rf);
        hashItems.push({ line, name, version: ver, hashCount: hashes.length, status: hashes.length > 0 ? 'pinned' : 'unhashed' });
        addRow({
          line, name, scope: section, kind: 'package', value: `${ver} (${hashes.length} hash${hashes.length === 1 ? '' : 'es'})`,
          badge: section, raw: JSON.stringify({ [name]: info }, null, 2).slice(0, 320), findings: rf,
          attrs: [['package', name], ['version', ver], ['section', section], ['hashes', String(hashes.length)], ['index', info.index || 'default']],
        });
      }
    }
  } else if (base === 'uv.lock' || base === 'poetry.lock') {
    format = base === 'uv.lock' ? 'uv.lock (TOML)' : 'poetry.lock (TOML)';
    let cur = null;
    const flushPkg = () => {
      if (!cur || !cur.name) return;
      const rf = [];
      const hashCount = cur.hashes.length;
      if (cur.source && !/editable|virtual/i.test(cur.source) && hashCount === 0) {
        const f = { severity: 'warning', rule: 'pylock-missing-hash', line: cur.line, target: cur.name, message: `Locked package "${cur.name}" (${cur.version}) has no sha256 artifact hashes.` };
        addFinding(f); rf.push(f);
      }
      if (/editable|directory|path/i.test(cur.source)) {
        const f = { severity: 'warning', rule: 'pylock-editable-local', line: cur.line, target: cur.name, message: `Package "${cur.name}" uses local/editable source (${cur.source}).` };
        addFinding(f); rf.push(f);
      }
      if (/git/i.test(cur.source) && !/[0-9a-f]{40}/i.test(cur.source)) {
        const f = { severity: 'warning', rule: 'pylock-unpinned-vcs', line: cur.line, target: cur.name, message: `Git source for "${cur.name}" has no 40-char commit SHA.` };
        addFinding(f); rf.push(f);
      }
      if (cur.source) checkUrlHygiene(cur.source, cur.line, cur.name, false, rf);
      trackDup(cur.name, cur.version, cur.line, rf);
      hashItems.push({ line: cur.line, name: cur.name, version: cur.version || 'local', hashCount, status: hashCount > 0 ? 'pinned' : 'unhashed' });
      addRow({
        line: cur.line, name: cur.name, scope: cur.group || 'main', kind: 'package',
        value: `${cur.version || 'local'} · ${hashCount} sha256 · ${cur.deps.length} deps`,
        badge: hashCount > 0 ? 'hashed' : 'no-hash',
        raw: cur.rawLines.slice(0, 14).join('\n'),
        findings: rf,
        attrs: [['name', cur.name], ['version', cur.version || 'local'], ['source', cur.source || 'pypi'], ['hashes', String(hashCount)], ['dependencies', cur.deps.join(', ') || '(none)']],
      });
    };

    let inDeps = false;
    for (let i = 0; i < lines.length; i += 1) {
      const lineNo = i + 1;
      const raw = lines[i];
      const trim = raw.trim();
      if (/^\[\[package\]\]/.test(trim)) {
        flushPkg();
        cur = { line: lineNo, name: '', version: '', source: '', group: 'main', hashes: [], deps: [], rawLines: [raw] };
        inDeps = false;
        continue;
      }
      if (!cur) continue;
      cur.rawLines.push(raw);
      if (/^\[/.test(trim) && !/^\[\[/.test(trim)) {
        inDeps = /dependencies\]$/i.test(trim);
        continue;
      }
      if (inDeps) {
        const dm = /^([A-Za-z0-9_.-]+)\s*=/.exec(trim);
        if (dm) cur.deps.push(dm[1]);
      }
      const nm = /^name\s*=\s*"([^"]+)"/.exec(trim);
      if (nm && !cur.name) cur.name = nm[1];
      const vm = /^version\s*=\s*"([^"]+)"/.exec(trim);
      if (vm && !cur.version) cur.version = vm[1];
      const sm = /^source\s*=\s*(.+)$/.exec(trim);
      if (sm && !cur.source) {
        cur.source = sm[1].trim();
        const urlM = /https?:\/\/[^"'\s,}]+/.exec(cur.source);
        if (urlM && !indexItems.some((x) => x.url === urlM[0])) {
          indexItems.push({ line: lineNo, kind: 'registry', name: 'registry', url: urlM[0], tls: urlM[0].startsWith('https://') ? 'HTTPS' : 'HTTP' });
        }
      }
      const gm = /^(?:category|groups)\s*=\s*(.+)$/.exec(trim);
      if (gm) cur.group = gm[1].replace(/["'[\]]/g, '').trim();
      const depInline = /\{\s*name\s*=\s*"([^"]+)"/.exec(trim);
      if (depInline && cur.name && depInline[1] !== cur.name) cur.deps.push(depInline[1]);
      const hm = /sha256:[0-9a-f]{16,}/gi;
      let hmRes;
      while ((hmRes = hm.exec(trim)) !== null) cur.hashes.push(hmRes[0]);
    }
    flushPkg();
  } else if (base === 'pyproject.toml') {
    format = 'pyproject.toml (TOML)';
    let section = '';
    let inDepArray = false;
    for (let i = 0; i < lines.length; i += 1) {
      const lineNo = i + 1;
      const trim = lines[i].trim();
      if (!trim || trim.startsWith('#')) continue;
      const secM = /^\[+([^\]]+)\]+/.exec(trim);
      if (secM) { section = secM[1].trim(); inDepArray = false; continue; }
      if (/^dependencies\s*=\s*\[/.test(trim)) { inDepArray = !trim.includes(']'); }
      if (section === 'tool.uv.index' || section === 'tool.poetry.source') {
        const um = /^url\s*=\s*"([^"]+)"/.exec(trim);
        if (um) {
          const rf = [];
          checkUrlHygiene(um[1], lineNo, section, true, rf);
          indexItems.push({ line: lineNo, kind: section, name: section, url: um[1], tls: um[1].startsWith('https://') ? 'HTTPS' : 'HTTP' });
          addRow({ line: lineNo, name: section, scope: 'index', kind: 'index', value: um[1], badge: 'index', raw: trim, findings: rf, attrs: [['section', section], ['url', um[1]]] });
        }
        continue;
      }
      if (inDepArray || /^tool\.poetry\.(?:dev-)?dependencies/.test(section) || /^project\.optional-dependencies/.test(section)) {
        if (inDepArray && trim === ']') { inDepArray = false; continue; }
        let pkg = '';
        let spec = '';
        if (inDepArray) {
          const qm = /"([^"]+)"/.exec(trim);
          if (qm) {
            const pm = /^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*(.*)$/.exec(qm[1].trim());
            if (pm) { pkg = pm[1]; spec = pm[2] || '(unpinned)'; }
          }
        } else {
          const kv = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(trim);
          if (kv && kv[1] !== 'python') { pkg = kv[1]; spec = kv[2].replace(/^["']|["']$/g, ''); }
        }
        if (pkg) {
          const rf = [];
          if (!spec || spec === '(unpinned)' || spec === '*' || /^(>=|>|\^|~)/.test(spec)) {
            const f = { severity: 'warning', rule: 'pylock-unpinned-dep', line: lineNo, target: pkg, message: `Dependency "${pkg}" uses floating constraint "${spec}".` };
            addFinding(f); rf.push(f);
          }
          trackDup(pkg, spec, lineNo, rf);
          hashItems.push({ line: lineNo, name: pkg, version: spec, hashCount: 0, status: 'manifest' });
          addRow({ line: lineNo, name: pkg, scope: section || 'project', kind: 'package', value: spec, badge: 'manifest', raw: trim, findings: rf, attrs: [['package', pkg], ['constraint', spec], ['section', section]] });
        }
      }
    }
  } else if (/^environment\.ya?ml$/i.test(base)) {
    format = 'Conda environment.yml (YAML)';
    let mode = '';
    for (let i = 0; i < lines.length; i += 1) {
      const lineNo = i + 1;
      const trim = lines[i].trim();
      if (!trim || trim.startsWith('#')) continue;
      if (/^channels\s*:/.test(trim)) { mode = 'channels'; continue; }
      if (/^dependencies\s*:/.test(trim)) { mode = 'deps'; continue; }
      if (/^-\s*pip\s*:/.test(trim)) { mode = 'pip'; continue; }
      if (!trim.startsWith('-')) { mode = ''; continue; }
      const item = trim.replace(/^-\s*/, '').replace(/^["']|["']$/g, '').trim();
      if (mode === 'channels') {
        const rf = [];
        checkUrlHygiene(item, lineNo, 'channel', false, rf);
        indexItems.push({ line: lineNo, kind: 'conda-channel', name: item, url: item, tls: item.startsWith('http://') ? 'HTTP' : 'HTTPS' });
        addRow({ line: lineNo, name: item, scope: 'channels', kind: 'index', value: item, badge: 'channel', raw: trim, findings: rf, attrs: [['channel', item]] });
      } else if (mode === 'deps' || mode === 'pip') {
        const pm = /^([A-Za-z0-9_.-]+)\s*(.*)$/.exec(item);
        if (pm) {
          const pkg = pm[1];
          const spec = pm[2] || '(unpinned)';
          const rf = [];
          if (!pm[2] || /^(>=|>)/.test(pm[2])) {
            const f = { severity: 'warning', rule: 'pylock-unpinned-dep', line: lineNo, target: pkg, message: `Conda/pip dependency "${pkg}" is not pinned to an exact version (${spec}).` };
            addFinding(f); rf.push(f);
          }
          hashItems.push({ line: lineNo, name: pkg, version: spec, hashCount: 0, status: 'unhashed' });
          addRow({ line: lineNo, name: pkg, scope: mode === 'pip' ? 'pip' : 'conda', kind: 'package', value: spec, badge: mode === 'pip' ? 'pip' : 'conda', raw: trim, findings: rf, attrs: [['package', pkg], ['spec', spec], ['manager', mode === 'pip' ? 'pip' : 'conda']] });
        }
      }
    }
  } else {
    // requirements*.txt
    format = 'pip requirements.txt';
    let accLine = '';
    let accStart = 1;
    const logical = [];
    for (let i = 0; i < lines.length; i += 1) {
      const stripped = lines[i].replace(/\s+#.*$/, '').trim();
      if (!stripped || stripped.startsWith('#')) continue;
      if (!accLine) accStart = i + 1;
      if (stripped.endsWith('\\')) {
        accLine += stripped.slice(0, -1) + ' ';
      } else {
        logical.push({ line: accStart, text: (accLine + stripped).trim() });
        accLine = '';
      }
    }
    if (accLine) logical.push({ line: accStart, text: accLine.trim() });

    for (const entry of logical) {
      const { line, text: raw } = entry;
      if (/^(--index-url|-i|--extra-index-url|--trusted-host)\s+/.test(raw)) {
        const m = /^(\S+)\s+(.+)$/.exec(raw);
        const flag = m[1];
        const val = m[2].trim();
        const rf = [];
        if (flag === '--trusted-host') {
          const f = { severity: 'error', rule: 'pylock-insecure-http-index', line, target: val, message: `--trusted-host ${val} bypasses TLS certificate verification.` };
          addFinding(f); rf.push(f);
        } else {
          checkUrlHygiene(val, line, flag, flag === '--extra-index-url', rf);
        }
        indexItems.push({ line, kind: flag, name: flag, url: val, tls: flag === '--trusted-host' || val.startsWith('http://') ? 'HTTP/unsafe' : 'HTTPS' });
        addRow({ line, name: flag, scope: 'directive', kind: 'index', value: val, badge: flag, raw, findings: rf, attrs: [['directive', flag], ['value', val]] });
        continue;
      }
      if (/^(-r|--requirement|-c|--constraint)\s+/.test(raw)) {
        addRow({ line, name: raw.split(/\s+/)[0], scope: 'include', kind: 'directive', value: raw.split(/\s+/).slice(1).join(' '), badge: 'include', raw, attrs: [['directive', raw]] });
        continue;
      }
      const hashes = raw.match(/--hash=sha(?:256|384|512):[0-9a-f]+/gi) || [];
      const cleanReq = raw.replace(/--hash=\S+/g, '').trim();
      const rf = [];
      if (/^(-e|--editable)\s+/.test(cleanReq)) {
        const f = { severity: 'warning', rule: 'pylock-editable-local', line, target: cleanReq, message: `Editable install "${cleanReq}" is non-reproducible in production.` };
        addFinding(f); rf.push(f);
        addRow({ line, name: cleanReq.replace(/^(-e|--editable)\s+/, ''), scope: 'editable', kind: 'package', value: 'editable', badge: 'editable', raw, findings: rf, attrs: [['raw', cleanReq]] });
        continue;
      }
      if (VCS_RE.test(cleanReq)) {
        checkUrlHygiene(cleanReq, line, cleanReq, false, rf);
        if (!COMMIT_SHA_RE.test(cleanReq)) {
          const f = { severity: 'warning', rule: 'pylock-unpinned-vcs', line, target: cleanReq, message: `VCS dependency "${cleanReq}" is not pinned to a 40-char commit SHA.` };
          addFinding(f); rf.push(f);
        }
        addRow({ line, name: cleanReq.split('@')[0], scope: 'vcs', kind: 'package', value: cleanReq, badge: 'vcs', raw, findings: rf, attrs: [['url', cleanReq]] });
        continue;
      }
      const pm = /^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*(.*)$/.exec(cleanReq);
      if (pm) {
        const pkg = pm[1];
        const spec = pm[2] || '(unpinned)';
        if (!/^==[^=]/.test(spec)) {
          const f = { severity: 'warning', rule: 'pylock-unpinned-dep', line, target: pkg, message: `Requirement "${pkg}" is not pinned with == (${spec}).` };
          addFinding(f); rf.push(f);
        }
        if (hashes.length === 0) {
          const f = { severity: 'warning', rule: 'pylock-missing-hash', line, target: pkg, message: `Requirement "${pkg}" has no --hash=sha256:... pin.` };
          addFinding(f); rf.push(f);
        }
        trackDup(pkg, spec, line, rf);
        hashItems.push({ line, name: pkg, version: spec, hashCount: hashes.length, status: hashes.length > 0 ? 'pinned' : 'unhashed' });
        addRow({ line, name: pkg, scope: 'pip', kind: 'package', value: `${spec}${hashes.length ? ` (${hashes.length} hash)` : ''}`, badge: hashes.length ? 'hashed' : 'unhashed', raw, findings: rf, attrs: [['package', pkg], ['spec', spec], ['hashes', String(hashes.length)]] });
      }
    }
  }

  const packageCount = rows.filter((r) => r.kind === 'package').length;
  const hashedCount = hashItems.filter((h) => h.hashCount > 0).length;
  const unpinnedCount = findings.filter((f) => f.rule === 'pylock-unpinned-dep').length;

  return {
    meta: { format, fileName },
    totalLines: lines.length,
    rows,
    indexItems,
    hashItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      packageCount,
      hashedCount,
      indexCount: indexItems.length,
      unpinnedCount,
      hygieneCount: hygieneItems.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Python Lockfile & Supply-Chain Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files audited**: ${entries.length}`);
  lines.push(`- **Errors**: ${totalErrors}`);
  lines.push(`- **Warnings**: ${totalWarnings}`);
  lines.push('');
  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`);
    lines.push(`- Packages: ${p.stats.packageCount} | Hash-pinned: ${p.stats.hashedCount} | Indexes: ${p.stats.indexCount}`);
    lines.push('');
    if (p.findings.length === 0) {
      lines.push('No supply-chain findings detected.');
    } else {
      lines.push('| Line | Severity | Rule | Target | Detail |');
      lines.push('|---:|---|---|---|---|');
      for (const f of p.findings) {
        lines.push(`| ${f.line} | ${f.severity} | \`${f.rule}\` | ${f.target} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# Python Lockfile Diff',
    '',
    `- **Baseline**: ${leftName} (${left.meta.format}, ${left.stats.packageCount} packages, ${left.findings.length} findings)`,
    `- **Compared**: ${rightName} (${right.meta.format}, ${right.stats.packageCount} packages, ${right.findings.length} findings)`,
    '',
  ];
  const lm = new Map(left.rows.filter((r) => r.kind === 'package').map((r) => [normPkg(r.name), r.value]));
  const rm = new Map(right.rows.filter((r) => r.kind === 'package').map((r) => [normPkg(r.name), r.value]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, v] of rm) {
    if (!lm.has(k)) added.push([k, v]);
    else if (lm.get(k) !== v) changed.push([k, lm.get(k), v]);
  }
  for (const [k, v] of lm) {
    if (!rm.has(k)) removed.push([k, v]);
  }
  lines.push(`## Summary: +${added.length} added, -${removed.length} removed, ~${changed.length} changed`, '');
  if (added.length) {
    lines.push('### Added');
    for (const [k, v] of added) lines.push(`- \`${k}\`: ${v}`);
    lines.push('');
  }
  if (removed.length) {
    lines.push('### Removed');
    for (const [k, v] of removed) lines.push(`- \`${k}\`: ${v}`);
    lines.push('');
  }
  if (changed.length) {
    lines.push('### Changed');
    for (const [k, a, b] of changed) lines.push(`- \`${k}\`: \`${a}\` -> \`${b}\``);
    lines.push('');
  }
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = 'line,kind,name,scope,value,risk';
  const body = parsed.rows.map((r) => [r.line, r.kind, r.name, r.scope, r.value, r.risk].map(csvCell).join(','));
  return [header, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Python Dependency Inventory: ${fileName}`,
    '',
    `- **Format**: ${parsed.meta.format}`,
    `- **Packages**: ${parsed.stats.packageCount} | **Hash-pinned**: ${parsed.stats.hashedCount} | **Findings**: ${parsed.findings.length}`,
    '',
    '| Line | Kind | Name | Scope | Value | Risk |',
    '|---:|---|---|---|---|---|',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.kind} | ${r.name} | ${r.scope} | ${String(r.value).replace(/\|/g, '\\|')} | ${r.risk} |`);
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  parsePylock,
  normPkg,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
