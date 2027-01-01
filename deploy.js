// Keepsake — One-Click Repo Zip Deployer & GitHub Actions Monitor
// Features exact Git SHA-1 diff-only uploads, sequential 150ms pacing, 3x retry with backoff,
// pre-deploy Keepsake sanity checks, atomic single-commit updates, and GitHub Actions/Pages tracking.
(function () {
  const LS_REPO = 'ks_gh_repo_v1';
  const LS_BRANCH = 'ks_gh_branch_v1';
  const LS_PAT = 'ks_gh_pat_v1';
  const LS_JOB = 'ks_deploy_job_v1';
  const LS_WORKER_REPO = 'ks_gh_worker_repo_v1';
  const LS_WORKER_BRANCH = 'ks_gh_worker_branch_v1';
  const LS_WORKER_AUTO = 'ks_gh_worker_auto_v1';
  const WORKER_WORKFLOW = 'transcode-360p.yml';
  const JSZIP_CDN = 'https://cdn.jsdelivr.net/npm/jszip@3.10.1/dist/jszip.min.js';
  let pollTimer = null;

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function notify(msg) {
    if (typeof window.toast === 'function') window.toast(msg);
  }

  function guessDefaultRepo() {
    try {
      const host = window.location.hostname || '';
      if (host.endsWith('.github.io')) {
        const owner = host.slice(0, -'.github.io'.length);
        const seg = (window.location.pathname || '').split('/').filter(Boolean)[0] || '';
        if (owner && seg) return owner + '/' + seg;
      }
    } catch (e) {}
    return '';
  }

  function loadJob() {
    try { return JSON.parse(localStorage.getItem(LS_JOB) || 'null'); } catch (e) { return null; }
  }

  function saveJob(job) {
    try { localStorage.setItem(LS_JOB, JSON.stringify(job)); } catch (e) {}
  }

  const REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
  const isSafeGitHubUrl = (u) => typeof u === 'string' && /^https:\/\/github\.com\//i.test(u);

  function assertSafeZipPath(relPath) {
    if (!relPath || relPath.startsWith('/') || relPath.startsWith('\\') || relPath.includes('\\') || relPath.includes('\0') || relPath.split('/').includes('..')) {
      throw new Error('Unsafe ZIP entry path rejected: ' + relPath);
    }
  }

  function readPat() {
    try {
      const sess = sessionStorage.getItem(LS_PAT);
      if (sess) return sess;
      const legacy = localStorage.getItem(LS_PAT);
      if (legacy) {
        sessionStorage.setItem(LS_PAT, legacy);
        localStorage.removeItem(LS_PAT);
        return legacy;
      }
      return '';
    } catch (e) { return ''; }
  }

  function writePat(pat) {
    try {
      localStorage.removeItem(LS_PAT);
      if (pat) sessionStorage.setItem(LS_PAT, pat);
      else sessionStorage.removeItem(LS_PAT);
    } catch (e) {}
  }

  function clearSecrets() {
    try {
      sessionStorage.removeItem(LS_PAT);
      localStorage.removeItem(LS_PAT);
      localStorage.removeItem(LS_REPO);
      localStorage.removeItem(LS_BRANCH);
      localStorage.removeItem(LS_JOB);
      localStorage.removeItem(LS_WORKER_REPO);
      localStorage.removeItem(LS_WORKER_BRANCH);
      localStorage.removeItem(LS_WORKER_AUTO);
    } catch (e) {}
  }

  function getGhConfig() {
    const repoEl = document.getElementById('gh-repo-input');
    const brEl = document.getElementById('gh-branch-input');
    const patEl = document.getElementById('gh-pat-input');
    const repo = (repoEl ? repoEl.value.trim() : '') || localStorage.getItem(LS_REPO) || guessDefaultRepo();
    const branch = (brEl ? brEl.value.trim() : '') || localStorage.getItem(LS_BRANCH) || 'main';
    const pat = (patEl ? patEl.value.trim() : '') || readPat();
    try {
      if (repo) localStorage.setItem(LS_REPO, repo);
      if (branch) localStorage.setItem(LS_BRANCH, branch);
      writePat(pat);
    } catch (e) {}
    return { repo, branch, pat };
  }

  function ghHeaders(pat) {
    const h = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    if (pat) h.Authorization = 'Bearer ' + pat;
    return h;
  }

  function sleepMs(ms) { return new Promise((r) => setTimeout(r, ms)); }

  function ensureJSZip() {
    if (typeof window.JSZip !== 'undefined') return Promise.resolve(window.JSZip);
    return new Promise((resolve, reject) => {
      const stale = document.querySelector('script[data-ks-jszip]');
      if (stale) stale.remove();
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        reject(new Error('Timed out loading JSZip from CDN'));
      }, 12000);
      const done = (fn, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn(val);
      };
      const s = document.createElement('script');
      s.src = JSZIP_CDN;
      s.crossOrigin = 'anonymous';
      s.integrity = 'sha384-+mbV2IY1Zk/X1p/nWllGySJSUN8uMs+gUAN10Or95UBH0fpj6GfKgPmgC5EXieXG';
      s.setAttribute('data-ks-jszip', '1');
      s.onload = () => (typeof window.JSZip !== 'undefined' ? done(resolve, window.JSZip) : done(reject, new Error('JSZip failed to initialize')));
      s.onerror = () => { s.remove(); done(reject, new Error('Could not load JSZip from CDN')); };
      document.head.appendChild(s);
    });
  }

  // Zero-dependency native ZIP extractor using DecompressionStream('deflate-raw').
  // Eliminates any CDN or CSP dependency when unzipping Keepsake deploy archives.
  async function unzipNative(file) {
    const buf = new Uint8Array(await file.arrayBuffer());
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    // Find End of Central Directory (EOCD) signature 0x06054b50
    let eocd = -1;
    const minPos = Math.max(0, buf.length - 65557);
    for (let i = buf.length - 22; i >= minPos; i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('Invalid ZIP archive (missing central directory)');
    const cdSize = dv.getUint32(eocd + 12, true);
    const cdOffset = dv.getUint32(eocd + 16, true);
    if (cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      throw new Error('ZIP64 archives are not supported by native unzip');
    }
    if (cdOffset + cdSize > buf.length) {
      throw new Error('Corrupt ZIP archive (central directory out of bounds)');
    }
    const dec = new TextDecoder('utf-8');
    const entries = [];
    let pos = cdOffset;
    const end = cdOffset + cdSize;
    while (pos + 46 <= end) {
      if (dv.getUint32(pos, true) !== 0x02014b50) break;
      const method = dv.getUint16(pos + 10, true);
      const compSize = dv.getUint32(pos + 20, true);
      const uncompSize = dv.getUint32(pos + 24, true);
      const nameLen = dv.getUint16(pos + 28, true);
      const extraLen = dv.getUint16(pos + 30, true);
      const commentLen = dv.getUint16(pos + 32, true);
      const localOffset = dv.getUint32(pos + 42, true);
      if (compSize === 0xffffffff || uncompSize === 0xffffffff || localOffset === 0xffffffff) {
        throw new Error('ZIP64 entry is not supported by native unzip');
      }
      if (pos + 46 + nameLen + extraLen + commentLen > end) {
        throw new Error('Corrupt ZIP central directory entry');
      }
      const relPath = dec.decode(buf.subarray(pos + 46, pos + 46 + nameLen));
      pos += 46 + nameLen + extraLen + commentLen;
      if (!relPath || relPath.endsWith('/')) continue;
      assertSafeZipPath(relPath);
      if (relPath.startsWith('__MACOSX/') || relPath.includes('/.DS_Store') || relPath === '.DS_Store') continue;
      if (localOffset + 30 > buf.length || dv.getUint32(localOffset, true) !== 0x04034b50) {
        throw new Error('Corrupt ZIP entry: ' + relPath);
      }
      const lhNameLen = dv.getUint16(localOffset + 26, true);
      const lhExtraLen = dv.getUint16(localOffset + 28, true);
      const dataStart = localOffset + 30 + lhNameLen + lhExtraLen;
      if (dataStart + compSize > buf.length) {
        throw new Error('Corrupt ZIP payload bounds: ' + relPath);
      }
      const compBytes = buf.subarray(dataStart, dataStart + compSize);
      let bytes;
      if (method === 0) {
        bytes = compBytes.slice();
      } else if (method === 8) {
        if (typeof DecompressionStream !== 'function') throw new Error('Browser lacks DecompressionStream');
        const ds = new DecompressionStream('deflate-raw');
        const stream = new Blob([compBytes]).stream().pipeThrough(ds);
        bytes = new Uint8Array(await new Response(stream).arrayBuffer());
      } else {
        throw new Error('Unsupported ZIP compression method ' + method + ' in ' + relPath);
      }
      entries.push({ relPath, bytes });
    }
    return entries;
  }

  async function extractZipEntries(file) {
    if (typeof DecompressionStream === 'function') {
      return await unzipNative(file);
    }
    const JSZipLib = typeof window.JSZip !== 'undefined' ? window.JSZip : await ensureJSZip();
    const zip = await JSZipLib.loadAsync(file);
    const list = [];
    zip.forEach((relPath, entry) => {
      if (entry.dir) return;
      assertSafeZipPath(relPath);
      if (relPath.startsWith('__MACOSX/') || relPath.includes('/.DS_Store') || relPath === '.DS_Store') return;
      list.push({ relPath, entry });
    });
    const out = [];
    for (const item of list) {
      out.push({ relPath: item.relPath, bytes: await item.entry.async('uint8array') });
    }
    return out;
  }

  // Resilient fetch with 3x exponential backoff for mobile TLS drops / GitHub secondary rate limits
  async function ghFetchRetry(url, opts, label) {
    let lastErr = null;
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        const res = await fetch(url, opts);
        if (res.ok) return res;
        if ((res.status === 429 || res.status >= 500) && attempt < 3) {
          await sleepMs(1200 * attempt);
          continue;
        }
        return res;
      } catch (err) {
        lastErr = err;
        if (attempt < 3) {
          await sleepMs(1200 * attempt);
          continue;
        }
      }
    }
    throw new Error((label ? (label + ': ') : '') + (lastErr ? lastErr.message : 'Network error'));
  }

  // Exact Git blob SHA-1 ("blob <len>\0" + raw bytes) for zero-upload diffing against repo tree
  async function gitBlobSha1Hex(bytes) {
    const header = new TextEncoder().encode('blob ' + bytes.length + '\0');
    const combined = new Uint8Array(header.length + bytes.length);
    combined.set(header, 0);
    combined.set(bytes, header.length);
    if (!window.crypto || !crypto.subtle) {
      throw new Error('SHA-1 requires HTTPS (open the GitHub Pages URL instead of plain HTTP)');
    }
    const buf = await crypto.subtle.digest('SHA-1', combined);
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function uint8ToBase64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function isTextPath(p) {
    return /\.(html?|css|js|mjs|json|csv|md|txt|yml|yaml|svg)$/i.test(p) || p.endsWith('.gitignore');
  }

  function looksLikeEsModule(src) {
    return /(^|\n)\s*(import|export)\s+/.test(src);
  }

  function renderDeployStatus(job) {
    const pill = document.getElementById('deploy-status-pill');
    const box = document.getElementById('deploy-status-box');
    if (!box) return;
    if (!job) {
      if (pill) { pill.textContent = 'Ready'; pill.className = 'ks-deploy-pill'; }
      box.innerHTML = '<p class="hint" style="margin:0;">Pick a Keepsake <code>.zip</code> archive to unzip, sanity-test, and push only changed files to GitHub in one atomic commit.</p>';
      return;
    }

    if (pill) {
      if (job.stage === 'error') { pill.textContent = 'Error'; pill.className = 'ks-deploy-pill err'; }
      else if (job.stage === 'done') { pill.textContent = 'Uploaded'; pill.className = 'ks-deploy-pill ok'; }
      else { pill.textContent = 'Working…'; pill.className = 'ks-deploy-pill warn'; }
    }

    let actionHtml = '<span class="hint">Waiting for GitHub Actions / Pages status…</span>';
    if (job.actionRun && job.actionRun.head_sha === job.commitSha) {
      const r = job.actionRun;
      const cls = r.conclusion === 'success' ? 'ok' : ((r.conclusion === 'failure' || r.conclusion === 'cancelled' || r.conclusion === 'timed_out') ? 'err' : 'warn');
      const stTxt = r.conclusion ? (r.status + ' · ' + r.conclusion.toUpperCase()) : String(r.status || 'queued').toUpperCase();
      actionHtml = '<span class="ks-deploy-pill ' + cls + '">' + escapeHtml(stTxt) + '</span> ' +
        (r.name ? ('<strong>' + escapeHtml(r.name) + '</strong> ') : '') +
        (isSafeGitHubUrl(r.html_url) ? ('<a href="' + escapeHtml(r.html_url) + '" target="_blank" rel="noopener noreferrer">Open Action</a>') : '') +
        (r.errorDetail ? ('<div class="ks-deploy-err">' + escapeHtml(r.errorDetail) + '</div>') : '');
    } else if (job.stage === 'done' && job.commitSha) {
      actionHtml = '<span class="ks-deploy-pill warn">QUEUED</span> <span class="hint">Waiting for GitHub Actions / Pages to pick up <code>' + escapeHtml(job.commitSha.slice(0, 7)) + '</code>…</span>';
    }

    const checksHtml = (job.sanityChecks && job.sanityChecks.length)
      ? '<div class="ks-deploy-meta">Checks: ' + job.sanityChecks.map((c) => escapeHtml(c)).join(' · ') + '</div>'
      : '';

    const errHtml = job.error
      ? '<div class="ks-deploy-err">Error: ' + escapeHtml(job.error) + '</div>'
      : '';

    const whenStr = job.updatedAt ? new Date(job.updatedAt).toLocaleTimeString() : '—';

    box.innerHTML =
      '<div class="ks-deploy-row">' +
        '<div class="ks-deploy-row-head">' +
          '<strong>' + escapeHtml(job.version ? ('v' + job.version) : (job.fileName || 'Deploy')) + '</strong>' +
          '<span class="ks-deploy-time">' + escapeHtml(whenStr) + '</span>' +
        '</div>' +
        '<div class="ks-deploy-msg">' + escapeHtml(job.message || '') +
          (job.commitSha ? (' · Commit <code>' + escapeHtml(job.commitSha.slice(0, 7)) + '</code>') : '') +
        '</div>' +
        checksHtml + errHtml +
        (job.commitSha ? ('<div class="ks-deploy-actions"><strong>Actions:</strong> ' + actionHtml + '</div>') : '') +
      '</div>';
  }

  let pollInFlight = false;
  async function pollDeployActions(manual) {
    if (pollInFlight) return;
    const job = loadJob();
    if (!job || !job.repo || !REPO_SLUG_RE.test(job.repo) || !job.commitSha) {
      if (manual) notify('No recent deploy commit to check.');
      return;
    }
    pollInFlight = true;
    const cfg = getGhConfig();
    try {
      const res = await ghFetchRetry(
        'https://api.github.com/repos/' + job.repo + '/actions/runs?per_page=20&_=' + Date.now(),
        { headers: ghHeaders(cfg.pat), cache: 'no-store' },
        'Actions API'
      );
      if (!res.ok) throw new Error('Actions API HTTP ' + res.status);
      const data = await res.json();
      const runs = Array.isArray(data.workflow_runs) ? data.workflow_runs : [];
      const matches = runs.filter((r) => r.head_sha === job.commitSha);
      const failedRun = matches.find((r) => r.conclusion && r.conclusion !== 'success');
      const activeRun = matches.find((r) => r.status !== 'completed');
      const match = failedRun || activeRun || matches[0] || null;
      if (match) {
        const allDone = matches.every((r) => r.status === 'completed');
        let errorDetail = '';
        if (failedRun && cfg.pat) {
          try {
            const jr = await ghFetchRetry(failedRun.jobs_url, { headers: ghHeaders(cfg.pat), cache: 'no-store' }, 'Jobs API');
            if (jr.ok) {
              const jd = await jr.json();
              const badJob = (jd.jobs || []).find((j) => j.conclusion && j.conclusion !== 'success');
              if (badJob) {
                const badStep = (badJob.steps || []).find((s) => s.conclusion && s.conclusion !== 'success');
                errorDetail = badJob.name + (badStep ? (' → failed at "' + badStep.name + '"') : ' failed');
              }
            }
          } catch (e) {}
        }
        job.actionRun = {
          id: match.id,
          name: matches.length > 1 ? (match.name + ' (' + matches.length + ' runs)') : match.name,
          status: allDone ? 'completed' : match.status,
          conclusion: failedRun ? failedRun.conclusion : (allDone ? 'success' : match.conclusion),
          html_url: match.html_url,
          head_sha: match.head_sha,
          errorDetail,
        };
        job.updatedAt = Date.now();
        saveJob(job);
        renderDeployStatus(job);
        if (allDone && pollTimer) {
          clearInterval(pollTimer);
          pollTimer = null;
        }
      }
      if (manual) {
        notify(match ? ('Actions: ' + (match.conclusion || match.status)) : 'Waiting for GitHub Actions / Pages run to appear…');
      }
    } catch (err) {
      if (manual) notify('Actions check failed: ' + err.message);
    } finally {
      pollInFlight = false;
    }
  }

  function startActionPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollDeployActions(false);
    let ticks = 0;
    pollTimer = setInterval(() => {
      ticks++;
      const j = loadJob();
      const done = !j || (j.actionRun && j.actionRun.head_sha === j.commitSha && j.actionRun.status === 'completed');
      if (ticks > 40 || done) {
        clearInterval(pollTimer);
        pollTimer = null;
        return;
      }
      pollDeployActions(false);
    }, 6000);
  }

  async function runOneClickRepoDeploy() {
    const fileInp = document.getElementById('gh-zip-input');
    const btn = document.getElementById('btn-gh-deploy');
    if (!fileInp || !fileInp.files || !fileInp.files.length) {
      notify('Pick a Keepsake .zip file first.');
      return;
    }
    const cfg = getGhConfig();
    if (!cfg.repo || !REPO_SLUG_RE.test(cfg.repo)) {
      notify('Enter GitHub repo as owner/repo.');
      return;
    }
    if (!cfg.pat) {
      notify('Enter your GitHub Personal Access Token (repo scope).');
      return;
    }

    const file = fileInp.files[0];
    if (btn) { btn.disabled = true; btn.textContent = 'Testing & Deploying…'; }
    const job = {
      repo: cfg.repo,
      branch: cfg.branch,
      fileName: file.name,
      stage: 'working',
      message: 'Unzipping ' + file.name + '…',
      sanityChecks: [],
      commitSha: '',
      actionRun: null,
      updatedAt: Date.now(),
    };
    saveJob(job);
    renderDeployStatus(job);

    try {
      const rawEntries = await extractZipEntries(file);
      if (!rawEntries.length) throw new Error('Zip archive is empty');

      // Strip single top-level wrapper folder if present (except .github)
      const firstSegs = new Set(rawEntries.map((e) => e.relPath.split('/')[0]));
      let stripPrefix = '';
      if (firstSegs.size === 1) {
        const only = Array.from(firstSegs)[0];
        if (only !== '.github' && rawEntries.every((e) => e.relPath.startsWith(only + '/'))) {
          stripPrefix = only + '/';
        }
      }

      const files = [];
      for (const item of rawEntries) {
        const cleanPath = stripPrefix ? item.relPath.slice(stripPrefix.length) : item.relPath;
        if (!cleanPath) continue;
        const bytes = item.bytes;
        const text = isTextPath(cleanPath) ? new TextDecoder('utf-8').decode(bytes) : null;
        const gitSha = await gitBlobSha1Hex(bytes);
        files.push({ path: cleanPath, bytes, text, gitSha });
      }

      // 2. Keepsake Sanity Tests
      job.message = 'Running sanity tests on ' + files.length + ' files…';
      renderDeployStatus(job);

      const byPath = {};
      files.forEach((f) => { byPath[f.path] = f; });
      const required = ['index.html', 'version.js', 'app.js', 'sw.js', 'b2.js', 'media.js', 'video.js', 'player.js', 'files.js', 'devices.js', 'offline.js', 'amr.js', 'amr-worker.js', 'deploy.js', 'manifest.json', 'icon-192.png', 'icon-512.png', 'icon-512-maskable.png'];
      const missing = required.filter((r) => !byPath[r]);
      if (missing.length) throw new Error('Missing required Keepsake files: ' + missing.join(', '));

      const verMatch = /KEEPSAKE_VERSION\s*=\s*['"]([^'"]+)['"]/.exec(byPath['version.js'].text || '');
      const zipVer = verMatch ? verMatch[1] : '';
      if (!zipVer) throw new Error('version.js missing KEEPSAKE_VERSION');
      job.version = zipVer;

      if (byPath['manifest.json']) {
        try { JSON.parse(byPath['manifest.json'].text); }
        catch (e) { throw new Error('manifest.json invalid JSON: ' + e.message); }
      }
      if (byPath['cors.json']) {
        try { JSON.parse(byPath['cors.json'].text); }
        catch (e) { throw new Error('cors.json invalid JSON: ' + e.message); }
      }
      job.sanityChecks.push('Core files & v' + zipVer + ' OK');

      let jsCount = 0;
      let canEval = true;
      try { new Function(''); } catch (e) { canEval = false; }
      for (const f of files) {
        if (f.path.endsWith('.js') && typeof f.text === 'string') {
          if (canEval && !looksLikeEsModule(f.text)) {
            try { new Function(f.text); }
            catch (e) {
              if (e && (e.name === 'EvalError' || /Content Security Policy|unsafe-eval/i.test(String(e.message || '')))) {
                canEval = false;
              } else {
                throw new Error('JS syntax error in ' + f.path + ': ' + e.message);
              }
            }
          }
          jsCount++;
        }
      }
      job.sanityChecks.push(canEval ? (jsCount + ' JS files syntax-checked') : (jsCount + ' JS files present (syntax check skipped under CSP)'));

      // 3. Fetch HEAD & live repo tree for exact SHA-1 diffing
      job.message = 'Comparing ' + files.length + ' files against ' + cfg.repo + '@' + cfg.branch + '…';
      renderDeployStatus(job);

      const refRes = await ghFetchRetry(
        'https://api.github.com/repos/' + cfg.repo + '/git/ref/heads/' + encodeURIComponent(cfg.branch),
        { headers: ghHeaders(cfg.pat), cache: 'no-store' },
        'Branch lookup'
      );
      if (!refRes.ok) throw new Error('GitHub branch lookup failed (HTTP ' + refRes.status + ')');
      const baseCommitSha = (await refRes.json()).object.sha;

      const commitRes = await ghFetchRetry(
        'https://api.github.com/repos/' + cfg.repo + '/git/commits/' + baseCommitSha,
        { headers: ghHeaders(cfg.pat), cache: 'no-store' },
        'Base commit lookup'
      );
      if (!commitRes.ok) throw new Error('Base commit lookup failed (HTTP ' + commitRes.status + ')');
      const baseTreeSha = (await commitRes.json()).tree.sha;

      const remoteTreeMap = {};
      const trRes = await ghFetchRetry(
        'https://api.github.com/repos/' + cfg.repo + '/git/trees/' + baseTreeSha + '?recursive=1',
        { headers: ghHeaders(cfg.pat), cache: 'no-store' },
        'Repo tree diff'
      );
      if (!trRes.ok) throw new Error('Repo tree diff failed (HTTP ' + trRes.status + ')');
      const trData = await trRes.json();
      if (trData.truncated) throw new Error('Repo tree response was truncated by GitHub; aborting diff to avoid stale files.');
      for (const entry of (trData.tree || [])) {
        if (entry.type === 'blob') remoteTreeMap[entry.path] = entry.sha;
      }

      const filesToUpload = files.filter((f) => {
        const liveSha = remoteTreeMap[f.path];
        return !liveSha || liveSha !== f.gitSha;
      });
      // Detect retired root-level Keepsake app assets removed from the zip (never touch CNAME, LICENSE, README, or dotfiles/.github).
      const zipPathSet = new Set(files.map((f) => f.path));
      const filesToDelete = Object.keys(remoteTreeMap).filter((p) => {
        if (zipPathSet.has(p)) return false;
        if (p.includes('/') || p.startsWith('.')) return false;
        return /^(keepsake-|ks-|app|b2|files|video|player|media|devices|offline|amr|amr-worker|deploy|sw|version)[a-z0-9._-]*\.js$/i.test(p) || /\.woff2$/i.test(p) || /^icon-\d+.*\.png$/i.test(p);
      });
      const skippedCount = files.length - filesToUpload.length;
      if (skippedCount > 0) job.sanityChecks.push(skippedCount + ' unchanged skipped');
      if (filesToDelete.length > 0) job.sanityChecks.push(filesToDelete.length + ' retired removed');

      if (!filesToUpload.length && !filesToDelete.length) {
        job.stage = 'done';
        job.commitSha = baseCommitSha;
        job.message = 'Repo already matches v' + zipVer + ' (0 changed files)';
        job.updatedAt = Date.now();
        saveJob(job);
        renderDeployStatus(job);
        notify('Repo already up to date with v' + zipVer);
        return;
      }

      // 4. Upload ONLY changed blobs sequentially (150ms pacing + 3x retry)
      const treeItems = [];
      for (let i = 0; i < filesToUpload.length; i++) {
        const f = filesToUpload[i];
        job.message = 'Uploading ' + (i + 1) + '/' + filesToUpload.length + ': ' + f.path + '…';
        renderDeployStatus(job);
        const bRes = await ghFetchRetry(
          'https://api.github.com/repos/' + cfg.repo + '/git/blobs',
          {
            method: 'POST',
            headers: Object.assign({}, ghHeaders(cfg.pat), { 'Content-Type': 'application/json' }),
            body: JSON.stringify({ content: uint8ToBase64(f.bytes), encoding: 'base64' }),
          },
          'Upload ' + f.path
        );
        if (!bRes.ok) throw new Error('Blob upload failed for ' + f.path + ' (HTTP ' + bRes.status + ')');
        const bData = await bRes.json();
        treeItems.push({ path: f.path, mode: '100644', type: 'blob', sha: bData.sha });
        if (i + 1 < filesToUpload.length) await sleepMs(150);
      }

      for (const delPath of filesToDelete) {
        treeItems.push({ path: delPath, mode: '100644', type: 'blob', sha: null });
      }

      // 5. Create atomic tree (base_tree preserves untouched repo files)
      job.message = 'Creating atomic commit on ' + cfg.repo + '@' + cfg.branch + '…';
      renderDeployStatus(job);

      const treeRes = await ghFetchRetry(
        'https://api.github.com/repos/' + cfg.repo + '/git/trees',
        {
          method: 'POST',
          headers: Object.assign({}, ghHeaders(cfg.pat), { 'Content-Type': 'application/json' }),
          body: JSON.stringify({ base_tree: baseTreeSha, tree: treeItems }),
        },
        'Create tree'
      );
      if (!treeRes.ok) throw new Error('Git tree creation failed (HTTP ' + treeRes.status + ')');
      const treeData = await treeRes.json();

      // 6. Create single commit & update branch ref
      const newCommitRes = await ghFetchRetry(
        'https://api.github.com/repos/' + cfg.repo + '/git/commits',
        {
          method: 'POST',
          headers: Object.assign({}, ghHeaders(cfg.pat), { 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            message: 'Deploy Keepsake v' + zipVer + ' via One-Click Repo Deployer',
            tree: treeData.sha,
            parents: [baseCommitSha],
          }),
        },
        'Create commit'
      );
      if (!newCommitRes.ok) throw new Error('Commit creation failed (HTTP ' + newCommitRes.status + ')');
      const newCommitData = await newCommitRes.json();

      const patchRefRes = await ghFetchRetry(
        'https://api.github.com/repos/' + cfg.repo + '/git/refs/heads/' + encodeURIComponent(cfg.branch),
        {
          method: 'PATCH',
          headers: Object.assign({}, ghHeaders(cfg.pat), { 'Content-Type': 'application/json' }),
          body: JSON.stringify({ sha: newCommitData.sha }),
        },
        'Update branch'
      );
      if (!patchRefRes.ok) {
        const extra = (patchRefRes.status === 403 || patchRefRes.status === 422)
          ? ' (ensure PAT has repo + workflow permission if .github/workflows changed)'
          : '';
        throw new Error('Branch ref update failed (HTTP ' + patchRefRes.status + ')' + extra);
      }

      job.stage = 'done';
      job.commitSha = newCommitData.sha;
      job.message = 'Uploaded ' + filesToUpload.length + ' changed file(s) atomically to ' + cfg.repo + '@' + cfg.branch;
      job.updatedAt = Date.now();
      saveJob(job);
      renderDeployStatus(job);
      notify('Repo updated to v' + zipVer + ' in 1 commit!');
      startActionPolling();
    } catch (err) {
      job.stage = 'error';
      job.error = err.message;
      job.message = 'Deploy stopped before updating GitHub';
      job.updatedAt = Date.now();
      saveJob(job);
      renderDeployStatus(job);
      notify('Deploy failed: ' + err.message);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Test & Deploy Zip to Repo'; }
    }
  }

  function initDeployerUi() {
    const repoEl = document.getElementById('gh-repo-input');
    const brEl = document.getElementById('gh-branch-input');
    const patEl = document.getElementById('gh-pat-input');
    const deployBtn = document.getElementById('btn-gh-deploy');
    const checkBtn = document.getElementById('btn-gh-check-actions');

    try {
      if (repoEl) repoEl.value = localStorage.getItem(LS_REPO) || guessDefaultRepo();
      if (brEl) brEl.value = localStorage.getItem(LS_BRANCH) || 'main';
      if (patEl) {
        patEl.value = '';
        patEl.placeholder = readPat() ? 'Saved for this session (leave blank to keep)' : 'ghp_...';
      }
    } catch (e) {}

    const persistGhInputs = () => {
      try {
        if (repoEl && repoEl.value.trim()) localStorage.setItem(LS_REPO, repoEl.value.trim());
        if (brEl && brEl.value.trim()) localStorage.setItem(LS_BRANCH, brEl.value.trim());
        if (patEl && patEl.value.trim()) {
          writePat(patEl.value.trim());
        }
      } catch (e) {}
    };
    [repoEl, brEl, patEl].forEach((el) => {
      if (!el) return;
      el.addEventListener('input', persistGhInputs);
      el.addEventListener('change', persistGhInputs);
    });
    if (deployBtn) deployBtn.addEventListener('click', runOneClickRepoDeploy);
    if (checkBtn) checkBtn.addEventListener('click', () => pollDeployActions(true));

    const job = loadJob();
    renderDeployStatus(job);
    if (job && job.commitSha && (!job.actionRun || job.actionRun.head_sha !== job.commitSha || job.actionRun.status !== 'completed')) {
      startActionPolling();
    }
  }

  function getWorkerConfig() {
    const repoEl = document.getElementById('gh-worker-repo-input');
    const brEl = document.getElementById('gh-worker-branch-input');
    const autoEl = document.getElementById('gh-worker-auto');
    const repo = (repoEl ? repoEl.value.trim() : '') || (localStorage.getItem(LS_WORKER_REPO) || '').trim();
    const branch = (brEl ? brEl.value.trim() : '') || (localStorage.getItem(LS_WORKER_BRANCH) || 'main').trim() || 'main';
    const autoSaved = localStorage.getItem(LS_WORKER_AUTO);
    const auto = autoEl ? !!autoEl.checked : (autoSaved === null ? true : autoSaved === '1');
    const pat = readPat();
    return { repo, branch, auto, pat };
  }

  function setWorkerUi(pillText, pillTone, htmlMsg) {
    const pill = document.getElementById('worker-status-pill');
    const box = document.getElementById('worker-status-box');
    if (pill) {
      pill.textContent = pillText;
      const toneMap = { ok: 'ok', warn: 'warn', busy: 'warn', err: 'err' };
      const mapped = toneMap[pillTone] || '';
      pill.className = 'ks-deploy-pill' + (mapped ? ' ' + mapped : '');
    }
    if (box) {
      box.innerHTML = htmlMsg || '';
      box.style.display = htmlMsg ? 'block' : 'none';
    }
  }

  async function triggerVideoTranscode(fileId, opts) {
    const o = opts || {};
    const cfg = getWorkerConfig();
    if (!cfg.repo || !REPO_SLUG_RE.test(cfg.repo) || !cfg.pat) {
      if (o.interactive) notify('Enter a valid worker repo (owner/repo) and GitHub PAT first.');
      return false;
    }
    if (!o.interactive && !cfg.auto) return false;
    const mode = fileId ? 'single' : 'all';
    if (o.interactive) {
      setWorkerUi('Starting…', 'busy', 'Dispatching 360p transcode workflow to GitHub Actions…');
    }
    try {
      const url = `https://api.github.com/repos/${cfg.repo}/actions/workflows/${WORKER_WORKFLOW}/dispatches`;
      const res = await fetch(url, {
        method: 'POST',
        headers: { ...ghHeaders(cfg.pat), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ref: cfg.branch,
          inputs: { mode, file_id: fileId ? String(fileId) : '' },
        }),
      });
      if (!res.ok) {
        const txt = await res.text().catch(() => '');
        throw new Error(`GitHub Actions dispatch failed (${res.status}): ${txt.slice(0, 140)}`);
      }
      if (o.interactive) {
        setWorkerUi('Queued', 'busy', `Triggered <strong>${escapeHtml(mode === 'all' ? 'Convert all existing videos' : 'Single video')}</strong> on <code>${escapeHtml(cfg.repo)}</code>. Tap Check Status in ~10s, then refresh notes once done.`);
        notify('360p conversion job started on GitHub Actions.');
      }
      return true;
    } catch (e) {
      if (o.interactive) {
        setWorkerUi('Error', 'err', escapeHtml(e && e.message ? e.message : 'Could not trigger worker'));
        notify(e && e.message ? e.message : 'Could not trigger 360p worker');
      }
      return false;
    }
  }

  async function checkWorkerStatus(interactive) {
    const cfg = getWorkerConfig();
    if (!cfg.repo || !cfg.pat) {
      setWorkerUi(cfg.repo ? 'Need PAT' : 'Not set', '', '');
      if (interactive) notify('Enter your private worker repo and GitHub PAT first.');
      return;
    }
    try {
      const url = `https://api.github.com/repos/${cfg.repo}/actions/workflows/${WORKER_WORKFLOW}/runs?per_page=1`;
      const res = await fetch(url, { headers: ghHeaders(cfg.pat) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const run = data && Array.isArray(data.workflow_runs) ? data.workflow_runs[0] : null;
      if (!run) {
        setWorkerUi('Ready', 'ok', 'No runs yet. Tap <strong>Convert all existing videos to 360p</strong> to start.');
        return;
      }
      const st = run.status || '';
      const conc = run.conclusion || '';
      const when = run.updated_at ? new Date(run.updated_at).toLocaleString() : '';
      const link = isSafeGitHubUrl(run.html_url) ? ` <a href="${escapeHtml(run.html_url)}" target="_blank" rel="noopener noreferrer">View run</a>` : '';
      if (st !== 'completed') {
        setWorkerUi('Running', 'busy', `360p worker is <strong>${escapeHtml(st)}</strong> (${escapeHtml(when)}).${link}`);
      } else if (conc === 'success') {
        setWorkerUi('Done', 'ok', `Last 360p run succeeded (${escapeHtml(when)}).${link}`);
        if (interactive && window.KSFiles && typeof window.KSFiles.syncMetaFromB2 === 'function') {
          window.KSFiles.syncMetaFromB2().then(() => {
            if (typeof window.rerenderFromLocal === 'function') window.rerenderFromLocal();
          }).catch(() => {});
        }
      } else {
        setWorkerUi(conc || 'Failed', 'err', `Last 360p run ended with <strong>${escapeHtml(conc || 'error')}</strong> (${escapeHtml(when)}).${link}`);
      }
    } catch (e) {
      if (interactive) setWorkerUi('Error', 'err', escapeHtml(e && e.message ? e.message : 'Status check failed'));
    }
  }

  function initWorkerUi() {
    const repoEl = document.getElementById('gh-worker-repo-input');
    const brEl = document.getElementById('gh-worker-branch-input');
    const autoEl = document.getElementById('gh-worker-auto');
    const btnAll = document.getElementById('btn-gh-transcode-all');
    const btnChk = document.getElementById('btn-gh-transcode-check');
    if (!repoEl) return;
    try {
      repoEl.value = localStorage.getItem(LS_WORKER_REPO) || '';
      if (brEl) brEl.value = localStorage.getItem(LS_WORKER_BRANCH) || 'main';
      if (autoEl) {
        const s = localStorage.getItem(LS_WORKER_AUTO);
        autoEl.checked = s === null ? true : s === '1';
      }
    } catch (e) {}
    const saveW = () => {
      try {
        localStorage.setItem(LS_WORKER_REPO, repoEl.value.trim());
        if (brEl) localStorage.setItem(LS_WORKER_BRANCH, brEl.value.trim() || 'main');
        if (autoEl) localStorage.setItem(LS_WORKER_AUTO, autoEl.checked ? '1' : '0');
      } catch (e) {}
      if (repoEl.value.trim()) setWorkerUi('Ready', 'ok', '');
      else setWorkerUi('Not set', '', '');
    };
    repoEl.addEventListener('input', saveW);
    repoEl.addEventListener('change', saveW);
    if (brEl) { brEl.addEventListener('input', saveW); brEl.addEventListener('change', saveW); }
    if (autoEl) autoEl.addEventListener('change', saveW);
    if (btnAll) btnAll.addEventListener('click', () => triggerVideoTranscode('', { interactive: true }));
    if (btnChk) btnChk.addEventListener('click', () => checkWorkerStatus(true));
    if (repoEl.value.trim()) setWorkerUi('Ready', 'ok', '');
  }

  window.KSDeploy = { clearSecrets, runOneClickRepoDeploy, pollDeployActions, triggerVideoTranscode, checkWorkerStatus };
  window.runOneClickRepoDeploy = runOneClickRepoDeploy;
  window.pollDeployActions = pollDeployActions;
  const bootAllDeployUi = () => { initDeployerUi(); initWorkerUi(); };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootAllDeployUi);
  } else {
    bootAllDeployUi();
  }
})();
