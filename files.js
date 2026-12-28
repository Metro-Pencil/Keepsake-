/* Keepsake — files.js
 * Arbitrary files & nested folders stored in Backblaze B2 alongside notes.
 *
 * Storage layout in B2:
 *   files/meta/{id}.json       — metadata for a folder or file (name, parentId, type, size, parts, thumbKey, ...)
 *   files/data/{id}.{00000}    — 8 MB chunks for file contents (supports files up to 2 GB without blowing up RAM)
 *   files/thumb/{id}.jpg       — compact ~360px JPEG thumbnail for image files (fast folder browsing, HD on click)
 *
 * Local IndexedDB ("keepsake-files"):
 *   meta   — cached metadata records (instant UI render & offline browsing)
 *   blobs  — LRU-evicted local copies of downloaded files & thumbnails
 *   info   — LRU tracking metadata for blobs
 */
(function (root) {
  'use strict';

  const DB_NAME = 'keepsake-files';
  const META_STORE = 'meta';
  const BLOB_STORE = 'blobs';
  const INFO_STORE = 'info';

  const CHUNK_BYTES = 8 * 1024 * 1024;
  const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024; // 2 GB per file
  const FILE_CACHE_CAP = 180 * 1024 * 1024;      // 180 MB rolling LRU cache for downloaded files
  const THUMB_CACHE_CAP = 40 * 1024 * 1024;      // 40 MB rolling LRU cache for image thumbnails

  const META_PREFIX = 'files/meta/';
  const metaKey = (id) => META_PREFIX + id + '.json';
  const partKey = (id, idx) => 'files/data/' + id + '.' + String(idx).padStart(5, '0');
  const thumbKeyFor = (id) => 'files/thumb/' + id + '.jpg';

  const IMG_RE = /\.(jpe?g|png|webp|gif|bmp|avif|svg|ico|heic|heif)$/i;
  const VID_RE = /\.(mp4|m4v|webm|mov|mkv|ogv|3gp|avi)$/i;
  const AUD_RE = /\.(mp3|wav|m4a|aac|ogg|opus|flac|webm|awb|amr|3gpp)$/i;
  const TXT_RE = /\.(txt|md|json|csv|xml|html|css|js|ts|py|java|c|cpp|h|sh|yml|yaml|ini|log|env|sql)$/i;

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  let dbPromise = null;
  let allItems = []; // cached array of metadata objects
  let currentFolderId = null; // null = root
  let syncInFlight = null;
  let viewerActiveId = null;
  let viewerBlobUrls = [];
  let thumbBlobUrls = new Map(); // id -> blob: URL
  let uploading = false;
  let wired = false;

  /* ------------------------------------------------------------------ helpers */

  const doc = () => root.document;
  const el = (id) => doc() && doc().getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
  const say = (msg) => { if (root.toast) root.toast(msg); };

  function newId() {
    if (root.crypto && root.crypto.randomUUID) return root.crypto.randomUUID();
    const b = root.crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  function fmtSize(n) {
    if (!Number.isFinite(n) || n < 0) return '0 B';
    if (n >= 1024 * 1024 * 1024) return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
    if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return Math.round(n) + ' B';
  }

  function fmtDate(ts) {
    if (!ts) return '';
    try {
      return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
    } catch (e) { return ''; }
  }

  function fileKind(item) {
    if (!item) return 'other';
    if (item.type === 'folder') return 'folder';
    const mime = String(item.mime || '').toLowerCase();
    const name = String(item.name || '');
    if (mime.startsWith('image/') || IMG_RE.test(name)) return 'image';
    if (mime.startsWith('video/') || (VID_RE.test(name) && !mime.startsWith('audio/'))) return 'video';
    if (mime.startsWith('audio/') || AUD_RE.test(name)) return 'audio';
    if (mime.startsWith('text/') || mime === 'application/json' || TXT_RE.test(name)) return 'text';
    if (/\.(zip|rar|7z|tar|gz|bz2|xz)$/i.test(name) || /zip|compressed|archive/i.test(mime)) return 'archive';
    if (/\.pdf$/i.test(name) || mime === 'application/pdf') return 'pdf';
    return 'other';
  }

  function guessMime(name, fallback) {
    if (fallback && fallback !== 'application/octet-stream') return fallback;
    const ext = ((/\.([a-z0-9]+)$/i.exec(name || '') || [])[1] || '').toLowerCase();
    const map = {
      jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif', bmp: 'image/bmp', avif: 'image/avif', svg: 'image/svg+xml',
      mp4: 'video/mp4', m4v: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', mkv: 'video/x-matroska', ogv: 'video/ogg',
      mp3: 'audio/mpeg', wav: 'audio/wav', m4a: 'audio/mp4', aac: 'audio/aac', ogg: 'audio/ogg', opus: 'audio/opus', flac: 'audio/flac', awb: 'audio/amr-wb', amr: 'audio/amr', '3gp': 'audio/3gpp',
      pdf: 'application/pdf', zip: 'application/zip', json: 'application/json', txt: 'text/plain', md: 'text/markdown', csv: 'text/csv', html: 'text/html',
    };
    return map[ext] || fallback || 'application/octet-stream';
  }

  function kindIconSVG(kind) {
    if (kind === 'folder') return '<svg viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M3 6a2 2 0 0 1 2-2h4.6a2 2 0 0 1 1.4.6L12.4 6H19a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z"/></svg>';
    if (kind === 'image') return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.5"/><path d="m21 15-4.5-4.5L7 20"/></svg>';
    if (kind === 'video') return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="5" width="18" height="14" rx="2"/><polygon points="10,9 16,12 10,15" fill="currentColor" stroke="none"/></svg>';
    if (kind === 'audio') return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>';
    if (kind === 'archive') return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M10 4v16M10 8h4M10 12h4M10 16h4"/></svg>';
    if (kind === 'pdf') return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/></svg>';
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>';
  }

  /* ---------------------------------------------------------------- IndexedDB */

  function openDB() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve, reject) => {
      const r = root.indexedDB.open(DB_NAME, 1);
      r.onupgradeneeded = () => {
        const db = r.result;
        if (!db.objectStoreNames.contains(META_STORE)) db.createObjectStore(META_STORE, { keyPath: 'id' });
        if (!db.objectStoreNames.contains(BLOB_STORE)) db.createObjectStore(BLOB_STORE, { keyPath: 'id' });
        if (!db.objectStoreNames.contains(INFO_STORE)) db.createObjectStore(INFO_STORE, { keyPath: 'id' });
      };
      r.onsuccess = () => {
        const db = r.result;
        db.onversionchange = () => { db.close(); dbPromise = null; };
        db.onclose = () => { dbPromise = null; };
        resolve(db);
      };
      r.onerror = () => { dbPromise = null; reject(r.error); };
      r.onblocked = () => { dbPromise = null; reject(new Error('Files database blocked by another tab')); };
    });
    return dbPromise;
  }

  async function idbRun(stores, mode, fn) {
    const db = await openDB();
    const tx = db.transaction(stores, mode);
    return new Promise((resolve, reject) => {
      const out = fn(tx);
      tx.oncomplete = () => resolve(out && out.result !== undefined ? out.result : undefined);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('Aborted'));
    });
  }

  const metaGetAll = async () => (await idbRun(META_STORE, 'readonly', (tx) => tx.objectStore(META_STORE).getAll())) || [];
  const metaPut = (rec) => idbRun(META_STORE, 'readwrite', (tx) => tx.objectStore(META_STORE).put(rec));
  const metaPutMany = (recs) => idbRun(META_STORE, 'readwrite', (tx) => {
    const st = tx.objectStore(META_STORE);
    for (const r of recs) st.put(r);
  });
  const metaDeleteMany = (ids) => idbRun(META_STORE, 'readwrite', (tx) => {
    const st = tx.objectStore(META_STORE);
    for (const id of ids) st.delete(id);
  });

  async function blobCachePut(key, blob, kind) {
    const size = blob ? (blob.size || blob.byteLength || 0) : 0;
    const info = { id: key, kind: kind || 'file', size, used: Date.now() };
    try {
      await idbRun([BLOB_STORE, INFO_STORE], 'readwrite', (tx) => {
        tx.objectStore(BLOB_STORE).put({ id: key, blob });
        tx.objectStore(INFO_STORE).put(info);
      });
      evictBlobCache().catch(() => {});
    } catch (e) {
      if (e && e.name === 'QuotaExceededError') {
        await evictBlobCache(size).catch(() => {});
      }
    }
  }

  async function blobCacheGet(key) {
    try {
      const rec = await idbRun(BLOB_STORE, 'readonly', (tx) => tx.objectStore(BLOB_STORE).get(key));
      if (!rec || !rec.blob) return null;
      idbRun(INFO_STORE, 'readwrite', (tx) => {
        const st = tx.objectStore(INFO_STORE);
        const r = st.get(key);
        r.onsuccess = () => { if (r.result) st.put({ ...r.result, used: Date.now() }); };
      }).catch(() => {});
      return rec.blob;
    } catch (e) { return null; }
  }

  async function blobCacheDeleteKeys(keys) {
    if (!keys.length) return;
    try {
      await idbRun([BLOB_STORE, INFO_STORE], 'readwrite', (tx) => {
        const bs = tx.objectStore(BLOB_STORE);
        const is = tx.objectStore(INFO_STORE);
        for (const k of keys) { bs.delete(k); is.delete(k); }
      });
    } catch (e) { /* best-effort */ }
  }

  async function evictBlobCache(extraNeed) {
    const all = (await idbRun(INFO_STORE, 'readonly', (tx) => tx.objectStore(INFO_STORE).getAll())) || [];
    const trim = (items, cap) => {
      let total = items.reduce((n, i) => n + (i.size || 0), 0);
      const targetCap = Math.max(0, cap - (extraNeed || 0));
      if (total <= targetCap) return [];
      const drop = [];
      for (const it of items.sort((a, b) => a.used - b.used)) {
        if (total <= targetCap) break;
        drop.push(it.id);
        total -= (it.size || 0);
      }
      return drop;
    };
    const drop = trim(all.filter((i) => i.kind !== 'thumb'), FILE_CACHE_CAP)
      .concat(trim(all.filter((i) => i.kind === 'thumb'), THUMB_CACHE_CAP));
    if (drop.length) await blobCacheDeleteKeys(drop);
  }

  /* ------------------------------------------------------------ thumbnails */

  async function makeImageThumbBlob(fileOrBlob) {
    try {
      const bitmap = await root.createImageBitmap(fileOrBlob);
      const scale = Math.min(1, 360 / Math.max(bitmap.width, bitmap.height));
      const canvas = doc().createElement('canvas');
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      if (bitmap.close) bitmap.close();
      return await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.65));
    } catch (e) {
      return null;
    }
  }

  /* ------------------------------------------------------------------ B2 sync */

  function b2Ready() {
    return !!(root.KSB2 && root.KSB2.config && root.KSB2.config.configured());
  }

  async function loadLocal() {
    allItems = await metaGetAll();
    render();
  }

  async function syncFromServer() {
    if (!b2Ready() || !root.navigator.onLine) return;
    if (syncInFlight) return syncInFlight;
    syncInFlight = (async () => {
      const B = root.KSB2;
      const objs = await B.listAll(META_PREFIX);
      const existingById = new Map(allItems.map((it) => [it.id, it]));
      const serverIds = new Set();
      const todo = [];
      for (const o of objs) {
        const m = /^files\/meta\/([0-9a-f-]{36})\.json$/i.exec(o.key);
        if (!m) continue;
        const id = m[1];
        serverIds.add(id);
        const stamp = (o.etag || '') + '|' + (o.size || 0) + '|' + (o.modified || 0);
        const hit = existingById.get(id);
        if (!hit || hit._stamp !== stamp) todo.push({ id, key: o.key, stamp });
      }
      // Fetch changed/new metadata records in parallel (up to 6 at a time)
      const fetched = [];
      let idx = 0;
      const workers = Array.from({ length: Math.min(6, todo.length) }, async () => {
        while (idx < todo.length) {
          const t = todo[idx++];
          try {
            const bytes = await B.getBytesOrNull(t.key);
            if (!bytes) continue;
            const rec = JSON.parse(dec.decode(bytes));
            rec._stamp = t.stamp;
            fetched.push(rec);
          } catch (e) { /* skip unreadable record */ }
        }
      });
      await Promise.all(workers);
      if (fetched.length) await metaPutMany(fetched);

      // Remove items deleted on another device
      const removedIds = allItems.filter((it) => !it._localOnly && !serverIds.has(it.id)).map((it) => it.id);
      if (removedIds.length) {
        await metaDeleteMany(removedIds);
        const cacheKeys = [];
        for (const id of removedIds) { cacheKeys.push('file:' + id, 'thumb:' + id); }
        await blobCacheDeleteKeys(cacheKeys);
      }

      allItems = await metaGetAll();
      // If current folder was deleted, return to root
      if (currentFolderId && !allItems.some((it) => it.id === currentFolderId && it.type === 'folder')) {
        currentFolderId = null;
      }
      render();
    })().catch((e) => {
      if (!e || !e.isNetworkError) console.warn('KSFiles sync error:', e);
    }).finally(() => { syncInFlight = null; });
    return syncInFlight;
  }

  async function saveMetaToB2(rec) {
    const B = root.KSB2;
    const clean = { ...rec };
    delete clean._stamp;
    delete clean._localOnly;
    const bytes = enc.encode(JSON.stringify(clean));
    await B.putBytes(metaKey(rec.id), bytes, await B.sha256Hex(bytes));
    await B.verifyStored(metaKey(rec.id), bytes.length);
    await metaPut(clean);
    const i = allItems.findIndex((x) => x.id === clean.id);
    if (i >= 0) allItems[i] = clean; else allItems.push(clean);
    return clean;
  }

  /* ---------------------------------------------------------- upload progress */

  function setUploadBar(visible, label, frac) {
    const bar = el('files-upload-bar');
    if (!bar) return;
    bar.classList.toggle('hidden', !visible);
    if (!visible) return;
    const lbl = el('files-upload-label');
    const fill = el('files-upload-fill');
    if (lbl) lbl.textContent = label || '';
    if (fill) fill.style.width = Math.max(0, Math.min(100, Math.round((frac || 0) * 100))) + '%';
  }

  /* --------------------------------------------------- folder & file creation */

  async function ensureFolder(name, parentId) {
    const cleanName = String(name || '').trim();
    if (!cleanName) throw new Error('Folder name cannot be empty');
    const existing = allItems.find((it) => it.type === 'folder' && (it.parentId || null) === (parentId || null) && it.name === cleanName);
    if (existing) return existing;
    const now = Date.now();
    const rec = {
      id: newId(),
      type: 'folder',
      name: cleanName,
      parentId: parentId || null,
      createdAt: now,
      updatedAt: now,
    };
    return await saveMetaToB2(rec);
  }

  async function uploadSingleFile(file, parentId, onProgress) {
    const B = root.KSB2;
    if (file.size > MAX_FILE_BYTES) {
      throw new Error(`${file.name} is over the 2 GB per-file limit (${fmtSize(file.size)}).`);
    }
    const id = newId();
    const mime = guessMime(file.name, file.type);
    const kind = fileKind({ type: 'file', name: file.name, mime });
    const parts = [];
    const totalBytes = Math.max(1, file.size);
    const partCount = Math.max(1, Math.ceil(file.size / CHUNK_BYTES));

    // Upload file in 8 MB chunks so even huge ZIPs or videos stream cleanly without RAM spikes
    for (let p = 0; p < partCount; p++) {
      const start = p * CHUNK_BYTES;
      const end = Math.min(file.size, start + CHUNK_BYTES);
      const slice = file.slice(start, end);
      const buf = await slice.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const sha = await B.sha256Hex(bytes);
      const key = partKey(id, p);
      await B.putBytes(key, bytes, sha, (loaded) => {
        if (onProgress) onProgress((start + loaded) / totalBytes);
      });
      await B.verifyStored(key, bytes.length);
      parts.push({ key, n: bytes.length, h: sha });
    }

    // For image files, generate and upload a tiny ~360px thumbnail so folder browsing never loads HD images
    let thumbKey = null;
    if (kind === 'image' && !/\.svg$/i.test(file.name)) {
      const thBlob = await makeImageThumbBlob(file);
      if (thBlob && thBlob.size > 0) {
        const thBytes = new Uint8Array(await thBlob.arrayBuffer());
        const thSha = await B.sha256Hex(thBytes);
        thumbKey = thumbKeyFor(id);
        await B.putBytes(thumbKey, thBytes, thSha);
        await blobCachePut('thumb:' + id, thBlob, 'thumb');
      }
    }

    const now = Date.now();
    const rec = {
      id,
      type: 'file',
      name: file.name,
      parentId: parentId || null,
      mime,
      size: file.size,
      parts,
      ...(thumbKey ? { thumbKey } : {}),
      createdAt: now,
      updatedAt: now,
    };
    await saveMetaToB2(rec);
    // Keep small newly uploaded files (< 15 MB) warm in local LRU cache for instant playback
    if (file.size <= 15 * 1024 * 1024) {
      await blobCachePut('file:' + id, file, 'file');
    }
    return rec;
  }

  async function handleUploadFiles(fileList, preserveFolders) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    if (!b2Ready()) { say('Configure Backblaze B2 in Settings first.'); return; }
    if (!root.navigator.onLine) { say('You\u2019re offline \u2014 connect to upload files.'); return; }
    if (uploading) { say('An upload is already in progress.'); return; }

    uploading = true;
    let uploaded = 0;
    let failed = 0;
    let lastErr = '';
    const folderCache = new Map(); // "parentId/seg" -> folderId

    try {
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        let targetParent = currentFolderId;

        if (preserveFolders && f.webkitRelativePath) {
          const segs = f.webkitRelativePath.split('/').filter(Boolean);
          segs.pop(); // remove filename
          for (const seg of segs) {
            const cacheKey = (targetParent || '') + '/' + seg;
            if (folderCache.has(cacheKey)) {
              targetParent = folderCache.get(cacheKey);
            } else {
              setUploadBar(true, `Creating folder "${seg}"\u2026`, i / files.length);
              const folder = await ensureFolder(seg, targetParent);
              targetParent = folder.id;
              folderCache.set(cacheKey, targetParent);
            }
          }
        }

        const label = `Uploading ${i + 1} of ${files.length} \u00b7 ${f.name}`;
        setUploadBar(true, label, i / files.length);
        try {
          await uploadSingleFile(f, targetParent, (partFrac) => {
            setUploadBar(true, `${label} (${Math.round(partFrac * 100)}%)`, (i + partFrac) / files.length);
          });
          uploaded++;
          render();
        } catch (e) {
          failed++;
          lastErr = (e && e.message) || 'Upload failed';
        }
      }
      render();
      if (failed === 0) {
        say(uploaded === 1 ? 'File uploaded' : `${uploaded} files uploaded`);
      } else if (uploaded > 0) {
        say(`Uploaded ${uploaded}, failed ${failed}: ${lastErr}`);
      } else {
        say(`Upload failed: ${lastErr}`);
      }
    } finally {
      uploading = false;
      setUploadBar(false);
    }
  }

  /* --------------------------------------------------- download & local cache */

  async function fetchFileBlob(item, onProgress) {
    const cacheKey = 'file:' + item.id;
    const cached = await blobCacheGet(cacheKey);
    if (cached && (!item.size || cached.size === item.size)) return cached;

    if (!b2Ready() || !root.navigator.onLine) {
      throw new Error('This file isn\u2019t cached on this device \u2014 connect to load it.');
    }
    const B = root.KSB2;
    const parts = Array.isArray(item.parts) ? item.parts : [];
    const blobs = [];
    let loadedTotal = 0;
    const total = Math.max(1, item.size || parts.reduce((n, p) => n + (p.n || 0), 0));

    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      const bytes = await B.getBytesOrNull(p.key);
      if (!bytes) throw new Error('File data is missing from Backblaze.');
      if (p.n && bytes.length !== p.n) throw new Error('File chunk came back the wrong size.');
      if (p.h && (await B.sha256Hex(bytes)) !== p.h) throw new Error('File chunk failed integrity check.');
      blobs.push(new root.Blob([bytes]));
      loadedTotal += bytes.length;
      if (onProgress) onProgress(Math.min(1, loadedTotal / total));
    }

    const fullBlob = new root.Blob(blobs, { type: item.mime || guessMime(item.name) });
    if (fullBlob.size <= FILE_CACHE_CAP) {
      await blobCachePut(cacheKey, fullBlob, 'file');
    }
    return fullBlob;
  }

  async function fetchThumbUrl(item) {
    if (thumbBlobUrls.has(item.id)) return thumbBlobUrls.get(item.id);
    const cacheKey = 'thumb:' + item.id;
    let blob = await blobCacheGet(cacheKey);
    if (!blob && item.thumbKey && b2Ready() && root.navigator.onLine) {
      try {
        const bytes = await root.KSB2.getBytesOrNull(item.thumbKey);
        if (bytes) {
          blob = new root.Blob([bytes], { type: 'image/jpeg' });
          await blobCachePut(cacheKey, blob, 'thumb');
        }
      } catch (e) { /* ignore */ }
    }
    if (!blob) return null;
    const url = root.URL.createObjectURL(blob);
    thumbBlobUrls.set(item.id, url);
    return url;
  }

  function triggerDownloadBlob(blob, filename) {
    const url = root.URL.createObjectURL(blob);
    const a = doc().createElement('a');
    a.href = url;
    a.download = filename || 'download';
    doc().body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => root.URL.revokeObjectURL(url), 60000);
  }

  /* -------------------------------------------------------- rename & delete */

  function collectSubtree(rootId) {
    const result = [];
    const stack = [rootId];
    const seen = new Set();
    while (stack.length) {
      const id = stack.pop();
      if (seen.has(id)) continue;
      seen.add(id);
      const item = allItems.find((it) => it.id === id);
      if (item) result.push(item);
      for (const child of allItems) {
        if (child.parentId === id) stack.push(child.id);
      }
    }
    return result;
  }

  async function deleteItem(item) {
    if (!b2Ready() || !root.navigator.onLine) {
      say('Connect to the internet to delete files.');
      return;
    }
    const itemsToDelete = item.type === 'folder' ? collectSubtree(item.id) : [item];
    const extraCount = itemsToDelete.length - 1;
    const title = item.type === 'folder' ? `Delete folder "${item.name}"?` : `Delete "${item.name}"?`;
    const msg = item.type === 'folder' && extraCount > 0
      ? `This will permanently delete this folder and all ${extraCount} item${extraCount === 1 ? '' : 's'} inside it.`
      : 'This permanently removes it from Backblaze and cannot be undone.';

    const doDelete = async () => {
      const B = root.KSB2;
      setUploadBar(true, `Deleting "${item.name}"\u2026`, 0.2);
      try {
        for (let i = 0; i < itemsToDelete.length; i++) {
          const target = itemsToDelete[i];
          setUploadBar(true, `Deleting ${i + 1} of ${itemsToDelete.length}\u2026`, (i + 1) / itemsToDelete.length);
          if (target.type === 'file') {
            for (const p of (target.parts || [])) {
              await B.deleteObject(p.key).catch(() => {});
            }
            if (target.thumbKey) await B.deleteObject(target.thumbKey).catch(() => {});
          }
          await B.deleteObject(metaKey(target.id)).catch(() => {});
        }
        const delIds = itemsToDelete.map((x) => x.id);
        await metaDeleteMany(delIds);
        const cacheKeys = [];
        for (const id of delIds) {
          cacheKeys.push('file:' + id, 'thumb:' + id);
          const u = thumbBlobUrls.get(id);
          if (u) { root.URL.revokeObjectURL(u); thumbBlobUrls.delete(id); }
        }
        await blobCacheDeleteKeys(cacheKeys);
        const delSet = new Set(delIds);
        allItems = allItems.filter((x) => !delSet.has(x.id));
        if (viewerActiveId && delSet.has(viewerActiveId)) closeViewer();
        render();
        say('Deleted');
      } catch (e) {
        say('Delete failed: ' + ((e && e.message) || 'Unknown error'));
      } finally {
        setUploadBar(false);
      }
    };

    if (root.openConfirm) root.openConfirm(title, msg, doDelete, 'Delete');
    else if (root.confirm(title + '\n' + msg)) doDelete();
  }

  async function renameItem(item) {
    if (!b2Ready() || !root.navigator.onLine) { say('Connect to rename.'); return; }
    const next = root.prompt(`Rename ${item.type === 'folder' ? 'folder' : 'file'}:`, item.name);
    if (next == null) return;
    const clean = next.trim();
    if (!clean || clean === item.name) return;
    try {
      await saveMetaToB2({ ...item, name: clean, updatedAt: Date.now() });
      render();
      say('Renamed');
    } catch (e) {
      say('Couldn\u2019t rename: ' + ((e && e.message) || 'Error'));
    }
  }

  /* ------------------------------------------------------------ inline viewer */

  function clearViewerUrls() {
    for (const u of viewerBlobUrls) root.URL.revokeObjectURL(u);
    viewerBlobUrls = [];
  }

  function closeViewer() {
    viewerActiveId = null;
    const body = el('file-viewer-body');
    if (body) {
      body.querySelectorAll('video, audio').forEach((m) => { try { m.pause(); m.removeAttribute('src'); m.load(); } catch (e) {} });
      body.innerHTML = '';
    }
    clearViewerUrls();
    if (root.hide) root.hide('overlay-file-viewer');
    else { const ov = el('overlay-file-viewer'); if (ov) ov.classList.add('hidden'); }
  }

  async function openFileViewer(item) {
    const myId = item.id;
    viewerActiveId = myId;
    clearViewerUrls();
    const kind = fileKind(item);
    const titleEl = el('file-viewer-title');
    const metaEl = el('file-viewer-meta');
    const bodyEl = el('file-viewer-body');
    const dlBtn = el('btn-file-viewer-download');
    const renameBtn = el('btn-file-viewer-rename');
    const delBtn = el('btn-file-viewer-delete');

    if (titleEl) titleEl.textContent = item.name;
    if (metaEl) metaEl.textContent = [fmtSize(item.size), item.mime || '', fmtDate(item.createdAt)].filter(Boolean).join(' \u00b7 ');

    let loadedBlob = null;
    if (dlBtn) {
      dlBtn.onclick = async () => {
        try {
          dlBtn.disabled = true;
          const b = loadedBlob || await fetchFileBlob(item);
          loadedBlob = b;
          triggerDownloadBlob(b, item.name);
        } catch (e) {
          say((e && e.message) || 'Download failed');
        } finally {
          dlBtn.disabled = false;
        }
      };
    }
    if (renameBtn) renameBtn.onclick = () => renameItem(item);
    if (delBtn) delBtn.onclick = () => deleteItem(item);

    if (root.show) root.show('overlay-file-viewer');
    else { const ov = el('overlay-file-viewer'); if (ov) ov.classList.remove('hidden'); }

    if (kind === 'image') {
      const thumbUrl = await fetchThumbUrl(item);
      if (viewerActiveId !== myId) return;
      bodyEl.innerHTML = `
        <div class="fv-img-wrap">
          <img class="fv-img" id="fv-img" alt="${esc(item.name)}" ${thumbUrl ? `src="${thumbUrl}"` : ''}>
          <div class="fv-hd-badge" id="fv-hd-badge"><span class="fv-spin"></span><span>Loading HD photo\u2026</span></div>
        </div>`;
      try {
        const blob = await fetchFileBlob(item);
        if (viewerActiveId !== myId) return;
        loadedBlob = blob;
        const hdUrl = root.URL.createObjectURL(blob);
        viewerBlobUrls.push(hdUrl);
        const img = el('fv-img');
        if (img) img.src = hdUrl;
        const badge = el('fv-hd-badge');
        if (badge) badge.classList.add('hidden');
      } catch (e) {
        if (viewerActiveId !== myId) return;
        const badge = el('fv-hd-badge');
        if (badge) badge.classList.add('hidden');
        if (!thumbUrl) bodyEl.innerHTML = `<p class="fv-error">${esc((e && e.message) || 'Could not load image.')}</p>`;
        else say('Showing preview \u2014 connect to load HD photo.');
      }
      return;
    }

    if (kind === 'video') {
      bodyEl.innerHTML = `<div class="fv-loading"><span class="fv-spin"></span><span id="fv-load-txt">Loading video\u2026 0%</span></div>`;
      try {
        const blob = await fetchFileBlob(item, (frac) => {
          const t = el('fv-load-txt');
          if (t && viewerActiveId === myId) t.textContent = `Loading video\u2026 ${Math.round(frac * 100)}%`;
        });
        if (viewerActiveId !== myId) return;
        loadedBlob = blob;
        const vUrl = root.URL.createObjectURL(blob);
        viewerBlobUrls.push(vUrl);
        bodyEl.innerHTML = `<video class="fv-video" controls playsinline autoplay src="${vUrl}"></video>`;
      } catch (e) {
        if (viewerActiveId !== myId) return;
        bodyEl.innerHTML = `<p class="fv-error">${esc((e && e.message) || 'Could not load video.')}</p>`;
      }
      return;
    }

    if (kind === 'audio') {
      bodyEl.innerHTML = `<div class="fv-loading"><span class="fv-spin"></span><span id="fv-load-txt">Loading audio\u2026 0%</span></div>`;
      try {
        let blob = await fetchFileBlob(item, (frac) => {
          const t = el('fv-load-txt');
          if (t && viewerActiveId === myId) t.textContent = `Loading audio\u2026 ${Math.round(frac * 100)}%`;
        });
        if (viewerActiveId !== myId) return;
        loadedBlob = blob;
        // Support .awb/.amr call recordings via KSAmr
        if (/\.(awb|amr|3gp|3gpp)$/i.test(item.name) && root.KSAmr) {
          const t = el('fv-load-txt');
          if (t) t.textContent = 'Converting AMR audio for playback\u2026';
          try {
            const conv = await root.KSAmr.convertAmrToMp3(await blob.arrayBuffer());
            if (conv && conv.blob) blob = conv.blob;
          } catch (e) { /* fall back to raw blob */ }
        }
        if (viewerActiveId !== myId) return;
        const aUrl = root.URL.createObjectURL(blob);
        viewerBlobUrls.push(aUrl);
        bodyEl.innerHTML = `
          <div class="fv-audio-wrap">
            <div class="fv-audio-icon">${kindIconSVG('audio')}</div>
            <audio class="fv-audio" controls autoplay src="${aUrl}"></audio>
          </div>`;
      } catch (e) {
        if (viewerActiveId !== myId) return;
        bodyEl.innerHTML = `<p class="fv-error">${esc((e && e.message) || 'Could not load audio.')}</p>`;
      }
      return;
    }

    if (kind === 'text' && item.size <= 512 * 1024) {
      bodyEl.innerHTML = `<div class="fv-loading"><span class="fv-spin"></span><span>Loading preview\u2026</span></div>`;
      try {
        const blob = await fetchFileBlob(item);
        if (viewerActiveId !== myId) return;
        loadedBlob = blob;
        const txt = await blob.text();
        bodyEl.innerHTML = `<pre class="fv-text">${esc(txt)}</pre>`;
      } catch (e) {
        if (viewerActiveId !== myId) return;
        bodyEl.innerHTML = `<div class="fv-generic"><div class="fv-generic-icon">${kindIconSVG(kind)}</div><p>${esc(item.name)}</p></div>`;
      }
      return;
    }

    bodyEl.innerHTML = `
      <div class="fv-generic">
        <div class="fv-generic-icon">${kindIconSVG(kind)}</div>
        <p class="fv-generic-name">${esc(item.name)}</p>
        <p class="fv-generic-sub">${esc(fmtSize(item.size))}${item.mime ? ' \u00b7 ' + esc(item.mime) : ''}</p>
      </div>`;
  }

  /* --------------------------------------------------------------- rendering */

  function breadcrumbPath() {
    const chain = [];
    let cur = currentFolderId;
    const seen = new Set();
    while (cur && !seen.has(cur)) {
      seen.add(cur);
      const f = allItems.find((it) => it.id === cur && it.type === 'folder');
      if (!f) break;
      chain.unshift(f);
      cur = f.parentId || null;
    }
    return chain;
  }

  function folderChildCounts(folderId) {
    let folders = 0;
    let files = 0;
    for (const it of allItems) {
      if ((it.parentId || null) === folderId) {
        if (it.type === 'folder') folders++;
        else files++;
      }
    }
    return { folders, files };
  }

  function render() {
    const panel = el('panel-files');
    if (!panel) return;
    const crumbsEl = el('files-breadcrumbs');
    const listEl = el('files-grid');
    if (!crumbsEl || !listEl) return;

    const chain = breadcrumbPath();
    let crumbHTML = `<button type="button" class="files-crumb${!chain.length ? ' is-current' : ''}" data-folder="">Files</button>`;
    for (let i = 0; i < chain.length; i++) {
      const f = chain[i];
      const isLast = i === chain.length - 1;
      crumbHTML += `<span class="files-crumb-sep" aria-hidden="true">/</span>`;
      crumbHTML += `<button type="button" class="files-crumb${isLast ? ' is-current' : ''}" data-folder="${esc(f.id)}">${esc(f.name)}</button>`;
    }
    crumbsEl.innerHTML = crumbHTML;

    const children = allItems.filter((it) => (it.parentId || null) === (currentFolderId || null));
    children.sort((a, b) => {
      if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
      return String(a.name || '').localeCompare(String(b.name || ''), undefined, { sensitivity: 'base', numeric: true });
    });

    if (!children.length) {
      listEl.innerHTML = `
        <div class="empty files-empty">
          <strong>${currentFolderId ? 'This folder is empty' : 'No files or folders yet'}</strong>
          <p>Upload any file (ZIPs, PDFs, videos, audio, photos) or select a whole folder to keep its structure.</p>
        </div>`;
      return;
    }

    listEl.innerHTML = children.map((it) => {
      const kind = fileKind(it);
      let sub = '';
      if (it.type === 'folder') {
        const c = folderChildCounts(it.id);
        const parts = [];
        if (c.folders) parts.push(`${c.folders} folder${c.folders === 1 ? '' : 's'}`);
        if (c.files) parts.push(`${c.files} file${c.files === 1 ? '' : 's'}`);
        sub = parts.length ? parts.join(' \u00b7 ') : 'Empty folder';
      } else {
        sub = `${fmtSize(it.size)} \u00b7 ${fmtDate(it.createdAt)}`;
      }
      const cachedThumb = kind === 'image' ? thumbBlobUrls.get(it.id) : null;
      const thumbSlot = kind === 'image' && it.thumbKey
        ? `<div class="file-card-thumb" data-thumb-id="${esc(it.id)}">${cachedThumb ? `<img src="${cachedThumb}" alt="">` : kindIconSVG(kind)}</div>`
        : `<div class="file-card-icon is-${kind}">${kindIconSVG(kind)}</div>`;

      return `
        <article class="file-card is-${kind}" data-id="${esc(it.id)}">
          <div class="file-card-open" data-action="open" data-id="${esc(it.id)}" role="button" tabindex="0">
            ${thumbSlot}
            <div class="file-card-info">
              <div class="file-card-name" title="${esc(it.name)}">${esc(it.name)}</div>
              <div class="file-card-sub">${esc(sub)}</div>
            </div>
          </div>
          <div class="file-card-actions">
            <button type="button" class="icon-btn" data-action="rename" data-id="${esc(it.id)}" title="Rename" aria-label="Rename">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" width="16" height="16"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
            </button>
            <button type="button" class="icon-btn" data-action="delete" data-id="${esc(it.id)}" title="Delete" aria-label="Delete">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" width="16" height="16"><path d="M4 7h16M9 7V5a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2m1 0-.8 12.2a2 2 0 0 1-2 1.8H8.8a2 2 0 0 1-2-1.8L6 7"/></svg>
            </button>
          </div>
        </article>`;
    }).join('');

    // Lazily hydrate visible image thumbnails (tiny ~15 KB files, never HD)
    listEl.querySelectorAll('.file-card-thumb[data-thumb-id]').forEach((slot) => {
      const id = slot.getAttribute('data-thumb-id');
      if (slot.querySelector('img')) return;
      const it = allItems.find((x) => x.id === id);
      if (!it || !it.thumbKey) return;
      fetchThumbUrl(it).then((url) => {
        if (url && slot.isConnected) slot.innerHTML = `<img src="${url}" alt="">`;
      }).catch(() => {});
    });
  }

  /* ------------------------------------------------------------------- wiring */

  function wire() {
    if (wired) return;
    wired = true;

    const pickFiles = el('files-pick-files');
    const pickFolder = el('files-pick-folder');
    const btnFiles = el('btn-files-upload');
    const btnFolder = el('btn-files-upload-folder');
    const btnNewFolder = el('btn-files-new-folder');
    const btnRefresh = el('btn-files-refresh');
    const crumbs = el('files-breadcrumbs');
    const grid = el('files-grid');
    const btnViewerClose = el('btn-file-viewer-close');

    if (btnFiles && pickFiles) btnFiles.addEventListener('click', () => pickFiles.click());
    if (btnFolder && pickFolder) btnFolder.addEventListener('click', () => pickFolder.click());
    if (pickFiles) {
      pickFiles.addEventListener('change', () => {
        const list = pickFiles.files;
        handleUploadFiles(list, false).finally(() => { pickFiles.value = ''; });
      });
    }
    if (pickFolder) {
      pickFolder.addEventListener('change', () => {
        const list = pickFolder.files;
        handleUploadFiles(list, true).finally(() => { pickFolder.value = ''; });
      });
    }
    if (btnNewFolder) {
      btnNewFolder.addEventListener('click', async () => {
        if (!b2Ready()) { say('Configure Backblaze B2 in Settings first.'); return; }
        if (!root.navigator.onLine) { say('Connect to create a folder.'); return; }
        const name = root.prompt('New folder name:');
        if (!name || !name.trim()) return;
        try {
          await ensureFolder(name.trim(), currentFolderId);
          render();
          say('Folder created');
        } catch (e) {
          say((e && e.message) || 'Could not create folder');
        }
      });
    }
    if (btnRefresh) {
      btnRefresh.addEventListener('click', () => {
        syncFromServer().then(() => say('Files refreshed'));
      });
    }
    if (crumbs) {
      crumbs.addEventListener('click', (e) => {
        const btn = e.target.closest('.files-crumb');
        if (!btn) return;
        currentFolderId = btn.getAttribute('data-folder') || null;
        render();
      });
    }
    if (grid) {
      const handleAction = (target) => {
        const actEl = target.closest('[data-action]');
        if (!actEl) return;
        const action = actEl.getAttribute('data-action');
        const id = actEl.getAttribute('data-id');
        const item = allItems.find((x) => x.id === id);
        if (!item) return;
        if (action === 'open') {
          if (item.type === 'folder') { currentFolderId = item.id; render(); }
          else openFileViewer(item);
        } else if (action === 'rename') {
          renameItem(item);
        } else if (action === 'delete') {
          deleteItem(item);
        }
      };
      grid.addEventListener('click', (e) => handleAction(e.target));
      grid.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          const openEl = e.target.closest('.file-card-open');
          if (openEl) { e.preventDefault(); handleAction(openEl); }
        }
      });
    }
    if (btnViewerClose) btnViewerClose.addEventListener('click', closeViewer);
  }

  async function onShow() {
    wire();
    await loadLocal();
    syncFromServer();
  }

  root.KSFiles = {
    onShow,
    syncFromServer,
    closeViewer,
    _test: { fileKind, guessMime, fmtSize },
  };
})(typeof window !== 'undefined' ? window : globalThis);
