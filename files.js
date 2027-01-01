/* Keepsake — In-Note Files & Folders module (files.js)
 *
 * Stores arbitrary files (ZIP, PDF, APK, video, audio, images, documents, etc.)
 * and nested folders INSIDE individual notes via <ks-file data-id="..."> inline
 * attachment cards — right alongside photos, audio, and videos.
 *
 * Storage layout on Backblaze B2:
 *   files/meta/{id}.json        Metadata for each file or folder (scoped by noteId,
 *                               with parentId for nested subfolders inside a note)
 *   files/data/{id}.{00000}     Raw file chunks (8 MB each, up to 2 GB/file)
 *   files/thumb/{id}.jpg        Compact ~360px JPEG thumbnail for images
 *
 * Local caching:
 *   - Inside Android APK: uses KSNative.fsPut/fsGet (unlimited getFilesDir() storage;
 *     only auto-evicts oldest synced items when free device storage drops below 500 MB)
 *   - In Web Browser: uses IndexedDB LRU cache (180 MB files / 40 MB thumbnails)
 */
(function (root) {
  'use strict';

  const DB_NAME = 'keepsake-files';
  const META_STORE = 'meta';
  const BLOB_STORE = 'blobs';
  const INFO_STORE = 'info';

  const CHUNK_BYTES = 8 * 1024 * 1024;
  const VIDEO_CHUNK_BYTES = 2 * 1024 * 1024; // 2 MB chunks for instant progressive video playback
  const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024;
  const FILE_CACHE_CAP = 180 * 1024 * 1024;
  const THUMB_CACHE_CAP = 40 * 1024 * 1024;

  const META_PREFIX = 'files/meta/';
  const DATA_PREFIX = 'files/data/';
  const THUMB_PREFIX = 'files/thumb/';
  const FILE_ID_RE = /^[a-f0-9]{16,32}$/;

  let dbPromise = null;
  let itemsById = new Map();
  let wired = false;
  let busyUpload = false;
  let activeUploadCtrl = null;
  const PART_CONCURRENCY = 8; // 8 parallel chunk uploads -> overcomes high-latency TCP/preflight overhead
  const FILE_CONCURRENCY = 3; // up to 3 files simultaneously in multi-file/folder batches
  const DOWNLOAD_CONCURRENCY = 4; // parallel 8 MB chunk downloads for fast video/file playback

  function isAbortErr(e) {
    return !!(e && (e.isAbort || e.name === 'AbortError'));
  }

  function cancelUpload() {
    if (activeUploadCtrl && !activeUploadCtrl.signal.aborted) {
      activeUploadCtrl.abort();
      return true;
    }
    return false;
  }
  let lockedEnvelopes = new Map(); // id -> { id, v: 2, enc: 'note', noteId, iv, ct, _syncStamp }
  let viewerBlobUrl = null;
  let viewerPosterUrl = '';
  let viewerCurrentFile = null;
  let viewerAbortCtrl = null;
  let viewerStreamRevoke = null;
  let browserRootFolderId = null;
  let browserCurrentFolderId = null;
  let browserNoteId = null;
  let onDeleteFromNoteCb = null;
  let onInsertIntoNoteCb = null;
  let onCreatePlaceholderCb = null;
  let getCurrentNoteIdCb = null;

  const doc = () => root.document;
  const el = (id) => doc().getElementById(id);
  const b2Ready = () => !!(root.KSB2 && root.KSB2.config && typeof root.KSB2.config.configured === 'function' && root.KSB2.config.configured());
  const isNative = () => !!(root.KSNative && root.KSNative.isNative);
  const say = (msg) => {
    try { if (typeof root.toast === 'function') root.toast(msg); } catch (e) {}
  };

  function newId() {
    if (root.crypto && root.crypto.randomUUID) return root.crypto.randomUUID().replace(/-/g, '');
    const a = new Uint8Array(16);
    root.crypto.getRandomValues(a);
    return Array.from(a, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10 * 1024 ? 1 : 0) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(n < 10 * 1024 * 1024 ? 1 : 0) + ' MB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function escapeHtml(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function guessMime(name, provided) {
    if (provided && provided !== 'application/octet-stream') return provided;
    const ext = (String(name || '').split('.').pop() || '').toLowerCase();
    const map = {
      jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif', bmp: 'image/bmp', svg: 'image/svg+xml',
      mp4: 'video/mp4', m4v: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm', mkv: 'video/x-matroska', '3gp': 'video/3gpp',
      mp3: 'audio/mpeg', m4a: 'audio/mp4', wav: 'audio/wav', ogg: 'audio/ogg', oga: 'audio/ogg', opus: 'audio/opus', aac: 'audio/aac', flac: 'audio/flac', amr: 'audio/amr', awb: 'audio/amr-wb',
      pdf: 'application/pdf', zip: 'application/zip', apk: 'application/vnd.android.package-archive',
      txt: 'text/plain', md: 'text/plain', json: 'application/json', csv: 'text/csv', log: 'text/plain', xml: 'text/xml', html: 'text/html', js: 'text/javascript', css: 'text/css',
    };
    return map[ext] || provided || 'application/octet-stream';
  }

  function kindOf(mime, name) {
    const m = String(mime || '').toLowerCase();
    const n = String(name || '').toLowerCase();
    if (m.startsWith('image/') || /\.(jpe?g|png|webp|gif|bmp|svg)$/.test(n)) return 'image';
    if (m.startsWith('video/') || /\.(mp4|m4v|mov|webm|mkv|avi|3gp)$/.test(n)) return 'video';
    if (m.startsWith('audio/') || /\.(mp3|m4a|wav|ogg|oga|opus|aac|flac|amr|awb)$/.test(n)) return 'audio';
    if (m === 'application/pdf' || /\.pdf$/.test(n)) return 'pdf';
    if (m.includes('zip') || m.includes('tar') || m.includes('gzip') || m.includes('7z') || /\.(zip|rar|7z|tar|gz)$/.test(n)) return 'archive';
    if (m.includes('android.package') || /\.apk$/.test(n)) return 'apk';
    if (m.startsWith('text/') || /\.(txt|md|json|csv|log|xml|html|js|css|py|java)$/.test(n)) return 'text';
    return 'file';
  }

  function iconSvg(kind) {
    switch (kind) {
      case 'folder':
        return '<svg viewBox="0 0 24 24" fill="#E6B85C" stroke="#9B6E16" stroke-width="1.4" stroke-linejoin="round"><path d="M3 6a2 2 0 0 1 2-2h4.2l2 2H19a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z"/></svg>';
      case 'image':
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9" r="1.5"/><path d="M21 15l-5-5-4 4-3-3-6 6"/></svg>';
      case 'video':
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="6" width="13" height="12" rx="2"/><path d="M16 10.5l5-3v9l-5-3z"/></svg>';
      case 'audio':
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>';
      case 'archive':
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M12 4v16M9 7h3m0 3h3m-6 3h3"/></svg>';
      case 'pdf':
      case 'text':
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/></svg>';
      case 'apk':
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M5 10h14v8a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-8z"/><path d="M7 10a5 5 0 0 1 10 0M8 4l1.5 2M16 4l-1.5 2"/></svg>';
      default:
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>';
    }
  }

  /* ------------------------------------------------------------ IndexedDB */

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
      r.onblocked = () => { dbPromise = null; reject(new Error('Files database blocked')); };
    });
    return dbPromise;
  }

  async function idbRun(stores, mode, fn) {
    const exec = (db) => new Promise((resolve, reject) => {
      const tx = db.transaction(stores, mode);
      const out = fn(tx);
      tx.oncomplete = () => resolve(out && out.result !== undefined ? out.result : undefined);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('Aborted'));
    });
    try {
      return await exec(await openDB());
    } catch (e) {
      if (e && e.name === 'InvalidStateError') {
        dbPromise = null;
        return await exec(await openDB());
      }
      throw e;
    }
  }

  function closeDB() {
    if (dbPromise) {
      dbPromise.then((db) => { try { db.close(); } catch (e) {} }).catch(() => {});
      dbPromise = null;
    }
  }

  async function nativeFsDelete(store, key) {
    if (!isNative()) return;
    const fn = typeof root.KSNative.fsDelete === 'function'
      ? root.KSNative.fsDelete
      : (typeof root.KSNative.fsDel === 'function' ? root.KSNative.fsDel : null);
    if (fn) await fn.call(root.KSNative, store, key).catch(() => {});
  }

  async function clearNativeCache() {
    if (!isNative()) return;
    try {
      if (typeof root.KSNative.fsClear === 'function') {
        await root.KSNative.fsClear('files');
      } else {
        const allInfo = (await idbRun(INFO_STORE, 'readonly', (tx) => tx.objectStore(INFO_STORE).getAll())) || [];
        for (const it of allInfo) {
          if (it && it.id) await nativeFsDelete('files', it.id);
        }
      }
    } catch (e) {}
  }

  async function purgeLockedEnvelopes() {
    const ids = Array.from(lockedEnvelopes.keys());
    for (const [id, rec] of itemsById.entries()) {
      if (rec && rec._encMode === 'note') {
        itemsById.delete(id);
        if (!ids.includes(id)) ids.push(id);
      }
    }
    lockedEnvelopes.clear();
    if (ids.length) {
      await metaDeleteMany(ids).catch(() => {});
      const cacheKeys = [];
      for (const id of ids) cacheKeys.push('file:' + id, 'thumb:' + id);
      await blobCacheDeleteKeys(cacheKeys).catch(() => {});
    }
  }

  async function clearCache(opts) {
    const o = opts || {};
    try {
      await clearNativeCache();
      await idbRun([BLOB_STORE, INFO_STORE], 'readwrite', (tx) => {
        tx.objectStore(BLOB_STORE).clear();
        tx.objectStore(INFO_STORE).clear();
      });
      if (o.includeMeta) {
        itemsById.clear();
        lockedEnvelopes.clear();
        await idbRun(META_STORE, 'readwrite', (tx) => {
          tx.objectStore(META_STORE).clear();
        });
      }
    } catch (e) {}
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
    if (isNative()) {
      try {
        await root.KSNative.fsPut('files', key, blob);
        await idbRun(INFO_STORE, 'readwrite', (tx) => { tx.objectStore(INFO_STORE).put(info); });
        evictBlobCache().catch(() => {});
      } catch (e) { /* best-effort */ }
      return;
    }
    try {
      await idbRun([BLOB_STORE, INFO_STORE], 'readwrite', (tx) => {
        tx.objectStore(BLOB_STORE).put({ id: key, blob });
        tx.objectStore(INFO_STORE).put(info);
      });
      evictBlobCache().catch(() => {});
    } catch (e) {
      if (e && (e.name === 'QuotaExceededError' || e.code === 22)) {
        await evictBlobCache(size).catch(() => {});
        try {
          await idbRun([BLOB_STORE, INFO_STORE], 'readwrite', (tx) => {
            tx.objectStore(BLOB_STORE).put({ id: key, blob });
            tx.objectStore(INFO_STORE).put(info);
          });
        } catch (_) {}
      }
    }
  }

  async function blobCacheGet(key) {
    try {
      let blob = null;
      if (isNative()) {
        blob = await root.KSNative.fsGet('files', key).catch(() => null);
      }
      if (!blob) {
        const rec = await idbRun(BLOB_STORE, 'readonly', (tx) => tx.objectStore(BLOB_STORE).get(key));
        if (!rec || !rec.blob) return null;
        blob = rec.blob;
      }
      idbRun(INFO_STORE, 'readwrite', (tx) => {
        const st = tx.objectStore(INFO_STORE);
        const r = st.get(key);
        r.onsuccess = () => { if (r.result) st.put({ ...r.result, used: Date.now() }); };
      }).catch(() => {});
      return blob;
    } catch (e) { return null; }
  }

  async function blobCacheDeleteKeys(keys) {
    if (!keys.length) return;
    if (isNative()) {
      await Promise.all(keys.map((k) => nativeFsDelete('files', k)));
    }
    try {
      await idbRun([BLOB_STORE, INFO_STORE], 'readwrite', (tx) => {
        const bs = tx.objectStore(BLOB_STORE);
        const is = tx.objectStore(INFO_STORE);
        for (const k of keys) { bs.delete(k); is.delete(k); }
      });
    } catch (e) { /* best-effort */ }
  }

  async function evictBlobCache(extraNeed) {
    if (isNative()) {
      const stats = await root.KSNative.fsStats().catch(() => null);
      if (!stats || stats.freeBytes > 500 * 1024 * 1024) return;
      const allN = (await idbRun(INFO_STORE, 'readonly', (tx) => tx.objectStore(INFO_STORE).getAll())) || [];
      allN.sort((a, b) => a.used - b.used);
      const dropN = [];
      let freed = 0;
      const targetFree = 500 * 1024 * 1024 - stats.freeBytes;
      for (const it of allN) {
        dropN.push(it.id);
        freed += (it.size || 0);
        if (freed >= targetFree) break;
      }
      if (dropN.length) await blobCacheDeleteKeys(dropN);
      return;
    }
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
      canvas.getContext('2d').drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      if (typeof bitmap.close === 'function') bitmap.close();
      return await new Promise((resolve) => canvas.toBlob((b) => resolve(b || null), 'image/jpeg', 0.65));
    } catch (e) {
      return null;
    }
  }

  function makeVideoThumbBlob(fileOrBlob) {
    return new Promise((resolve) => {
      let settled = false;
      let url = '';
      let v = null;
      let timer = 0;
      let seekTimer = 0;
      const done = (blob) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearTimeout(seekTimer);
        if (v) {
          v.onerror = v.onloadedmetadata = v.onloadeddata = v.onseeked = null;
          v.removeAttribute('src');
          try { v.load(); } catch (e) {}
        }
        if (url) { try { URL.revokeObjectURL(url); } catch (e) {} }
        resolve(blob || null);
      };
      try {
        url = URL.createObjectURL(fileOrBlob);
        v = doc().createElement('video');
        v.muted = true;
        v.playsInline = true;
        v.preload = 'auto';
        timer = setTimeout(() => done(null), 15000);
        v.onerror = () => done(null);
        const captureNow = () => {
          if (settled) return;
          try {
            const w = v.videoWidth;
            const h = v.videoHeight;
            if (!w || !h) { done(null); return; }
            const scale = Math.min(1, 360 / Math.max(w, h));
            const canvas = doc().createElement('canvas');
            canvas.width = Math.max(1, Math.round(w * scale));
            canvas.height = Math.max(1, Math.round(h * scale));
            canvas.getContext('2d').drawImage(v, 0, 0, canvas.width, canvas.height);
            canvas.toBlob((b) => done(b || null), 'image/jpeg', 0.68);
          } catch (e) {
            done(null);
          }
        };
        const waitFrame = () => {
          if (settled) return;
          const afterReady = () => {
            if (settled) return;
            if (typeof v.requestVideoFrameCallback === 'function') {
              try { v.requestVideoFrameCallback(captureNow); } catch (e) { requestAnimationFrame(captureNow); }
            } else if (typeof root.requestAnimationFrame === 'function') {
              root.requestAnimationFrame(captureNow);
            } else {
              captureNow();
            }
          };
          if (v.readyState >= 2) afterReady();
          else v.onloadeddata = () => { v.onloadeddata = null; afterReady(); };
        };
        v.onloadedmetadata = () => {
          const dur = Number.isFinite(v.duration) ? v.duration : 0;
          seekTimer = setTimeout(captureNow, 3000);
          v.onseeked = waitFrame;
          try {
            v.currentTime = dur > 0.2 ? Math.min(1, dur * 0.1) : 0.01;
          } catch (e) {
            waitFrame();
          }
        };
        v.src = url;
      } catch (e) {
        done(null);
      }
    });
  }

  function paintVideoThumbOnTiles(fileId, blob) {
    if (!fileId || !blob) return;
    const sel = `.ks-fg-tile[data-file-id="${CSS.escape(fileId)}"]`;
    doc().querySelectorAll(sel).forEach((tile) => {
      let img = tile.querySelector('img');
      if (!img) {
        img = doc().createElement('img');
        img.alt = tile.getAttribute('title') || '';
        tile.prepend(img);
      }
      const u = URL.createObjectURL(blob);
      const rev = () => { try { URL.revokeObjectURL(u); } catch (_) {} };
      img.onload = () => { rev(); tile.classList.remove('is-loading', 'is-no-thumb', 'is-error'); };
      img.onerror = rev;
      img.src = u;
    });
  }

  async function captureAndSaveVideoThumb(rec, videoEl) {
    if (!rec || !videoEl || rec.thumbKey || rec._ksThumbCapturing) return;
    const w = videoEl.videoWidth;
    const h = videoEl.videoHeight;
    if (!w || !h) return;
    rec._ksThumbCapturing = true;
    try {
      const scale = Math.min(1, 360 / Math.max(w, h));
      const canvas = doc().createElement('canvas');
      canvas.width = Math.max(1, Math.round(w * scale));
      canvas.height = Math.max(1, Math.round(h * scale));
      canvas.getContext('2d').drawImage(videoEl, 0, 0, canvas.width, canvas.height);
      const thBlob = await new Promise((resolve) => canvas.toBlob((b) => resolve(b || null), 'image/jpeg', 0.68));
      if (!thBlob || !thBlob.size) return;
      const isLockedRec = rec._encMode === 'note';
      if (!isLockedRec) await blobCachePut('thumb:' + rec.id, thBlob, 'thumb');
      paintVideoThumbOnTiles(rec.id, thBlob);
      if (b2Ready() && root.navigator.onLine) {
        const B = root.KSB2;
        const ctx = await getCryptoContext(rec.noteId, isLockedRec);
        const thPlain = new Uint8Array(await thBlob.arrayBuffer());
        const encTh = await B.crypto.encryptBytes(thPlain, ctx.key);
        const thSha = await B.sha256Hex(encTh.bytes);
        const tKey = thumbKeyFor(rec.id);
        await B.putBytes(tKey, encTh.bytes, thSha);
        rec.thumbKey = tKey;
        rec.thumbIv = encTh.iv;
        rec.updatedAt = Date.now();
        await saveMetaToB2(rec);
      }
    } catch (e) {
      // Best-effort background thumbnail backfill
    } finally {
      delete rec._ksThumbCapturing;
    }
  }

  /* ------------------------------------------------------------ B2 I/O */

  const metaKey = (id) => META_PREFIX + id + '.json';
  const partKey = (id, idx) => DATA_PREFIX + id + '.' + String(idx).padStart(5, '0');
  const thumbKeyFor = (id) => THUMB_PREFIX + id + '.jpg';

  function isNoteLockedNow(noteId) {
    if (noteId && typeof root.isNoteLockedById === 'function') {
      const byId = root.isNoteLockedById(noteId);
      if (typeof byId === 'boolean') return byId;
    }
    return typeof root.isCurrentNoteLocked === 'function' && !!root.isCurrentNoteLocked();
  }

  async function resolveNoteCryptoKey(noteId, create) {
    if (!noteId || !root.KSMedia || typeof root.KSMedia.noteKey !== 'function') return null;
    const nk = await root.KSMedia.noteKey(noteId, !!create);
    if (!nk) return null;
    if (typeof nk === 'object' && nk.key) return nk.key;
    const b64 = (typeof nk === 'object' && typeof nk.keyB64 === 'string') ? nk.keyB64 : (typeof nk === 'string' ? nk : '');
    if (!b64 || !root.KSB2 || !root.KSB2.crypto) return null;
    return root.KSB2.crypto.importRawKeyB64(b64);
  }

  async function getCryptoContext(noteId, wantNoteKey) {
    const B = root.KSB2;
    if (!B || !B.crypto) throw new Error('Encryption engine unavailable.');
    if (wantNoteKey && noteId && root.KSMedia && typeof root.KSMedia.noteKey === 'function') {
      const key = await resolveNoteCryptoKey(noteId, true);
      if (!key) throw new Error('Could not initialize note encryption key.');
      return { mode: 'note', key, noteId };
    }
    return { mode: 'bucket', key: null, noteId: noteId || null };
  }

  async function getDecryptKeyForRec(rec) {
    const B = root.KSB2;
    if (!B || !B.crypto) return null;
    if (rec && rec._encMode === 'note') {
      if (!rec.noteId || !root.KSMedia || typeof root.KSMedia.noteKey !== 'function') {
        throw new Error('Unlock this note first to decrypt its files.');
      }
      const key = await resolveNoteCryptoKey(rec.noteId, false);
      if (!key) throw new Error('Unlock this note first to decrypt its files.');
      return key;
    }
    return null; // bucket key
  }

  async function decodeMetaRecord(raw, idHint) {
    if (!raw || typeof raw !== 'object') return null;
    const B = root.KSB2;
    const rid = raw.id || idHint || '';
    if (raw.v === 2 && raw.enc === 'note' && raw.iv && raw.ct) {
      const env = { id: rid, v: 2, enc: 'note', noteId: raw.noteId || '', iv: raw.iv, ct: raw.ct, _syncStamp: raw._syncStamp || '' };
      if (rid) lockedEnvelopes.set(rid, env);
      if (env.noteId && B && B.crypto && root.KSMedia && typeof root.KSMedia.noteKey === 'function') {
        const key = await resolveNoteCryptoKey(env.noteId, false).catch(() => null);
        if (key) {
          try {
            const decRec = await B.crypto.decryptJson({ _ksEnc: 1, iv: env.iv, ct: env.ct }, key);
            if (decRec && decRec.id) {
              decRec._encMode = 'note';
              decRec._syncStamp = env._syncStamp;
              return { rec: decRec, storeObj: env };
            }
          } catch (e) {}
        }
      }
      return { rec: null, storeObj: env };
    }
    if (raw.v === 2 && raw.enc === 'bucket' && raw.iv && raw.ct) {
      if (!B || !B.crypto) return null;
      try {
        const decRec = await B.crypto.decryptJson({ _ksEnc: 1, iv: raw.iv, ct: raw.ct }, null);
        if (decRec && decRec.id) {
          decRec._encMode = 'bucket';
          decRec._syncStamp = raw._syncStamp || '';
          return { rec: decRec, storeObj: { id: decRec.id, v: 2, enc: 'bucket', iv: raw.iv, ct: raw.ct, _syncStamp: raw._syncStamp || '' } };
        }
      } catch (e) {}
      return null;
    }
    // Legacy pre-v1.20.0 unencrypted record (100% backwards-compatible)
    if (raw.id) return { rec: raw, storeObj: raw };
    return null;
  }

  async function unlockNoteFiles(noteId) {
    if (!noteId || !root.KSB2 || !root.KSB2.crypto || !root.KSMedia || typeof root.KSMedia.noteKey !== 'function') return 0;
    const key = await resolveNoteCryptoKey(noteId, false).catch(() => null);
    if (!key) return 0;
    let unlocked = 0;
    for (const env of lockedEnvelopes.values()) {
      if (!env || env.noteId !== noteId) continue;
      if (itemsById.has(env.id)) continue;
      try {
        const decRec = await root.KSB2.crypto.decryptJson({ _ksEnc: 1, iv: env.iv, ct: env.ct }, key);
        if (decRec && decRec.id) {
          decRec._encMode = 'note';
          decRec._syncStamp = env._syncStamp || '';
          itemsById.set(decRec.id, decRec);
          unlocked++;
        }
      } catch (e) {}
    }
    if (unlocked > 0) {
      const body = el('editor-body');
      if (body && body.querySelector('ks-file')) {
        hydrateInNote(body, noteId);
        if (typeof root.updateSizeMeter === 'function') root.updateSizeMeter();
      }
    }
    return unlocked;
  }

  async function loadLocalMeta() {
    const list = await metaGetAll();
    itemsById = new Map();
    lockedEnvelopes = new Map();
    for (const raw of list) {
      const decoded = await decodeMetaRecord(raw, raw && raw.id);
      if (decoded && decoded.rec && decoded.rec.id) {
        itemsById.set(decoded.rec.id, decoded.rec);
      }
    }
    return list;
  }

  const LS_PENDING_DELETES = 'ks_files_pending_deletes_v1';
  function getPendingDeletes() {
    try { return new Set(JSON.parse(root.localStorage.getItem(LS_PENDING_DELETES) || '[]')); } catch (e) { return new Set(); }
  }
  function savePendingDeletes(set) {
    try {
      const arr = Array.from(set);
      if (arr.length) root.localStorage.setItem(LS_PENDING_DELETES, JSON.stringify(arr));
      else root.localStorage.removeItem(LS_PENDING_DELETES);
    } catch (e) {}
  }

  async function flushPendingDeletes() {
    if (!b2Ready() || !root.navigator.onLine) return;
    const pending = getPendingDeletes();
    if (!pending.size) return;
    const B = root.KSB2;
    const done = [];
    const delOk = async (key) => {
      try { await B.deleteObject(key); return true; }
      catch (e) { return !!(e && (e.status === 404 || e.code === 'NoSuchKey')); }
    };
    for (const id of pending) {
      try {
        let allOk = true;
        if (!(await delOk(metaKey(id)))) allOk = false;
        if (!(await delOk(thumbKeyFor(id)))) allOk = false;
        let parts = null;
        try { parts = await B.listAll(DATA_PREFIX + id + '.'); } catch (e) { allOk = false; }
        for (const p of (parts || [])) {
          if (!(await delOk(p.key))) allOk = false;
        }
        if (allOk) done.push(id);
      } catch (e) {}
    }
    if (done.length) {
      for (const id of done) pending.delete(id);
      savePendingDeletes(pending);
    }
  }

  async function syncMetaFromB2() {
    if (!b2Ready() || !root.navigator.onLine) return false;
    try {
      await flushPendingDeletes();
      const B = root.KSB2;
      // Push any offline-created local metadata records before pruning stale IDs (FIL-011).
      for (const rec of itemsById.values()) {
        if (rec && rec._pendingUpload) {
          try {
            delete rec._pendingUpload;
            await saveMetaToB2(rec);
          } catch (e) {
            rec._pendingUpload = true;
          }
        }
      }
      const listed = await B.listAll(META_PREFIX);
      const remoteIds = new Set();
      const toFetch = [];
      for (const obj of listed || []) {
        const m = /^files\/meta\/([a-f0-9]+)\.json$/.exec(obj.key || '');
        if (!m) continue;
        remoteIds.add(m[1]);
        const existing = itemsById.get(m[1]) || lockedEnvelopes.get(m[1]);
        const stamp = (obj.etag || '') + '|' + (obj.size || 0) + '|' + (obj.modified || 0);
        if (!existing || existing._syncStamp !== stamp) {
          toFetch.push({ id: m[1], key: obj.key, stamp });
        }
      }
      const toStore = [];
      let changed = false;
      const CONC = 6;
      let cursor = 0;
      await Promise.all(Array.from({ length: Math.min(CONC, toFetch.length) }, async () => {
        while (cursor < toFetch.length) {
          const job = toFetch[cursor++];
          const gotText = await B.getText(job.key).catch(() => null);
          if (!gotText) continue;
          try {
            const raw = JSON.parse(gotText);
            if (raw && typeof raw === 'object') {
              raw._syncStamp = job.stamp;
              if (!raw.id) raw.id = job.id;
              const decoded = await decodeMetaRecord(raw, job.id);
              if (decoded) {
                if (decoded.storeObj) toStore.push(decoded.storeObj);
                if (decoded.rec && decoded.rec.id) {
                  itemsById.set(decoded.rec.id, decoded.rec);
                  changed = true;
                }
              }
            }
          } catch (e) {}
        }
      }));
      if (toStore.length) {
        await metaPutMany(toStore);
      }
      const staleIds = [];
      for (const [id, rec] of itemsById.entries()) {
        if (!remoteIds.has(id) && !(rec && rec._pendingUpload)) staleIds.push(id);
      }
      for (const id of lockedEnvelopes.keys()) {
        const rec = itemsById.get(id);
        if (!remoteIds.has(id) && !(rec && rec._pendingUpload) && !staleIds.includes(id)) staleIds.push(id);
      }
      if (staleIds.length) {
        for (const id of staleIds) {
          itemsById.delete(id);
          lockedEnvelopes.delete(id);
        }
        await metaDeleteMany(staleIds).catch(() => {});
        changed = true;
      }
      if (changed) {
        const body = el('editor-body');
        if (body && body.querySelector('ks-file')) {
          const nid = typeof getCurrentNoteIdCb === 'function' ? getCurrentNoteIdCb() : null;
          hydrateInNote(body, nid);
          if (typeof root.updateSizeMeter === 'function') root.updateSizeMeter();
        }
        if (browserCurrentFolderId && el('overlay-folder-browser') && !el('overlay-folder-browser').classList.contains('hidden')) {
          renderFolderBrowser();
        }
      }
      return true;
    } catch (e) {
      return false;
    }
  }

  async function saveMetaToB2(rec) {
    const useNoteEnc = rec._encMode === 'note' || (!rec._encMode && isNoteLockedNow(rec.noteId) && !!rec.noteId);
    const ctx = await getCryptoContext(rec.noteId, useNoteEnc);
    if (useNoteEnc && ctx.mode !== 'note') {
      throw new Error('Refusing to store locked-note file metadata without note encryption.');
    }
    rec._encMode = ctx.mode;
    const onlineNow = b2Ready() && root.navigator.onLine;
    if (!onlineNow) rec._pendingUpload = true;
    itemsById.set(rec.id, rec);

    const cleanRec = { ...rec };
    delete cleanRec._syncStamp;
    delete cleanRec._encMode;
    delete cleanRec._pendingUpload;

    const encPayload = await root.KSB2.crypto.encryptJson(cleanRec, ctx.key);
    const envelope = {
      id: rec.id,
      v: 2,
      enc: ctx.mode,
      ...(ctx.mode === 'note' ? { noteId: rec.noteId } : {}),
      ...(rec._pendingUpload ? { _pendingUpload: true } : {}),
      iv: encPayload.iv,
      ct: encPayload.ct,
    };
    if (ctx.mode === 'note') lockedEnvelopes.set(rec.id, envelope);
    await metaPut(envelope);

    if (onlineNow) {
      const bytes = new TextEncoder().encode(JSON.stringify(envelope));
      const sha = await root.KSB2.sha256Hex(bytes);
      await root.KSB2.putBytes(metaKey(rec.id), bytes, sha);
      delete rec._pendingUpload;
    }
  }

  async function createFolderRec(name, parentId, noteId) {
    const clean = String(name || 'Folder').trim() || 'Folder';
    const now = Date.now();
    const rec = {
      id: newId(),
      type: 'folder',
      name: clean,
      parentId: parentId || null,
      noteId: noteId || null,
      createdAt: now,
      updatedAt: now,
      _encMode: (isNoteLockedNow(noteId) && noteId) ? 'note' : 'bucket',
    };
    await saveMetaToB2(rec);
    return rec;
  }

  async function ensureSubfolder(name, parentId, noteId) {
    const clean = String(name || '').trim();
    if (!clean) return parentId;
    for (const r of itemsById.values()) {
      if (r.type === 'folder' && r.parentId === (parentId || null) && r.noteId === (noteId || null) && r.name === clean) {
        return r.id;
      }
    }
    const created = await createFolderRec(clean, parentId, noteId);
    return created.id;
  }

  function findExistingFile(name, size, parentId, noteId, lastModified) {
    const pid = parentId || null;
    const nid = noteId || null;
    const targetSize = Number(size || 0);
    const targetLm = Number(lastModified || 0);
    for (const r of itemsById.values()) {
      if (
        r &&
        r.type === 'file' &&
        (r.parentId || null) === pid &&
        (r.noteId || null) === nid &&
        r.name === name &&
        Number(r.size || 0) === targetSize &&
        (!targetLm || !r.lastModified || Number(r.lastModified) === targetLm) &&
        Array.isArray(r.parts) &&
        r.parts.length > 0
      ) {
        return r;
      }
    }
    return null;
  }

  function buildChildrenMap() {
    const byParent = new Map();
    for (const r of itemsById.values()) {
      const pid = r.parentId || null;
      let arr = byParent.get(pid);
      if (!arr) { arr = []; byParent.set(pid, arr); }
      arr.push(r);
    }
    return byParent;
  }

  function folderStats(folderId) {
    let files = 0;
    let folders = 0;
    let bytes = 0;
    const byParent = buildChildrenMap();
    const visited = new Set();
    const walk = (fid) => {
      if (visited.has(fid)) return;
      visited.add(fid);
      const kids = byParent.get(fid);
      if (!kids) return;
      for (const r of kids) {
        if (r.type === 'folder') {
          if (visited.has(r.id)) continue;
          folders++;
          walk(r.id);
        } else {
          files++;
          bytes += (r.size || 0);
        }
      }
    };
    walk(folderId);
    return { files, folders, totalItems: files + folders, bytes };
  }

  function collectSubtree(id) {
    const out = [];
    const start = itemsById.get(id);
    if (!start) return out;
    const visited = new Set([start.id]);
    out.push(start);
    if (start.type === 'folder') {
      const walk = (fid) => {
        for (const r of itemsById.values()) {
          if (r.parentId !== fid || visited.has(r.id)) continue;
          visited.add(r.id);
          out.push(r);
          if (r.type === 'folder') walk(r.id);
        }
      };
      walk(id);
    }
    return out;
  }

  async function deleteTree(id) {
    const tree = collectSubtree(id);
    if (!tree.length) return;
    const cacheKeys = [];
    for (const r of tree) {
      if (r.type === 'file') {
        cacheKeys.push('file:' + r.id, 'thumb:' + r.id);
      }
    }
    const failedRemoteIds = [];
    if (b2Ready() && root.navigator.onLine) {
      const B = root.KSB2;
      const delOk = async (key) => {
        try { await B.deleteObject(key); return true; }
        catch (e) { return !!(e && (e.status === 404 || e.code === 'NoSuchKey')); }
      };
      for (const r of tree) {
        let allOk = true;
        if (r.type === 'file') {
          if (Array.isArray(r.parts)) {
            for (const p of r.parts) {
              if (!(await delOk(p.key))) allOk = false;
            }
          }
          if (r.preview && Array.isArray(r.preview.parts)) {
            for (const pp of r.preview.parts) {
              if (pp && pp.key && !(await delOk(pp.key))) allOk = false;
            }
          }
          if (r.thumbKey && !(await delOk(r.thumbKey))) allOk = false;
        }
        if (!(await delOk(metaKey(r.id)))) allOk = false;
        if (!allOk) failedRemoteIds.push(r.id);
      }
    }
    const ids = tree.map((r) => r.id);
    if (!b2Ready() || !root.navigator.onLine || failedRemoteIds.length) {
      const pending = getPendingDeletes();
      const toQueue = (!b2Ready() || !root.navigator.onLine) ? ids : failedRemoteIds;
      for (const rid of toQueue) pending.add(rid);
      savePendingDeletes(pending);
    }
    await metaDeleteMany(ids);
    for (const rid of ids) {
      itemsById.delete(rid);
      lockedEnvelopes.delete(rid);
    }
    await blobCacheDeleteKeys(cacheKeys);
  }

  async function renameItem(id, newName) {
    const rec = itemsById.get(id);
    if (!rec) return null;
    const clean = String(newName || '').trim();
    if (!clean) return rec;
    rec.name = clean;
    rec.updatedAt = Date.now();
    await saveMetaToB2(rec);
    return rec;
  }

  /* ------------------------------------------------------------ uploads */

  function setProgressUI(label, pct, show) {
    let displayLabel = label || 'Uploading…';
    if (show && root.KeepAwake && typeof root.KeepAwake.isActive === 'function' && root.KeepAwake.isActive() && !displayLabel.includes('Screen')) {
      displayLabel += ' · Screen on';
    }
    const act = el('editor-activity');
    const actLabel = el('editor-activity-label');
    const actFill = el('editor-activity-fill');
    const actCancel = el('editor-activity-cancel');
    if (act && actLabel) {
      if (show) {
        act.classList.add('show');
        actLabel.textContent = displayLabel;
        if (actFill) actFill.style.width = Math.max(0, Math.min(100, Math.round(pct * 100))) + '%';
        if (actCancel) actCancel.hidden = !busyUpload;
      } else if (!el('files-folder-upload-bar') || el('files-folder-upload-bar').classList.contains('hidden')) {
        act.classList.remove('show');
        if (actFill) actFill.style.width = '0%';
        if (actCancel) actCancel.hidden = true;
      }
    }
    const bar = el('files-folder-upload-bar');
    const lbl = el('files-folder-upload-label');
    const fill = el('files-folder-upload-fill');
    if (bar && lbl && fill) {
      bar.classList.toggle('hidden', !show);
      if (show) {
        lbl.textContent = displayLabel;
        fill.style.width = Math.max(0, Math.min(100, Math.round(pct * 100))) + '%';
      }
    }
  }

  function fmtSpeed(bytesPerSec) {
    if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '';
    const mbps = (bytesPerSec * 8) / 1000000;
    const mbpsLabel = mbps >= 10 ? `${mbps.toFixed(0)} Mbps` : `${mbps.toFixed(1)} Mbps`;
    return `${fmtBytes(bytesPerSec)}/s (${mbpsLabel})`;
  }

  function fmtEta(remBytes, bytesPerSec) {
    if (!Number.isFinite(remBytes) || remBytes <= 0 || !Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '';
    const sec = Math.round(remBytes / bytesPerSec);
    if (sec < 2) return '~1s left';
    if (sec < 60) return `~${sec}s left`;
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    if (m < 60) return s ? `~${m}m ${s}s left` : `~${m}m left`;
    const h = Math.floor(m / 60);
    const remM = m % 60;
    return remM ? `~${h}h ${remM}m left` : `~${h}h left`;
  }

  function pickUploadChunkBytes(kind, fileSize) {
    if (kind !== 'video') return CHUNK_BYTES;
    if (fileSize > 500 * 1024 * 1024) return 8 * 1024 * 1024;
    if (fileSize > 100 * 1024 * 1024) return 4 * 1024 * 1024;
    return VIDEO_CHUNK_BYTES;
  }

  async function uploadOneFile(file, parentId, noteId, onProgress, opts) {
    const o = opts || {};
    const signal = o.signal || null;
    if (signal && signal.aborted) { const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError'; throw e; }
    if (file.size > MAX_FILE_BYTES) {
      throw new Error(file.name + ' is larger than 2 GB.');
    }
    const B = root.KSB2;
    let noteLocked = isNoteLockedNow() && !!noteId;
    if (noteId && typeof o.locked === 'boolean') {
      noteLocked = o.locked;
    } else if (noteId && typeof root.getCachedMeta === 'function') {
      try {
        const cm = await root.getCachedMeta(noteId);
        if (cm && cm.meta && cm.meta.lockType) noteLocked = cm.meta.lockType !== 'none';
      } catch (_) {}
    }
    const ctx = await getCryptoContext(noteId, noteLocked);
    const id = newId();
    const mime = guessMime(file.name, file.type);
    const kind = kindOf(mime, file.name);
    const totalBytes = Math.max(1, file.size);
    const chunkBytes = pickUploadChunkBytes(kind, file.size);
    const partCount = Math.max(1, Math.ceil(file.size / chunkBytes));
    const parts = new Array(partCount);
    const partLoaded = new Float64Array(partCount);
    const uploadedKeys = [];
    const rawWorkers = o.partConcurrency || PART_CONCURRENCY;
    // Cap workers by chunk size to keep RAM bounded while saturating high-latency links.
    const memCap = chunkBytes <= 2 * 1024 * 1024 ? 8 : 6;
    const maxWorkers = Math.max(1, Math.min(rawWorkers, memCap, partCount));

    const startedAt = Date.now();
    let lastEmitAt = 0;
    const emitProgress = (force) => {
      if (!onProgress) return;
      const now = Date.now();
      if (!force && now - lastEmitAt < 120) return;
      lastEmitAt = now;
      let sum = 0;
      for (let i = 0; i < partCount; i++) sum += partLoaded[i];
      const elapsedSec = Math.max(0.15, (now - startedAt) / 1000);
      const liveBps = (root.KSUploadTelemetry && typeof root.KSUploadTelemetry.currentBps === 'function')
        ? root.KSUploadTelemetry.currentBps()
        : 0;
      onProgress(Math.min(1, sum / totalBytes), liveBps > 0 ? liveBps : (sum / elapsedSec), sum);
    };

    let nextPart = 0;
    let firstErr = null;
    try {
      const worker = async () => {
        while (!firstErr) {
          if (signal && signal.aborted) {
            const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError';
            firstErr = e;
            return;
          }
          const p = nextPart++;
          if (p >= partCount) return;
          const start = p * chunkBytes;
          const end = Math.min(file.size, start + chunkBytes);
          const slice = await file.slice(start, end);
          const buf = await slice.arrayBuffer();
          if (signal && signal.aborted) {
            const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError';
            firstErr = e;
            return;
          }
          const plainBytes = new Uint8Array(buf);
          const encChunk = await B.crypto.encryptBytes(plainBytes, ctx.key);
          const bytes = encChunk.bytes;
          const sha = await B.sha256Hex(bytes);
          const key = partKey(id, p);
          // Every chunk is AES-256-GCM encrypted client-side before leaving the device.
          await B.putBytes(key, bytes, sha, (loaded) => {
            partLoaded[p] = Math.min(plainBytes.length, loaded);
            emitProgress(false);
          }, { signal });
          partLoaded[p] = plainBytes.length;
          uploadedKeys.push(key);
          parts[p] = { key, n: bytes.length, plainN: plainBytes.length, h: sha, iv: encChunk.iv };
          emitProgress(true);
        }
      };

      await Promise.all(Array.from({ length: maxWorkers }, () => worker().catch((e) => {
        if (!firstErr) firstErr = e;
      })));
      if (firstErr) throw firstErr;
      if (signal && signal.aborted) { const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError'; throw e; }

      let thumbKey = null;
      let thumbIv = null;
      if ((kind === 'image' && !/\.svg$/i.test(file.name)) || kind === 'video') {
        const thSrc = file._isNativePicked ? await file.loadBlob() : file;
        const thBlob = kind === 'video' ? await makeVideoThumbBlob(thSrc) : await makeImageThumbBlob(thSrc);
        if (thBlob && thBlob.size > 0 && !(signal && signal.aborted)) {
          const thPlain = new Uint8Array(await thBlob.arrayBuffer());
          const encTh = await B.crypto.encryptBytes(thPlain, ctx.key);
          const thSha = await B.sha256Hex(encTh.bytes);
          thumbKey = thumbKeyFor(id);
          thumbIv = encTh.iv;
          await B.putBytes(thumbKey, encTh.bytes, thSha, null, { signal });
          uploadedKeys.push(thumbKey);
          if (ctx.mode !== 'note') await blobCachePut('thumb:' + id, thBlob, 'thumb');
        }
      }
      if (signal && signal.aborted) { const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError'; throw e; }

      const now = Date.now();
      const rec = {
        id,
        type: 'file',
        name: file.name,
        parentId: parentId || null,
        noteId: noteId || null,
        mime,
        size: file.size,
        parts,
        ...(thumbKey ? { thumbKey, thumbIv } : {}),
        createdAt: now,
        updatedAt: now,
        lastModified: Number.isFinite(file.lastModified) ? file.lastModified : now,
        _encMode: ctx.mode,
      };
      await saveMetaToB2(rec);

      if (ctx.mode !== 'note' && file.size <= 20 * 1024 * 1024) {
        const cacheSrc = file._isNativePicked ? await file.loadBlob() : file;
        await blobCachePut('file:' + id, cacheSrc, 'file');
      }
      if (kind === 'video' && ctx.mode !== 'note' && root.KSDeploy && typeof root.KSDeploy.triggerVideoTranscode === 'function') {
        root.KSDeploy.triggerVideoTranscode(rec.id, { interactive: false }).catch(() => {});
      }
      return rec;
    } catch (e) {
      // Best-effort cleanup of partially uploaded chunks so cancelled/failed uploads don't waste bucket space
      if (uploadedKeys.length) {
        Promise.all(uploadedKeys.map((k) => B.deleteObject(k).catch(() => {}))).catch(() => {});
      }
      throw e;
    }
  }

  async function uploadFilesForNote(fileList, preserveFolders, targetFolderId, noteId) {
    const files = Array.from(fileList || []);
    if (!files.length) return [];
    if (!b2Ready()) {
      say('Configure Backblaze B2 in Settings first to upload files.');
      return [];
    }
    if (!root.navigator.onLine) {
      say('Connect to the internet to upload files and folders.');
      return [];
    }
    if (busyUpload) {
      say('An upload is already running — please wait.');
      return [];
    }

    busyUpload = true;
    if (root.KeepAwake) {
      root.KeepAwake.acquire();
      if (typeof root.KeepAwake.syncUploadHold === 'function') root.KeepAwake.syncUploadHold();
    }
    const ctrl = new AbortController();
    activeUploadCtrl = ctrl;
    const signal = ctrl.signal;
    const insertedRecs = [];
    const totalFiles = files.length;
    const totalBatchBytes = Math.max(1, files.reduce((n, f) => n + (f.size || 0), 0));
    const createdRootFolders = new Map();
    const isInNote = !targetFolderId && typeof onCreatePlaceholderCb === 'function';

    // Immediately create inline placeholders in the note body with instant Cancel buttons
    const filePlaceholders = new Map();
    const cancelledFiles = new WeakSet();
    const fileAbortControllers = new WeakMap();
    let folderPh = null;
    if (isInNote) {
      if (preserveFolders) {
        const firstRel = files.find((f) => f.webkitRelativePath)?.webkitRelativePath || '';
        const folderName = firstRel.split('/').filter(Boolean)[0] || 'Folder';
        folderPh = onCreatePlaceholderCb({
          noteId,
          kind: 'folder',
          name: folderName,
          status: `Uploading 0 / ${totalFiles} files…`,
          pct: 0,
          onCancel: cancelUpload,
        });
      } else {
        for (const f of files) {
          const fileAc = typeof AbortController === 'function' ? new AbortController() : null;
          if (fileAc) fileAbortControllers.set(f, fileAc);
          const ph = onCreatePlaceholderCb({
            noteId,
            kind: 'file',
            name: f.name,
            status: `Waiting… (${fmtBytes(f.size)})`,
            pct: 0,
            onCancel: () => {
              cancelledFiles.add(f);
              if (fileAc) { try { fileAc.abort(); } catch (_) {} }
              const p = filePlaceholders.get(f);
              if (p) p.remove();
            },
          });
          filePlaceholders.set(f, ph);
        }
      }
    }

    let uploadedNow = 0;
    let skippedCount = 0;
    const refreshRootFoldersInNote = () => {
      if (!preserveFolders || targetFolderId || typeof onInsertIntoNoteCb !== 'function') return;
      for (const rootFolder of createdRootFolders.values()) {
        if (!rootFolder) continue;
        const stats = folderStats(rootFolder.id);
        onInsertIntoNoteCb(rootFolder, stats, null, noteId);
      }
    };

    try {
      // Sync latest B2 file metadata so previously uploaded files from before a restart are detected accurately
      if (folderPh) folderPh.update('Checking already uploaded files…', 0.01);
      setProgressUI('Checking already uploaded files…', 0.01, true);
      await syncMetaFromB2().catch(() => {});
      if (signal.aborted) { const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError'; throw e; }

      // Pre-create (or reuse existing) folder hierarchy sequentially so concurrent workers don't race
      const parentIds = new Array(totalFiles);
      for (let idx = 0; idx < totalFiles; idx++) {
        if (signal.aborted) { const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError'; throw e; }
        const f = files[idx];
        let parentId = targetFolderId || null;
        if (preserveFolders && f.webkitRelativePath) {
          const segs = f.webkitRelativePath.split('/').filter(Boolean);
          if (segs.length > 1) {
            const folderSegs = segs.slice(0, -1);
            const rootName = folderSegs[0];
            for (let i = 0; i < folderSegs.length; i++) {
              parentId = await ensureSubfolder(folderSegs[i], parentId, noteId);
              if (i === 0 && !targetFolderId && !createdRootFolders.has(rootName)) {
                createdRootFolders.set(rootName, itemsById.get(parentId));
              }
            }
          }
        }
        parentIds[idx] = parentId;
      }

      // Immediately save/attach the root folder into the note so even if the app restarts mid-upload,
      // every completed file is already linked and preserved in the note.
      if (preserveFolders && !targetFolderId && createdRootFolders.size > 0) {
        refreshRootFoldersInNote();
      }

      const fileLoadedBytes = new Float64Array(totalFiles);
      const missingIndices = [];
      let doneFiles = 0;
      for (let idx = 0; idx < totalFiles; idx++) {
        const f = files[idx];
        const existing = findExistingFile(f.name, f.size, parentIds[idx], noteId, f.lastModified);
        if (existing) {
          skippedCount++;
          doneFiles++;
          fileLoadedBytes[idx] = f.size || 0;
          if (!preserveFolders && !targetFolderId) {
            insertedRecs.push(existing);
            const ph = filePlaceholders.get(f);
            if (typeof onInsertIntoNoteCb === 'function') {
              onInsertIntoNoteCb(existing, null, ph ? ph.el : null, noteId);
            }
            if (ph) ph.remove();
          }
        } else {
          missingIndices.push(idx);
        }
      }

      if (missingIndices.length === 0) {
        if (preserveFolders && !targetFolderId) {
          for (const rootFolder of createdRootFolders.values()) {
            if (!rootFolder) continue;
            insertedRecs.push(rootFolder);
            const stats = folderStats(rootFolder.id);
            if (typeof onInsertIntoNoteCb === 'function') {
              onInsertIntoNoteCb(rootFolder, stats, null, noteId);
            }
          }
        }
        if (folderPh) folderPh.remove();
        say(`All ${totalFiles} file${totalFiles === 1 ? '' : 's'} already uploaded — nothing missing.`);
        if (browserCurrentFolderId && el('overlay-folder-browser') && !el('overlay-folder-browser').classList.contains('hidden')) {
          renderFolderBrowser();
        }
        return insertedRecs;
      }

      const missingLoadedBytes = new Float64Array(missingIndices.length);
      const batchStartAt = Date.now();
      let nextQueuePos = 0;
      let firstErr = null;
      const failedFiles = [];
      const fileWorkers = Math.min(missingIndices.length, missingIndices.length === 1 ? 1 : FILE_CONCURRENCY);
      const perFileParts = fileWorkers === 1 ? PART_CONCURRENCY : Math.max(2, Math.ceil(PART_CONCURRENCY / fileWorkers));

      const updateBatchProgress = (activeName) => {
        let totalSum = 0;
        for (let i = 0; i < totalFiles; i++) totalSum += fileLoadedBytes[i];
        let sessionSum = 0;
        for (let i = 0; i < missingLoadedBytes.length; i++) sessionSum += missingLoadedBytes[i];
        const frac = Math.min(1, totalSum / totalBatchBytes);
        const liveBps = (root.KSUploadTelemetry && typeof root.KSUploadTelemetry.currentBps === 'function')
          ? root.KSUploadTelemetry.currentBps()
          : 0;
        const rawBps = sessionSum / Math.max(0.15, (Date.now() - batchStartAt) / 1000);
        const effectiveBps = liveBps > 0 ? liveBps : rawBps;
        const speed = fmtSpeed(effectiveBps);
        const eta = fmtEta(Math.max(0, totalBatchBytes - totalSum), effectiveBps);
        const statsSuffix = [speed, eta].filter(Boolean).join(' · ');
        const speedSuffix = statsSuffix ? ` · ${statsSuffix}` : '';
        const prefix = skippedCount > 0 ? `Resuming (${skippedCount} saved) ` : 'Uploading ';
        if (folderPh) {
          folderPh.update(`${prefix}${doneFiles}/${totalFiles} (${Math.round(frac * 100)}%)${speedSuffix} · ${activeName}`, frac);
        }
        setProgressUI(`${prefix}${Math.min(doneFiles + 1, totalFiles)}/${totalFiles} (${Math.round(frac * 100)}%)${speedSuffix}: ${activeName}`, frac, true);
      };

      const fileWorker = async () => {
        while (!firstErr) {
          if (signal.aborted) {
            const e = new Error('Upload cancelled'); e.isAbort = true; e.name = 'AbortError';
            firstErr = e;
            return;
          }
          const qPos = nextQueuePos++;
          if (qPos >= missingIndices.length) return;
          const idx = missingIndices[qPos];
          const f = files[idx];
          const parentId = parentIds[idx];
          const ph = filePlaceholders.get(f);
          if (ph) ph.update(`Uploading 0% · ${fmtBytes(f.size)}`, 0.02);
          updateBatchProgress(f.name);

          if (cancelledFiles.has(f)) {
            doneFiles++;
            continue;
          }
          const fAc = fileAbortControllers.get(f);
          let fileSignal = signal;
          if (fAc && typeof AbortSignal !== 'undefined' && typeof AbortSignal.any === 'function') {
            fileSignal = AbortSignal.any([signal, fAc.signal]);
          } else if (fAc) {
            const onBatchAbort = () => { try { fAc.abort(); } catch (_) {} };
            if (signal.aborted) onBatchAbort();
            else signal.addEventListener('abort', onBatchAbort, { once: true });
            fileSignal = fAc.signal;
          }
          try {
            const rec = await uploadOneFile(f, parentId, noteId, (frac, bps, loadedBytes) => {
              const loaded = loadedBytes != null ? loadedBytes : Math.round(f.size * frac);
              fileLoadedBytes[idx] = loaded;
              missingLoadedBytes[qPos] = loaded;
              const pctInt = Math.round(frac * 100);
              const spd = fmtSpeed(bps);
              const eta = fmtEta(Math.max(0, f.size - loaded), bps);
              const stats = [spd, eta].filter(Boolean).join(' · ');
              if (ph) ph.update(`Uploading ${pctInt}%${stats ? ' · ' + stats : ''} · ${fmtBytes(Math.round(f.size * frac))} / ${fmtBytes(f.size)}`, frac);
              updateBatchProgress(f.name);
            }, { signal: fileSignal, partConcurrency: perFileParts });

            fileLoadedBytes[idx] = f.size || 0;
            missingLoadedBytes[qPos] = f.size || 0;
            uploadedNow++;
            if (!preserveFolders && !targetFolderId) {
              insertedRecs.push(rec);
              if (typeof onInsertIntoNoteCb === 'function') {
                onInsertIntoNoteCb(rec, null, ph ? ph.el : null, noteId);
              }
              if (ph) ph.remove();
            }
          } catch (fileErr) {
            if (signal.aborted) {
              if (!firstErr) firstErr = fileErr;
              return;
            }
            if (cancelledFiles.has(f) || isAbortErr(fileErr)) {
              if (ph) ph.remove();
            } else {
              const reason = (fileErr && fileErr.message) ? fileErr.message : 'Upload failed';
              failedFiles.push({ name: f.name, reason });
              if (ph) ph.fail(reason);
              if (!preserveFolders && totalFiles === 1 && !firstErr) firstErr = fileErr;
            }
          }
          doneFiles++;
          updateBatchProgress(f.name);
        }
      };

      await Promise.all(Array.from({ length: fileWorkers }, () => fileWorker().catch((e) => {
        if (!firstErr) firstErr = e;
      })));
      if (firstErr) throw firstErr;

      if (preserveFolders && !targetFolderId) {
        for (const rootFolder of createdRootFolders.values()) {
          if (!rootFolder) continue;
          insertedRecs.push(rootFolder);
          const stats = folderStats(rootFolder.id);
          if (typeof onInsertIntoNoteCb === 'function') {
            onInsertIntoNoteCb(rootFolder, stats, null, noteId);
          }
        }
        if (folderPh) folderPh.remove();
      }

      if (failedFiles.length > 0) {
        const sample = failedFiles.slice(0, 2).map((x) => x.name).join(', ');
        const more = failedFiles.length > 2 ? ` +${failedFiles.length - 2} more` : '';
        say(`Saved ${uploadedNow + skippedCount}/${totalFiles} files — ${failedFiles.length} failed (${sample}${more}). Re-upload folder to retry.`);
      } else if (skippedCount > 0) {
        say(`Uploaded ${uploadedNow} remaining file${uploadedNow === 1 ? '' : 's'} (${skippedCount} already saved).`);
      } else {
        say(preserveFolders && createdRootFolders.size
          ? `Saved folder (${totalFiles} file${totalFiles === 1 ? '' : 's'}) to note.`
          : `Saved ${totalFiles} file${totalFiles === 1 ? '' : 's'} to note.`);
      }

      if (browserCurrentFolderId && el('overlay-folder-browser') && !el('overlay-folder-browser').classList.contains('hidden')) {
        renderFolderBrowser();
      }
      return insertedRecs;
    } catch (e) {
      if (preserveFolders && !targetFolderId && (uploadedNow > 0 || skippedCount > 0)) {
        refreshRootFoldersInNote();
      }
      if (isAbortErr(e) || signal.aborted) {
        if (folderPh && !folderPh.isDone()) folderPh.remove();
        for (const ph of filePlaceholders.values()) {
          if (ph && !ph.isDone()) ph.remove();
        }
        say(uploadedNow > 0
          ? `Upload cancelled (${uploadedNow} file${uploadedNow === 1 ? '' : 's'} saved — re-upload folder to resume).`
          : 'Upload cancelled.');
        return insertedRecs;
      }
      const msg = e && e.message ? e.message : 'Upload failed';
      if (folderPh) folderPh.fail(msg);
      for (const ph of filePlaceholders.values()) {
        if (ph && !ph.isDone()) ph.fail(msg);
      }
      say(uploadedNow > 0
        ? `Upload interrupted (${uploadedNow} saved — re-upload folder to resume): ${msg}`
        : ('Upload failed: ' + msg));
      return insertedRecs;
    } finally {
      if (activeUploadCtrl === ctrl) activeUploadCtrl = null;
      busyUpload = false;
      if (root.KeepAwake) {
        root.KeepAwake.release();
        if (typeof root.KeepAwake.syncUploadHold === 'function') root.KeepAwake.syncUploadHold();
      }
      setProgressUI('', 0, false);
    }
  }

  /* ------------------------------------------------------------ downloads & viewers */

  async function downloadThumbBlob(rec) {
    if (!rec || !rec.thumbKey) return null;
    const isLockedRec = rec._encMode === 'note';
    if (!isLockedRec) {
      const cached = await blobCacheGet('thumb:' + rec.id);
      if (cached) return cached;
    }
    if (!b2Ready() || !root.navigator.onLine) return null;
    try {
      let bytes = await root.KSB2.getBytes(rec.thumbKey);
      if (!bytes || !bytes.byteLength) return null;
      if (rec.thumbIv && root.KSB2.crypto) {
        const key = await getDecryptKeyForRec(rec);
        bytes = await root.KSB2.crypto.decryptBytes(rec.thumbIv, bytes, key);
      }
      const blob = new Blob([bytes], { type: 'image/jpeg' });
      if (!isLockedRec) await blobCachePut('thumb:' + rec.id, blob, 'thumb');
      return blob;
    } catch (e) {
      return null;
    }
  }

  async function downloadFileBlob(rec, onProgress, opts) {
    if (!rec || rec.type !== 'file') throw new Error('Not a file');
    const o = opts || {};
    const callerSignal = o.signal || null;
    if (callerSignal && callerSignal.aborted) {
      const e = new Error('Cancelled'); e.isAbort = true; e.name = 'AbortError'; throw e;
    }
    const isLockedRec = rec._encMode === 'note';
    if (!isLockedRec) {
      const cached = await blobCacheGet('file:' + rec.id);
      if (cached) return cached;
    }
    if (!b2Ready() || !root.navigator.onLine) {
      throw new Error('Offline — this file is not cached on this device yet.');
    }
    const B = root.KSB2;
    const parts = Array.isArray(rec.parts) ? rec.parts : [];
    const decKey = parts.some((p) => p && p.iv) ? await getDecryptKeyForRec(rec) : null;
    const total = Math.max(1, rec.size || 1);
    const mime = guessMime(rec.name, rec.mime);
    const useOpfs = total > 256 * 1024 * 1024 && root.navigator && root.navigator.storage && typeof root.navigator.storage.getDirectory === 'function';

    const ac = typeof AbortController === 'function' ? new AbortController() : null;
    const signal = ac ? ac.signal : callerSignal;
    const onCallerAbort = () => { if (ac && !ac.signal.aborted) ac.abort(); };
    if (callerSignal && ac) {
      if (callerSignal.aborted) ac.abort();
      else callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }

    const fetchAndDecryptPart = async (p) => {
      if (signal && signal.aborted) {
        const e = new Error('Cancelled'); e.isAbort = true; e.name = 'AbortError'; throw e;
      }
      let bytes = await B.getBytes(p.key, { signal, timeoutMs: 120000 });
      if (!bytes || (p.n > 0 && bytes.byteLength !== p.n)) throw new Error('Missing or truncated chunk for ' + rec.name);
      if (p.h && typeof B.sha256Hex === 'function') {
        const gotHash = await B.sha256Hex(bytes);
        if (gotHash !== p.h) throw new Error('Integrity check failed for ' + rec.name);
      }
      if (p.iv && B.crypto) {
        bytes = await B.crypto.decryptBytes(p.iv, bytes, decKey);
      }
      return bytes;
    };

    let full;
    let gotBytes = 0;
    try {
      if (useOpfs) {
        let opfsDir = null;
        let tmpName = null;
        let writable = null;
        try {
          opfsDir = await root.navigator.storage.getDirectory();
          tmpName = 'ks-file-' + rec.id + '-' + Date.now() + '.tmp';
          const fh = await opfsDir.getFileHandle(tmpName, { create: true });
          writable = await fh.createWritable();
          const LOOKAHEAD = 3;
          const pending = new Map();
          const startPrefetch = (idx) => {
            if (idx < parts.length && !pending.has(idx)) {
              const pr = fetchAndDecryptPart(parts[idx]);
              pr.catch(() => {});
              pending.set(idx, pr);
            }
          };
          for (let k = 0; k < Math.min(LOOKAHEAD, parts.length); k++) startPrefetch(k);
          for (let i = 0; i < parts.length; i++) {
            startPrefetch(i + LOOKAHEAD);
            const bytes = await pending.get(i);
            pending.delete(i);
            await writable.write(bytes);
            gotBytes += bytes.byteLength;
            if (onProgress) onProgress(Math.min(1, gotBytes / total));
          }
          await writable.close();
          writable = null;
          const file = await fh.getFile();
          full = file.type === mime ? file : file.slice(0, file.size, mime);
        } catch (e) {
          if (ac && !ac.signal.aborted) ac.abort();
          if (writable) { try { await writable.abort(); } catch (_) {} }
          if (opfsDir && tmpName) opfsDir.removeEntry(tmpName).catch(() => {});
          throw e;
        }
      } else {
        const blobs = new Array(parts.length);
        let nextIdx = 0;
        let firstErr = null;
        const workers = Math.max(1, Math.min(DOWNLOAD_CONCURRENCY, parts.length));
        const worker = async () => {
          while (!firstErr) {
            const idx = nextIdx++;
            if (idx >= parts.length) return;
            try {
              const bytes = await fetchAndDecryptPart(parts[idx]);
              blobs[idx] = new Blob([bytes]);
              gotBytes += bytes.byteLength;
              if (onProgress) onProgress(Math.min(1, gotBytes / total));
            } catch (e) {
              if (!firstErr) firstErr = e;
              if (ac && !ac.signal.aborted) ac.abort();
              return;
            }
          }
        };
        await Promise.all(Array.from({ length: workers }, () => worker()));
        if (firstErr) throw firstErr;
        full = new Blob(blobs, { type: mime });
      }
    } finally {
      if (callerSignal && ac) callerSignal.removeEventListener('abort', onCallerAbort);
    }
    if (!isLockedRec && (full.size <= 120 * 1024 * 1024 || isNative())) {
      await blobCachePut('file:' + rec.id, full, 'file');
    }
    return full;
  }

  function clearViewerBlob() {
    if (viewerStreamRevoke) {
      try { viewerStreamRevoke(); } catch (e) {}
      viewerStreamRevoke = null;
    }
    if (viewerBlobUrl) {
      try { URL.revokeObjectURL(viewerBlobUrl); } catch (e) {}
      viewerBlobUrl = null;
    }
    if (viewerPosterUrl) {
      try { URL.revokeObjectURL(viewerPosterUrl); } catch (e) {}
      viewerPosterUrl = '';
    }
  }

  function stopViewerMediaElements(body) {
    if (!body) return;
    body.querySelectorAll('video, audio').forEach((m) => {
      try { m.pause(); } catch (e) {}
      try { m.removeAttribute('src'); } catch (e) {}
      try { m.src = ''; } catch (e) {}
      try { m.load(); } catch (e) {}
    });
  }

  function closeViewer(opts) {
    if (viewerAbortCtrl) {
      try { viewerAbortCtrl.abort(); } catch (e) {}
      viewerAbortCtrl = null;
    }
    if (root.KSStream && typeof root.KSStream.revokeAll === 'function') {
      root.KSStream.revokeAll();
    }
    const body = el('file-viewer-body');
    if (body) {
      stopViewerMediaElements(body);
      body.innerHTML = '';
    }
    clearViewerBlob();
    viewerCurrentFile = null;
    if (!(opts && opts.fromHide)) {
      if (typeof root.hide === 'function') root.hide('overlay-file-viewer');
      else { const ov = el('overlay-file-viewer'); if (ov) ov.classList.add('hidden'); }
    }
  }

  async function openFileViewer(rec) {
    wire();
    const ov = el('overlay-file-viewer');
    const title = el('file-viewer-title');
    const body = el('file-viewer-body');
    const dlBtn = el('btn-file-viewer-download');
    if (!ov || !title || !body) return;

    if (viewerAbortCtrl) { try { viewerAbortCtrl.abort(); } catch (e) {} }
    if (root.KSStream && typeof root.KSStream.revokeAll === 'function') {
      root.KSStream.revokeAll();
    }
    stopViewerMediaElements(body);
    body.innerHTML = '';
    viewerAbortCtrl = typeof AbortController === 'function' ? new AbortController() : null;
    clearViewerBlob();
    viewerCurrentFile = rec;
    title.textContent = rec.name;
    const has360 = !!(rec.preview && Array.isArray(rec.preview.parts) && rec.preview.parts.length > 0);
    const metaEl = el('file-viewer-meta');
    if (metaEl) {
      const metaParts = [fmtBytes(rec.size || 0)];
      if (has360) metaParts.push(`360p stream: ${fmtBytes(rec.preview.size || 0)}`);
      metaParts.push(guessMime(rec.name, rec.mime));
      metaEl.textContent = metaParts.filter(Boolean).join(' · ');
    }
    const qBtn = el('btn-file-viewer-quality');
    if (qBtn) { qBtn.hidden = true; qBtn.onclick = null; }
    if (typeof root.show === 'function') root.show('overlay-file-viewer');
    else ov.classList.remove('hidden');

    const mime = guessMime(rec.name, rec.mime);
    const kind = kindOf(mime, rec.name);

    const triggerDownload = async () => {
      try {
        say('Preparing download…');
        const blob = await downloadFileBlob(rec);
        const url = URL.createObjectURL(blob);
        const a = doc().createElement('a');
        a.href = url;
        a.download = rec.name;
        doc().body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 4000);
      } catch (e) {
        say(e && e.message ? e.message : 'Download failed.');
      }
    };
    if (dlBtn) {
      dlBtn.onclick = triggerDownload;
    }
    const rnBtn = el('btn-file-viewer-rename');
    if (rnBtn) {
      rnBtn.onclick = async () => {
        const cur = viewerCurrentFile;
        if (!cur) return;
        const nn = root.prompt('Rename:', cur.name);
        if (nn && nn.trim() && nn.trim() !== cur.name) {
          await renameItem(cur.id, nn.trim());
          const updated = itemsById.get(cur.id) || { ...cur, name: nn.trim() };
          viewerCurrentFile = updated;
          title.textContent = updated.name;
          doc().querySelectorAll(`ks-file[data-id="${CSS.escape(cur.id)}"]`).forEach((card) => {
            card.setAttribute('data-name', updated.name);
            const nm = card.querySelector('.ks-fc-name');
            if (nm) nm.textContent = updated.name;
          });
          if (typeof root.scheduleNoteSave === 'function') root.scheduleNoteSave();
          if (browserCurrentFolderId) renderFolderBrowser();
        }
      };
    }
    const delBtn = el('btn-file-viewer-delete');
    if (delBtn) {
      delBtn.onclick = async () => {
        const cur = viewerCurrentFile;
        if (!cur) return;
        if (!root.confirm(`Delete "${cur.name}"?`)) return;
        await deleteTree(cur.id);
        doc().querySelectorAll(`ks-file[data-id="${CSS.escape(cur.id)}"]`).forEach((card) => card.remove());
        if (typeof onDeleteFromNoteCb === 'function') onDeleteFromNoteCb(cur.id);
        closeViewer();
        if (browserCurrentFolderId) renderFolderBrowser();
      };
    }

    if (kind === 'image') {
      body.innerHTML = '<div class="fv-img-wrap"><img class="fv-img" id="fv-img" alt=""><div class="fv-hd-badge" id="fv-hd-badge">Loading HD photo…</div></div>';
      const img = el('fv-img');
      const badge = el('fv-hd-badge');
      const thBlob = await downloadThumbBlob(rec);
      if (thBlob && img && viewerCurrentFile && viewerCurrentFile.id === rec.id) {
        const thUrl = URL.createObjectURL(thBlob);
        const revokeTh = () => { try { URL.revokeObjectURL(thUrl); } catch (e) {} };
        img.onload = revokeTh;
        img.onerror = revokeTh;
        img.src = thUrl;
      }
      try {
        const fullBlob = await downloadFileBlob(rec);
        if (viewerCurrentFile && viewerCurrentFile.id === rec.id && img) {
          clearViewerBlob();
          viewerBlobUrl = URL.createObjectURL(fullBlob);
          img.src = viewerBlobUrl;
          if (badge) badge.remove();
        }
      } catch (e) {
        if (badge) badge.textContent = thBlob ? 'Offline — showing preview' : (e.message || 'Could not load image');
      }
      return;
    }

    if (kind === 'video') {
      const sig = viewerAbortCtrl ? viewerAbortCtrl.signal : undefined;
      let posterUrl = '';
      const bindPosterRevoke = (vEl) => {
        if (!vEl) return;
        if (!rec.thumbKey) {
          const grabThumb = () => {
            const run = () => captureAndSaveVideoThumb(rec, vEl);
            if (typeof vEl.requestVideoFrameCallback === 'function') {
              try { vEl.requestVideoFrameCallback(run); } catch (_) { requestAnimationFrame(run); }
            } else if (typeof root.requestAnimationFrame === 'function') {
              root.requestAnimationFrame(run);
            } else {
              run();
            }
          };
          if (vEl.readyState >= 2) grabThumb();
          else vEl.addEventListener('loadeddata', grabThumb, { once: true });
        }
        if (!posterUrl) return;
        const revP = () => {
          try { URL.revokeObjectURL(posterUrl); } catch (_) {}
          if (viewerPosterUrl === posterUrl) viewerPosterUrl = '';
          posterUrl = '';
        };
        vEl.addEventListener('loadeddata', revP, { once: true });
        vEl.addEventListener('error', revP, { once: true });
      };
      if (rec.thumbKey) {
        downloadThumbBlob(rec).then((thBlob) => {
          if (!thBlob || !viewerCurrentFile || viewerCurrentFile.id !== rec.id) return;
          if (viewerPosterUrl) { try { URL.revokeObjectURL(viewerPosterUrl); } catch (_) {} }
          posterUrl = URL.createObjectURL(thBlob);
          viewerPosterUrl = posterUrl;
          const vidEl = body.querySelector('video.fv-video');
          if (vidEl && !vidEl.poster) {
            vidEl.poster = posterUrl;
            bindPosterRevoke(vidEl);
          }
        }).catch(() => {});
      }

      // 1. Instant playback if already cached locally
      const isLockedRec = rec._encMode === 'note';
      const cachedBlob = !isLockedRec ? await blobCacheGet('file:' + rec.id) : null;
      if (cachedBlob && viewerCurrentFile && viewerCurrentFile.id === rec.id) {
        viewerBlobUrl = URL.createObjectURL(cachedBlob);
        const posterAttr = posterUrl ? ` poster="${posterUrl}"` : '';
        body.innerHTML = `<video class="fv-video" controls autoplay playsinline${posterAttr} src="${viewerBlobUrl}"></video>`;
        bindPosterRevoke(body.querySelector('video.fv-video'));
        return;
      }

      // 2. WhatsApp-style progressive Range streaming via Service Worker (defaults to 360p stream when
      //    available, with live 360p <-> Original toggle while Download always saves the full original).
      const origParts = Array.isArray(rec.parts) ? rec.parts : [];
      const prevParts = (rec.preview && Array.isArray(rec.preview.parts) && rec.preview.parts.length > 0) ? rec.preview.parts : null;
      if (origParts.length > 0 && b2Ready() && root.navigator.onLine && root.KSStream && root.KSStream.canStream()) {
        const B = root.KSB2;
        const decKey = (origParts.some((p) => p && p.iv) || (prevParts && prevParts.some((p) => p && p.iv)))
          ? await getDecryptKeyForRec(rec) : null;
        let use360 = !!prevParts;

        const mountStream = async (resumeAtSec) => {
          const activeParts = (use360 && prevParts) ? prevParts : origParts;
          const activeMime = (use360 && prevParts && rec.preview.mime) ? rec.preview.mime : mime;
          const chunks = [];
          let offset = 0;
          for (const p of activeParts) {
            const plainLen = (p && p.plainN > 0) ? p.plainN : (p && p.iv ? Math.max(0, (p.n || 0) - 16) : (p ? p.n || 0 : 0));
            chunks.push({ offset, len: plainLen });
            offset += plainLen;
          }
          if (!(offset > 0) || !viewerCurrentFile || viewerCurrentFile.id !== rec.id) return false;
          stopViewerMediaElements(body);
          if (viewerStreamRevoke) { try { viewerStreamRevoke(); } catch (_) {} viewerStreamRevoke = null; }
          const stream = await root.KSStream.createChunkStream({
            totalSize: offset,
            mime: activeMime,
            chunks,
            loadChunk: async (idx, streamSig) => {
              const p = activeParts[idx];
              let bytes = await B.getBytes(p.key, { signal: streamSig || sig, timeoutMs: 120000 });
              if (!bytes || (p.n > 0 && bytes.byteLength !== p.n)) throw new Error('Missing or truncated chunk for ' + rec.name);
              if (p.h && typeof B.sha256Hex === 'function') {
                const gotHash = await B.sha256Hex(bytes);
                if (gotHash !== p.h) throw new Error('Integrity check failed for ' + rec.name);
              }
              if (p.iv && B.crypto) {
                bytes = await B.crypto.decryptBytes(p.iv, bytes, decKey);
              }
              return bytes;
            },
          });
          if (!stream) return false;
          if (!viewerCurrentFile || viewerCurrentFile.id !== rec.id) {
            stream.revoke();
            return false;
          }
          viewerStreamRevoke = stream.revoke;
          const posterAttr = posterUrl ? ` poster="${posterUrl}"` : '';
          body.innerHTML = `<video class="fv-video" controls autoplay playsinline preload="auto"${posterAttr} src="${stream.url}"></video>`;
          const vEl = body.querySelector('video.fv-video');
          if (vEl && resumeAtSec > 0) {
            vEl.addEventListener('loadedmetadata', () => {
              try { if (isFinite(vEl.duration) && resumeAtSec < vEl.duration) vEl.currentTime = resumeAtSec; } catch (_) {}
            }, { once: true });
          }
          bindPosterRevoke(vEl);
          if (qBtn && prevParts) {
            qBtn.hidden = false;
            qBtn.textContent = use360 ? '360p · Switch to HD' : 'Original · Switch to 360p';
          }
          return true;
        };

        try {
          if (qBtn && prevParts) {
            qBtn.onclick = async () => {
              const curV = body.querySelector('video.fv-video');
              const curTime = curV && isFinite(curV.currentTime) ? curV.currentTime : 0;
              use360 = !use360;
              await mountStream(curTime);
            };
          }
          if (await mountStream(0)) return;
        } catch (streamErr) {
          if (isAbortErr(streamErr) || (sig && sig.aborted)) {
            if (posterUrl) { try { URL.revokeObjectURL(posterUrl); } catch (_) {} }
            return;
          }
          // Fall through to full parallel download fallback
        }
      }

      // 3. Fallback when Service Worker isn't controlling yet (e.g. first load before reload / private mode)
      body.innerHTML = '<div class="fv-loading">Loading video…</div>';
      try {
        const blob = await downloadFileBlob(rec, (p) => {
          const ld = body.querySelector('.fv-loading');
          if (ld) ld.textContent = 'Loading video… ' + Math.round(p * 100) + '%';
        }, { signal: sig });
        if (!viewerCurrentFile || viewerCurrentFile.id !== rec.id) {
          if (posterUrl) { try { URL.revokeObjectURL(posterUrl); } catch (_) {} }
          return;
        }
        viewerBlobUrl = URL.createObjectURL(blob);
        const posterAttr = posterUrl ? ` poster="${posterUrl}"` : '';
        body.innerHTML = `<video class="fv-video" controls autoplay playsinline${posterAttr} src="${viewerBlobUrl}"></video>`;
        bindPosterRevoke(body.querySelector('video.fv-video'));
      } catch (e) {
        if (posterUrl) { try { URL.revokeObjectURL(posterUrl); } catch (_) {} }
        if (isAbortErr(e) || (sig && sig.aborted)) return;
        body.innerHTML = `<div class="fv-empty">${escapeHtml(e.message || 'Could not load video')}</div>`;
      }
      return;
    }

    if (kind === 'audio') {
      body.innerHTML = '<div class="fv-loading">Loading audio…</div>';
      try {
        let blob = await downloadFileBlob(rec, { signal: viewerAbortCtrl ? viewerAbortCtrl.signal : undefined });
        if (!viewerCurrentFile || viewerCurrentFile.id !== rec.id) return;
        if (/\.(amr|awb)$/i.test(rec.name) && root.KSAmr && typeof root.KSAmr.convertAmrToMp3 === 'function') {
          try {
            const bytes = new Uint8Array(await blob.arrayBuffer());
            if (!viewerCurrentFile || viewerCurrentFile.id !== rec.id) return;
            const converted = await root.KSAmr.convertAmrToMp3(bytes, {});
            if (converted && converted.blob) blob = converted.blob;
          } catch (e) {}
        }
        if (!viewerCurrentFile || viewerCurrentFile.id !== rec.id) return;
        viewerBlobUrl = URL.createObjectURL(blob);
        body.innerHTML = `<div class="fv-audio-wrap"><div class="fv-audio-name">${escapeHtml(rec.name)}</div><audio controls autoplay src="${viewerBlobUrl}"></audio></div>`;
      } catch (e) {
        body.innerHTML = `<div class="fv-empty">${escapeHtml(e.message || 'Could not load audio')}</div>`;
      }
      return;
    }

    if (kind === 'text' && (rec.size || 0) <= 512 * 1024) {
      body.innerHTML = '<div class="fv-loading">Loading text…</div>';
      try {
        const blob = await downloadFileBlob(rec);
        const text = await blob.text();
        if (!viewerCurrentFile || viewerCurrentFile.id !== rec.id) return;
        body.innerHTML = `<pre class="fv-text">${escapeHtml(text)}</pre>`;
      } catch (e) {
        body.innerHTML = `<div class="fv-empty">${escapeHtml(e.message || 'Could not read file')}</div>`;
      }
      return;
    }

    body.innerHTML = `
      <div class="fv-generic">
        <div class="fv-generic-icon">${iconSvg(kind)}</div>
        <div class="fv-generic-name">${escapeHtml(rec.name)}</div>
        <div class="fv-generic-meta">${escapeHtml(fmtBytes(rec.size))} · ${escapeHtml(mime)}</div>
        <button type="button" class="btn btn-primary" id="fv-inline-dl">Download file</button>
      </div>`;
    const btn = el('fv-inline-dl');
    if (btn) btn.onclick = triggerDownload;
  }

  /* ------------------------------------------------------------ Folder Browser Modal */

  function closeFolderBrowser() {
    if (typeof root.hide === 'function') root.hide('overlay-folder-browser');
    else { const ov = el('overlay-folder-browser'); if (ov) ov.classList.add('hidden'); }
    browserCurrentFolderId = null;
    browserRootFolderId = null;
    browserNoteId = null;
  }

  function openFolderBrowser(folderId, noteId) {
    wire();
    const rec = itemsById.get(folderId);
    if (!rec) {
      say('Syncing folder details…');
      syncMetaFromB2().then(() => {
        if (itemsById.get(folderId)) openFolderBrowser(folderId, noteId);
        else say('Folder not found — check your connection.');
      });
      return;
    }
    browserRootFolderId = folderId;
    browserCurrentFolderId = folderId;
    browserNoteId = noteId || rec.noteId || null;
    if (typeof root.show === 'function') root.show('overlay-folder-browser');
    else { const ov = el('overlay-folder-browser'); if (ov) ov.classList.remove('hidden'); }
    renderFolderBrowser();
  }

  function getBreadcrumbTrail() {
    const trail = [];
    let cur = itemsById.get(browserCurrentFolderId);
    const guard = new Set();
    while (cur && !guard.has(cur.id)) {
      guard.add(cur.id);
      trail.unshift(cur);
      if (cur.id === browserRootFolderId) break;
      cur = cur.parentId ? itemsById.get(cur.parentId) : null;
    }
    return trail;
  }

  const naturalCmp = (a, b) => String(a || '').localeCompare(String(b || ''), undefined, { numeric: true, sensitivity: 'base' });

  // Collects images and videos grouped by subfolder (each subfolder gets its own dedicated section
  // so media from different subfolders never mix, ordered naturally as you scroll down).
  function collectFolderImageSections(rootFolderId) {
    const sections = [];
    const rootRec = itemsById.get(rootFolderId);
    if (!rootRec) return sections;

    const byParent = buildChildrenMap();
    const visited = new Set();
    const walk = (fid, relParts, isRoot) => {
      if (visited.has(fid)) return;
      visited.add(fid);
      const directMedia = [];
      let imageCount = 0;
      let videoCount = 0;
      const childFolders = [];
      for (const r of (byParent.get(fid) || [])) {
        if (r.type === 'folder') {
          childFolders.push(r);
        } else {
          const kind = kindOf(guessMime(r.name, r.mime), r.name);
          if (kind === 'image' || kind === 'video') {
            directMedia.push(r);
            if (kind === 'video') videoCount++;
            else imageCount++;
          }
        }
      }
      directMedia.sort((a, b) => naturalCmp(a.name, b.name));
      childFolders.sort((a, b) => naturalCmp(a.name, b.name));

      if (directMedia.length) {
        sections.push({
          folderId: fid,
          title: isRoot ? rootRec.name : relParts.join(' / '),
          isRoot,
          images: directMedia,
          imageCount,
          videoCount,
        });
      }
      for (const sub of childFolders) {
        walk(sub.id, relParts.concat(sub.name), false);
      }
    };

    walk(rootFolderId, [], true);
    return sections;
  }

  const VIDEO_PLAY_ICON_SVG = '<span class="ks-fg-play" aria-hidden="true"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5.14v13.72a1 1 0 0 0 1.53.85l11.02-6.86a1 1 0 0 0 0-1.7L9.53 4.29A1 1 0 0 0 8 5.14z"/></svg></span>';

  function renderImageSectionsHtml(sections) {
    if (!sections || !sections.length) return '';
    return '<div class="ks-fg-sections">' + sections.map((sec) => {
      const countParts = [];
      if (sec.imageCount > 0) countParts.push(`${sec.imageCount} photo${sec.imageCount === 1 ? '' : 's'}`);
      if (sec.videoCount > 0) countParts.push(`${sec.videoCount} video${sec.videoCount === 1 ? '' : 's'}`);
      const countLabel = countParts.join(' · ') || `${sec.images.length} item${sec.images.length === 1 ? '' : 's'}`;
      const tiles = sec.images.map((r) => {
        const isVideo = kindOf(guessMime(r.name, r.mime), r.name) === 'video';
        const hasThumb = !!r.thumbKey;
        if (isVideo) {
          const stateCls = hasThumb ? 'is-loading' : 'is-no-thumb';
          const has360 = !!(r.preview && Array.isArray(r.preview.parts) && r.preview.parts.length > 0);
          const qBadge = has360 ? `<span class="ks-fg-qbadge">360p</span>` : '';
          const titleTip = has360 ? `${r.name} (${fmtBytes(r.size)} · 360p stream ${fmtBytes(r.preview.size || 0)})` : r.name;
          return (
            `<button type="button" class="photo-tile ${stateCls} ks-fg-tile ks-fg-video" data-file-id="${escapeHtml(r.id)}" data-kind="video" title="${escapeHtml(titleTip)}" aria-label="Video: ${escapeHtml(r.name)}">` +
              `<img alt="${escapeHtml(r.name)}">` +
              VIDEO_PLAY_ICON_SVG +
              qBadge +
              `<span class="photo-size">${escapeHtml(fmtBytes(r.size))}</span>` +
            `</button>`
          );
        }
        return (
          `<button type="button" class="photo-tile is-loading ks-fg-tile" data-file-id="${escapeHtml(r.id)}" data-kind="image" title="${escapeHtml(r.name)}" aria-label="${escapeHtml(r.name)}">` +
            `<img alt="${escapeHtml(r.name)}">` +
            `<span class="photo-size">${escapeHtml(fmtBytes(r.size))}</span>` +
          `</button>`
        );
      }).join('');
      return (
        `<section class="ks-fg-section" data-section-folder="${escapeHtml(sec.folderId)}">` +
          `<div class="ks-fg-sec-head" data-folder-id="${escapeHtml(sec.folderId)}" title="Open subfolder">` +
            `<span class="ks-fg-sec-title">${iconSvg('folder')}<span>${escapeHtml(sec.title)}</span></span>` +
            `<span class="ks-fg-sec-count">${escapeHtml(countLabel)}</span>` +
          `</div>` +
          `<div class="ks-fg-grid">${tiles}</div>` +
        `</section>`
      );
    }).join('') + '</div>';
  }

  // Concurrency-capped lazy thumbnail loader for .ks-fg-tile elements so scrolling through large
  // multi-subfolder galleries stays silky smooth. Videos ONLY ever fetch their tiny thumbnail
  // (never the full video file) until explicitly clicked.
  const thumbQueue = [];
  let thumbInFlight = 0;
  const MAX_THUMB_CONC = 4;

  function pumpThumbQueue() {
    while (thumbInFlight < MAX_THUMB_CONC && thumbQueue.length > 0) {
      const tile = thumbQueue.shift();
      if (!tile || !tile.isConnected || tile._ksThumbDone) continue;
      const fid = tile.getAttribute('data-file-id');
      const rec = fid ? itemsById.get(fid) : null;
      if (!rec) { tile.classList.remove('is-loading'); continue; }
      const isVideo = tile.getAttribute('data-kind') === 'video' || kindOf(guessMime(rec.name, rec.mime), rec.name) === 'video';
      tile._ksThumbDone = true;
      thumbInFlight++;
      const loader = isVideo
        ? (rec.thumbKey ? downloadThumbBlob(rec) : (rec._encMode !== 'note' ? blobCacheGet('thumb:' + rec.id) : Promise.resolve(null)))
        : (rec.thumbKey ? downloadThumbBlob(rec).then((b) => b || downloadFileBlob(rec)) : downloadFileBlob(rec));
      loader.then((blob) => {
        if (!blob || !tile.isConnected) {
          if (tile.isConnected) {
            tile.classList.remove('is-loading');
            tile.classList.add(isVideo ? 'is-no-thumb' : 'is-error');
          }
          return;
        }
        const img = tile.querySelector('img');
        if (!img) { tile.classList.remove('is-loading'); return; }
        const url = URL.createObjectURL(blob);
        const revokeUrl = () => { try { URL.revokeObjectURL(url); } catch (e) {} };
        img.onload = () => { revokeUrl(); tile.classList.remove('is-loading', 'is-no-thumb', 'is-error'); };
        img.onerror = () => {
          revokeUrl();
          tile.classList.remove('is-loading');
          tile.classList.add(isVideo ? 'is-no-thumb' : 'is-error');
        };
        img.src = url;
      }).catch(() => {
        if (tile.isConnected) {
          tile.classList.remove('is-loading');
          tile.classList.add(isVideo ? 'is-no-thumb' : 'is-error');
        }
      }).finally(() => {
        thumbInFlight--;
        pumpThumbQueue();
      });
    }
  }

  let tileObserver = null;
  function observePhotoTiles(container) {
    if (!container) return;
    const tiles = container.querySelectorAll('.ks-fg-tile[data-file-id]');
    if (!tiles.length) return;
    if (typeof root.IntersectionObserver === 'function') {
      if (!tileObserver) {
        tileObserver = new root.IntersectionObserver((entries) => {
          for (const ent of entries) {
            if (!ent.isIntersecting) continue;
            const tile = ent.target;
            tileObserver.unobserve(tile);
            if (!tile._ksThumbQueued) {
              tile._ksThumbQueued = true;
              thumbQueue.push(tile);
              pumpThumbQueue();
            }
          }
        }, { rootMargin: '260px 0px' });
      }
      tiles.forEach((t) => {
        if (!t._ksThumbQueued && !t._ksThumbDone) tileObserver.observe(t);
      });
    } else {
      tiles.forEach((t) => {
        if (!t._ksThumbQueued && !t._ksThumbDone) {
          t._ksThumbQueued = true;
          thumbQueue.push(t);
        }
      });
      pumpThumbQueue();
    }
  }

  function renderFolderBrowser() {
    const titleEl = el('folder-browser-title');
    const crumbsEl = el('folder-browser-breadcrumbs');
    const gridEl = el('folder-browser-grid');
    if (!crumbsEl || !gridEl) return;

    const trail = getBreadcrumbTrail();
    const rootRec = itemsById.get(browserRootFolderId);
    if (titleEl && rootRec) titleEl.textContent = rootRec.name;

    crumbsEl.innerHTML = trail.map((f, i) => (
      `<button type="button" class="files-crumb${i === trail.length - 1 ? ' active' : ''}" data-fid="${escapeHtml(f.id)}">${escapeHtml(f.name)}</button>`
    )).join('<span class="files-crumb-sep">/</span>');

    const children = [];
    for (const r of itemsById.values()) {
      if (r.parentId === browserCurrentFolderId) children.push(r);
    }
    children.sort((a, b) => {
      if (a.type !== b.type) return a.type === 'folder' ? -1 : 1;
      return naturalCmp(a.name, b.name);
    });

    const imageSections = collectFolderImageSections(browserCurrentFolderId);
    const nonImageItems = children.filter((r) => {
      if (r.type === 'folder') return true;
      const k = kindOf(guessMime(r.name, r.mime), r.name);
      return k !== 'image' && k !== 'video';
    });

    if (!children.length && !imageSections.length) {
      gridEl.classList.remove('has-sections');
      gridEl.innerHTML = '<div class="files-empty">This folder is empty.</div>';
      return;
    }

    const listHtml = nonImageItems.length ? '<div class="fb-sub-list">' + nonImageItems.map((r) => {
      if (r.type === 'folder') {
        const st = folderStats(r.id);
        return `
          <div class="files-item is-folder" data-id="${escapeHtml(r.id)}" data-type="folder">
            <div class="files-thumb">${iconSvg('folder')}</div>
            <div class="files-info">
              <div class="files-name">${escapeHtml(r.name)}</div>
              <div class="files-meta">${st.totalItems} item${st.totalItems === 1 ? '' : 's'} · ${fmtBytes(st.bytes)}</div>
            </div>
            <div class="files-actions">
              <button type="button" class="files-act-btn" data-act="rename" title="Rename">Rename</button>
              <button type="button" class="files-act-btn danger" data-act="delete" title="Delete">Delete</button>
            </div>
          </div>`;
      }
      const mime = guessMime(r.name, r.mime);
      const kind = kindOf(mime, r.name);
      return `
        <div class="files-item" data-id="${escapeHtml(r.id)}" data-type="file">
          <div class="files-thumb" id="fbt-${escapeHtml(r.id)}">${iconSvg(kind)}</div>
          <div class="files-info">
            <div class="files-name">${escapeHtml(r.name)}</div>
            <div class="files-meta">${fmtBytes(r.size)} · ${escapeHtml(kind)}</div>
          </div>
          <div class="files-actions">
            <button type="button" class="files-act-btn" data-act="rename" title="Rename">Rename</button>
            <button type="button" class="files-act-btn danger" data-act="delete" title="Delete">Delete</button>
          </div>
        </div>`;
    }).join('') + '</div>' : '';

    gridEl.classList.add('has-sections');
    gridEl.innerHTML = renderImageSectionsHtml(imageSections) + listHtml;
    observePhotoTiles(gridEl);
  }

  /* ------------------------------------------------------------ Inline Note Hydration */

  function hydrateInNote(container, noteId) {
    if (!container) return;
    const nodes = container.querySelectorAll('ks-file');
    if (!nodes.length) return;
    nodes.forEach((node) => {
      const id = node.getAttribute('data-id') || '';
      if (!FILE_ID_RE.test(id)) { node.remove(); return; }
      const rec = itemsById.get(id);
      const type = (rec && rec.type) || node.getAttribute('data-type') || 'file';
      const name = (rec && rec.name) || node.getAttribute('data-name') || (type === 'folder' ? 'Folder' : 'File');
      const size = (rec && typeof rec.size === 'number') ? rec.size : Number(node.getAttribute('data-size') || 0);
      const mime = (rec && rec.mime) || node.getAttribute('data-mime') || '';
      const kind = type === 'folder' ? 'folder' : kindOf(guessMime(name, mime), name);
      const stats = type === 'folder' ? (rec ? folderStats(id) : null) : null;
      const count = stats ? stats.totalItems : Number(node.getAttribute('data-count') || 0);
      const metaLabel = type === 'folder'
        ? `${count} item${count === 1 ? '' : 's'}${stats && stats.bytes ? ' · ' + fmtBytes(stats.bytes) : (size ? ' · ' + fmtBytes(size) : '')}`
        : `${fmtBytes(size)} · ${kind === 'file' ? 'File' : kind.toUpperCase()}`;

      node.setAttribute('contenteditable', 'false');
      node.setAttribute('data-type', type);
      node.setAttribute('data-name', name);
      if (stats) {
        node.setAttribute('data-count', String(stats.totalItems));
        node.setAttribute('data-size', String(stats.bytes));
      }

      const imageSections = (type === 'folder' && rec) ? collectFolderImageSections(id) : [];

      if (type === 'folder' && imageSections.length > 0) {
        node.className = 'ks-file-card is-folder has-gallery';
        node.innerHTML =
          `<div class="ks-fg-head" data-ks-fg-browse="${escapeHtml(id)}">` +
            `<span class="ks-fc-icon">${iconSvg('folder')}</span>` +
            `<span class="ks-fc-info">` +
              `<span class="ks-fc-name">${escapeHtml(name)}</span>` +
              `<span class="ks-fc-meta">${escapeHtml(metaLabel)}</span>` +
            `</span>` +
            `<button type="button" class="ks-fc-remove" data-ks-fc-remove="${escapeHtml(id)}" aria-label="Remove attachment" title="Remove">×</button>` +
          `</div>` +
          renderImageSectionsHtml(imageSections);
        observePhotoTiles(node);
      } else {
        node.className = 'ks-file-card ' + (type === 'folder' ? 'is-folder' : 'is-file');
        node.innerHTML = `
          <span class="ks-fc-icon">${iconSvg(kind)}</span>
          <span class="ks-fc-info">
            <span class="ks-fc-name">${escapeHtml(name)}</span>
            <span class="ks-fc-meta">${escapeHtml(metaLabel)}</span>
          </span>
          <button type="button" class="ks-fc-remove" data-ks-fc-remove="${escapeHtml(id)}" aria-label="Remove attachment" title="Remove">×</button>
        `;

        // Bind thumbnail preview if single image file
        if (type === 'file' && rec && rec.thumbKey) {
          downloadThumbBlob(rec).then((blob) => {
            if (!blob || !node.isConnected) return;
            const ic = node.querySelector('.ks-fc-icon');
            if (!ic) return;
            const url = URL.createObjectURL(blob);
            const img = doc().createElement('img');
            const revokeUrl = () => { try { URL.revokeObjectURL(url); } catch (e) {} };
            img.onload = revokeUrl;
            img.onerror = revokeUrl;
            img.alt = '';
            img.className = 'ks-fc-thumb';
            img.src = url;
            ic.innerHTML = '';
            ic.appendChild(img);
          }).catch(() => {});
        }
      }

      if (!node._ksFileBound) {
        node._ksFileBound = true;
        node.addEventListener('click', (ev) => {
          const curId = node.getAttribute('data-id') || '';
          const curType = node.getAttribute('data-type') || 'file';
          const curName = node.getAttribute('data-name') || (curType === 'folder' ? 'Folder' : 'File');

          const rmBtn = ev.target.closest('[data-ks-fc-remove]');
          if (rmBtn) {
            ev.preventDefault();
            ev.stopPropagation();
            const label = curType === 'folder' ? `Remove folder "${curName}" and its contents from this note?` : `Remove "${curName}" from this note?`;
            if (!root.confirm(label)) return;
            deleteTree(curId).catch(() => {});
            node.remove();
            if (typeof onDeleteFromNoteCb === 'function') onDeleteFromNoteCb(curId);
            return;
          }

          const tile = ev.target.closest('.ks-fg-tile[data-file-id]');
          if (tile) {
            ev.preventDefault();
            ev.stopPropagation();
            const fid = tile.getAttribute('data-file-id');
            const imgRec = fid ? itemsById.get(fid) : null;
            if (imgRec) openFileViewer(imgRec);
            return;
          }

          const secHead = ev.target.closest('.ks-fg-sec-head[data-folder-id]');
          if (secHead) {
            ev.preventDefault();
            ev.stopPropagation();
            const subId = secHead.getAttribute('data-folder-id') || curId;
            const latest = itemsById.get(curId);
            openFolderBrowser(subId, noteId || (latest && latest.noteId) || null);
            return;
          }

          ev.preventDefault();
          ev.stopPropagation();
          const latest = itemsById.get(curId);
          if (curType === 'folder') {
            openFolderBrowser(curId, noteId || (latest && latest.noteId) || null);
          } else if (latest) {
            openFileViewer(latest);
          } else {
            say('Fetching file info…');
            syncMetaFromB2().then(() => {
              const found = itemsById.get(curId);
              if (found) openFileViewer(found);
              else say('File not found on Backblaze B2.');
            });
          }
        });
      }
    });
  }

  /* ------------------------------------------------------------ UI Wiring */

  function wire() {
    if (wired) return;
    wired = true;

    const btnViewerClose = el('btn-file-viewer-close');
    if (btnViewerClose) btnViewerClose.addEventListener('click', closeViewer);

    const btnFbClose = el('btn-folder-browser-close');
    if (btnFbClose) btnFbClose.addEventListener('click', closeFolderBrowser);

    const fbCrumbs = el('folder-browser-breadcrumbs');
    if (fbCrumbs) {
      fbCrumbs.addEventListener('click', (ev) => {
        const b = ev.target.closest('.files-crumb');
        if (!b) return;
        browserCurrentFolderId = b.getAttribute('data-fid') || browserRootFolderId;
        renderFolderBrowser();
      });
    }

    const fbGrid = el('folder-browser-grid');
    if (fbGrid) {
      fbGrid.addEventListener('click', async (ev) => {
        const tile = ev.target.closest('.ks-fg-tile[data-file-id]');
        if (tile) {
          const fid = tile.getAttribute('data-file-id');
          const imgRec = fid ? itemsById.get(fid) : null;
          if (imgRec) openFileViewer(imgRec);
          return;
        }
        const secHead = ev.target.closest('.ks-fg-sec-head[data-folder-id]');
        if (secHead) {
          const subId = secHead.getAttribute('data-folder-id');
          if (subId && subId !== browserCurrentFolderId) {
            browserCurrentFolderId = subId;
            renderFolderBrowser();
          }
          return;
        }
        const item = ev.target.closest('.files-item');
        if (!item) return;
        const id = item.getAttribute('data-id');
        const type = item.getAttribute('data-type');
        const actBtn = ev.target.closest('[data-act]');
        const rec = itemsById.get(id);
        if (!rec) return;

        if (actBtn) {
          ev.stopPropagation();
          const act = actBtn.getAttribute('data-act');
          if (act === 'rename') {
            const nn = root.prompt('Rename:', rec.name);
            if (nn && nn.trim()) {
              await renameItem(id, nn.trim());
              renderFolderBrowser();
            }
          } else if (act === 'delete') {
            const msg = type === 'folder'
              ? `Delete folder "${rec.name}" and everything inside it?`
              : `Delete "${rec.name}"?`;
            if (!root.confirm(msg)) return;
            await deleteTree(id);
            doc().querySelectorAll(`ks-file[data-id="${CSS.escape(id)}"]`).forEach((card) => card.remove());
            if (typeof onDeleteFromNoteCb === 'function') onDeleteFromNoteCb(id);
            renderFolderBrowser();
          }
          return;
        }

        if (type === 'folder') {
          browserCurrentFolderId = id;
          renderFolderBrowser();
        } else {
          openFileViewer(rec);
        }
      });
    }

    // Buttons inside Folder Browser modal to add more files/subfolders into the current subfolder
    const fbAddFiles = el('btn-fb-add-files');
    const fbAddFolder = el('btn-fb-add-folder');
    const fbNewFolder = el('btn-fb-new-folder');
    const fbPickFiles = el('input-fb-files');
    const fbPickFolder = el('input-fb-folder');

    if (fbAddFiles && fbPickFiles) fbAddFiles.addEventListener('click', () => fbPickFiles.click());
    if (fbPickFiles) {
      fbPickFiles.addEventListener('change', () => {
        const list = fbPickFiles.files;
        uploadFilesForNote(list, false, browserCurrentFolderId, browserNoteId).finally(() => { fbPickFiles.value = ''; });
      });
    }
    if (fbAddFolder && fbPickFolder) {
      fbAddFolder.addEventListener('click', async () => {
        if (isNative()) {
          const picked = await root.KSNative.pickFolder();
          if (picked && picked.length) await uploadFilesForNote(picked, true, browserCurrentFolderId, browserNoteId);
          return;
        }
        fbPickFolder.click();
      });
    }
    if (fbPickFolder) {
      fbPickFolder.addEventListener('change', () => {
        const list = fbPickFolder.files;
        uploadFilesForNote(list, true, browserCurrentFolderId, browserNoteId).finally(() => { fbPickFolder.value = ''; });
      });
    }
    if (fbNewFolder) {
      fbNewFolder.addEventListener('click', async () => {
        const name = root.prompt('New subfolder name:');
        if (!name || !name.trim()) return;
        await ensureSubfolder(name.trim(), browserCurrentFolderId, browserNoteId);
        renderFolderBrowser();
      });
    }

    // Editor bottom-toolbar file/folder attachment button & picker sheet
    const btnEditorFiles = el('btn-add-file');
    const menu = el('attach-file-menu');
    const pickFiles = el('input-note-files');
    const pickFolder = el('input-note-folder');
    const optFiles = el('btn-pick-note-files');
    const optFolder = el('btn-pick-note-folder');
    const optCancel = el('btn-cancel-attach-file');

    const closeAttachMenu = () => {
      if (typeof root.hide === 'function') root.hide('attach-file-menu');
      else if (menu) menu.classList.add('hidden');
    };
    if (btnEditorFiles && menu) {
      btnEditorFiles.addEventListener('click', () => {
        if (typeof root.show === 'function') root.show('attach-file-menu');
        else menu.classList.remove('hidden');
      });
    }
    if (optCancel && menu) optCancel.addEventListener('click', closeAttachMenu);
    if (menu) menu.addEventListener('click', (e) => { if (e.target === menu) closeAttachMenu(); });

    if (optFiles && pickFiles) {
      optFiles.addEventListener('click', () => {
        closeAttachMenu();
        pickFiles.click();
      });
    }
    if (pickFiles) {
      pickFiles.addEventListener('change', () => {
        const nid = typeof getCurrentNoteIdCb === 'function' ? getCurrentNoteIdCb() : null;
        const list = pickFiles.files;
        uploadFilesForNote(list, false, null, nid).finally(() => { pickFiles.value = ''; });
      });
    }

    if (optFolder && pickFolder) {
      optFolder.addEventListener('click', async () => {
        closeAttachMenu();
        const nid = typeof getCurrentNoteIdCb === 'function' ? getCurrentNoteIdCb() : null;
        if (isNative()) {
          const picked = await root.KSNative.pickFolder();
          if (picked && picked.length) await uploadFilesForNote(picked, true, null, nid);
          return;
        }
        pickFolder.click();
      });
    }
    if (pickFolder) {
      pickFolder.addEventListener('change', () => {
        const nid = typeof getCurrentNoteIdCb === 'function' ? getCurrentNoteIdCb() : null;
        const list = pickFolder.files;
        uploadFilesForNote(list, true, null, nid).finally(() => { pickFolder.value = ''; });
      });
    }
    const fbCancel = el('files-folder-upload-cancel');
    if (fbCancel) fbCancel.addEventListener('click', () => cancelUpload());
    const actCancel = el('editor-activity-cancel');
    if (actCancel) actCancel.addEventListener('click', () => cancelUpload());
  }

  function init(opts) {
    const o = opts || {};
    onInsertIntoNoteCb = o.onInsertIntoNote || null;
    onCreatePlaceholderCb = o.onCreatePlaceholder || null;
    onDeleteFromNoteCb = o.onDeleteFromNote || null;
    getCurrentNoteIdCb = o.getCurrentNoteId || null;
    wire();
    loadLocalMeta().then(() => {
      syncMetaFromB2().catch(() => {});
    }).catch(() => {});
  }

  root.KSFiles = {
    FILE_ID_RE,
    init,
    hydrateInNote,
    openFolderBrowser,
    closeFolderBrowser,
    openFileViewer,
    closeViewer,
    syncMetaFromB2,
    unlockNoteFiles,
    uploadFilesForNote,
    cancelUpload,
    isUploading: () => busyUpload,
    deleteTree,
    deleteForNote: async (noteId) => {
      if (!noteId) return;
      const roots = [];
      for (const r of itemsById.values()) {
        if (r && r.noteId === noteId && !r.parentId) roots.push(r.id);
      }
      for (const id of roots) await deleteTree(id).catch(() => {});
      const lockedIds = [];
      for (const [id, env] of lockedEnvelopes.entries()) {
        if (env && env.noteId === noteId) lockedIds.push(id);
      }
      if (lockedIds.length) {
        for (const id of lockedIds) lockedEnvelopes.delete(id);
        await metaDeleteMany(lockedIds).catch(() => {});
        if (b2Ready() && root.navigator.onLine) {
          const B = root.KSB2;
          for (const id of lockedIds) {
            await B.deleteObject(metaKey(id)).catch(() => {});
            await B.deleteObject(thumbKeyFor(id)).catch(() => {});
            const parts = await B.listAll(DATA_PREFIX + id + '.').catch(() => []);
            for (const p of (parts || [])) await B.deleteObject(p.key).catch(() => {});
          }
        } else {
          const pending = getPendingDeletes();
          for (const id of lockedIds) pending.add(id);
          savePendingDeletes(pending);
        }
      }
    },
    clearCache,
    clearNativeCache,
    purgeLockedEnvelopes,
    sweepOrphanDataParts: async function () {
      if (!b2Ready() || !root.navigator.onLine) return 0;
      const B = root.KSB2;
      const cutoff = Date.now() - 60 * 60 * 1000;
      let removed = 0;
      try {
        const objs = await B.listAll(DATA_PREFIX);
        for (const o of (objs || [])) {
          const m = /^files\/data\/([a-f0-9]+)\.\d+$/.exec(o.key || '');
          if (!m) continue;
          if (itemsById.has(m[1]) || lockedEnvelopes.has(m[1])) continue;
          if (o.modified && o.modified > cutoff) continue;
          await B.deleteObject(o.key).catch(() => {});
          removed++;
        }
      } catch (e) {}
      return removed;
    },
    prefetchForOffline: async function (opts) {
      const o = opts || {};
      await syncMetaFromB2().catch(() => {});
      for (const rec of itemsById.values()) {
        if (o.shouldStop && o.shouldStop()) return;
        if (!rec || rec.type !== 'file' || rec._encMode === 'note') continue;
        if ((rec.size || 0) > 25 * 1024 * 1024 && !isNative()) continue;
        try { await downloadFileBlob(rec); } catch (e) {}
      }
    },
    closeDB,
    getItem: (id) => itemsById.get(id) || null,
    noteStorageStats() {
      const byNoteId = new Map();
      let totalBytes = 0;
      let totalCount = 0;
      let previewBytes = 0;
      let previewCount = 0;
      let lockedUnknown = 0;
      for (const r of itemsById.values()) {
        if (!r || r.type !== 'file') continue;
        const sz = Number(r.size) || 0;
        const psz = (r.preview && Array.isArray(r.preview.parts) && r.preview.parts.length > 0) ? (Number(r.preview.size) || 0) : 0;
        totalBytes += sz;
        totalCount++;
        if (psz > 0) {
          previewBytes += psz;
          previewCount++;
        }
        if (r.noteId) {
          let cur = byNoteId.get(r.noteId);
          if (!cur) { cur = { bytes: 0, count: 0, previewBytes: 0, previewCount: 0 }; byNoteId.set(r.noteId, cur); }
          cur.bytes += sz;
          cur.count++;
          if (psz > 0) {
            cur.previewBytes += psz;
            cur.previewCount++;
          }
        }
      }
      for (const env of lockedEnvelopes.values()) {
        if (!env || !env.id || itemsById.has(env.id)) continue;
        lockedUnknown++;
      }
      return { byNoteId, totalBytes, totalCount, previewBytes, previewCount, lockedUnknown };
    },
    folderStats,
    fmtBytes,
  };
})(typeof window !== 'undefined' ? window : self);
