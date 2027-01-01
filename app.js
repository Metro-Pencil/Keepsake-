/* Keepsake — app.js
 * A private notebook with per-note quick locks and time locks.
 * No build step, no framework — plain DOM + fetch, meant to be read top to bottom.
 */

/* ---------------------------------------------------------------------
 * Crypto core
 * ------------------------------------------------------------------- */

const SEP = '\u241F'; // unit separator — combines password1 + password2 for time-locked notes
const PBKDF2_ITERATIONS = 600000;
const LEGACY_PBKDF2_ITERATIONS = 250000;

function bytesToB64(bytes) {
  if (bytes.toBase64) return bytes.toBase64(); // native, where the browser has it
  // Build the binary string in chunks: one-character-at-a-time concatenation
  // over a multi-megabyte note was a measurable slice of every save and open.
  let binary = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

function b64ToBytes(str) {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(str);
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function randomBytes(len) {
  return crypto.getRandomValues(new Uint8Array(len));
}

// Password 2: a random secret Keepsake generates for time-locked notes.
// Not shown in the normal lock UI; stored in vault/{id}.txt in your bucket and included in exported note files.
function generateSecondPassword() {
  return bytesToB64(randomBytes(24));
}

function combine(password1, password2) {
  return password2 ? password1 + SEP + password2 : password1;
}

async function deriveKey(passphrase, saltBytes, iterations = PBKDF2_ITERATIONS) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptNote(passphrase, noteObj) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveKey(passphrase, salt, PBKDF2_ITERATIONS);
  const enc = new TextEncoder();
  const plaintext = enc.encode(JSON.stringify(noteObj));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
  return { v: 2, iter: PBKDF2_ITERATIONS, salt: bytesToB64(salt), iv: bytesToB64(iv), ciphertext: bytesToB64(new Uint8Array(ciphertext)) };
}

async function decryptNote(passphrase, record) {
  const iter = Number.isFinite(record.iter) && record.iter > 0 ? record.iter : LEGACY_PBKDF2_ITERATIONS;
  const salt = b64ToBytes(record.salt);
  const iv = b64ToBytes(record.iv);
  const key = await deriveKey(passphrase, salt, iter);
  const ciphertext = b64ToBytes(record.ciphertext);
  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  } catch (e) {
    const err = new Error('Wrong password.');
    err.isDecryptError = true;
    throw err;
  }
  try {
    return JSON.parse(new TextDecoder().decode(plaintext));
  } catch (e) {
    const err = new Error('This note’s decrypted content is corrupted and could not be parsed.');
    err.isCorruptNote = true;
    throw err;
  }
}

/* ---------------------------------------------------------------------
 * Config + API client
 * ------------------------------------------------------------------- */

// Every photo and audio you add is first offered as Original or Compressed (see askMediaQuality).
// These presets only decide how strong "Compressed" is (Settings -> Compressed quality). A locked
// note stores everything about a third larger again (encryption is kept as text).
const PHOTO_QUALITY = {
  standard: { label: 'Standard', maxDim: 1600, quality: 0.82, hint: 'Resized to 1600px. Roughly 0.3\u20130.7 MB per photo.' },
  high:     { label: 'High',     maxDim: 2560, quality: 0.92, hint: 'Resized to 2560px, light compression. Roughly 1\u20132.5 MB per photo.' },
};
const AUDIO_QUALITY = {
  standard: { label: 'Standard', bps: 64000,  hint: 'Clear for voice. About 0.5 MB per minute.' },
  high:     { label: 'High',     bps: 128000, hint: 'Good for voice and music. About 1 MB per minute.' },
  max:      { label: 'Original', bps: 256000, hint: 'Recorded with no mic processing at the highest quality the browser offers. About 2 MB per minute.' },
};

function safeLsGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
function safeLsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } }
const Config = {
  configured() { return !!(window.KSB2 && KSB2.config.configured()); },
  photoQuality() { const v = safeLsGet('ks_photoQuality'); return v === 'standard' || v === 'high' ? v : 'high'; },
  setPhotoQuality(v) { safeLsSet('ks_photoQuality', v); },
  audioQuality() { const v = safeLsGet('ks_audioQuality'); return v === 'standard' || v === 'high' ? v : 'high'; },
  setAudioQuality(v) { safeLsSet('ks_audioQuality', v); },
  videoQuality() { const v = safeLsGet('ks_videoQuality'); return v === 'standard' || v === 'high' ? v : 'standard'; },
  setVideoQuality(v) { safeLsSet('ks_videoQuality', v); },
  // Backblaze B2's free plan includes 10 GB. Change it in Settings if your plan is different.
  storageLimitMB() { const n = Number(safeLsGet('ks_storageLimitMB')); return n >= 50 ? n : 10000; },
  setStorageLimitMB(n) { safeLsSet('ks_storageLimitMB', String(Math.round(n))); },
};

// Asks the device not to dim and sleep the screen while something long is running (compressing a video, sending
// its parts). A phone that falls asleep in the middle is what makes big uploads fragile. Best effort: browsers
// without the Wake Lock API simply carry on, and the upload still resumes from the next part if it is cut.
const KeepAwake = {
  lock: null, count: 0, uploadHold: false, pending: false, timer: 0,
  wanted() { return this.count > 0 || this.uploadHold; },
  isActive() { return !!this.lock; },
  startHeartbeat() {
    if (this.timer) return;
    this.timer = setInterval(() => {
      if (!this.wanted()) { this.stopHeartbeat(); return; }
      if (!this.lock && document.visibilityState === 'visible') this.request();
    }, 15000);
  },
  stopHeartbeat() {
    if (!this.timer) return;
    clearInterval(this.timer);
    this.timer = 0;
  },
  releaseIfIdle() {
    if (this.wanted()) return;
    this.stopHeartbeat();
    if (this.lock) {
      const l = this.lock;
      this.lock = null;
      l.release().catch(() => {});
    }
  },
  async request() {
    if (this.lock || this.pending || !this.wanted() || !navigator.wakeLock || document.visibilityState !== 'visible') return;
    this.pending = true;
    try {
      const sentinel = await navigator.wakeLock.request('screen');
      if (!this.wanted()) { sentinel.release().catch(() => {}); return; }
      this.lock = sentinel;
      this.startHeartbeat();
      sentinel.addEventListener('release', () => {
        if (this.lock === sentinel) this.lock = null;
        if (this.wanted() && document.visibilityState === 'visible') {
          setTimeout(() => { this.request(); }, 250);
        }
      });
      if (typeof scheduleSyncRender === 'function' && typeof SyncJobs !== 'undefined' && SyncJobs.size) {
        scheduleSyncRender();
      }
    } catch (e) { /* refused (low battery, say): will retry on next visibility/focus/heartbeat */ }
    finally { this.pending = false; }
  },
  acquire() {
    this.count++;
    this.startHeartbeat();
    return this.request();
  },
  release() {
    this.count = Math.max(0, this.count - 1);
    this.releaseIfIdle();
  },
  syncUploadHold() {
    const busy =
      (typeof SyncJobs !== 'undefined' && SyncJobs.size > 0) ||
      (typeof ksHasAnyActiveUploads === 'function' && ksHasAnyActiveUploads()) ||
      (window.KSFiles && typeof window.KSFiles.isUploading === 'function' && window.KSFiles.isUploading());
    this.uploadHold = !!busy;
    if (this.uploadHold) {
      this.startHeartbeat();
      this.request();
    } else {
      this.releaseIfIdle();
    }
  },
};
window.KeepAwake = KeepAwake;
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') KeepAwake.request(); });
window.addEventListener('focus', () => { if (KeepAwake.wanted()) KeepAwake.request(); });
window.addEventListener('pageshow', () => { if (KeepAwake.wanted()) KeepAwake.request(); });

// The app's whole view of storage. Everything lives in your Backblaze B2 bucket (see b2.js);
// photos and audio are separate files there (see media.js).
const API = {
  listNotes() { return KSB2.listNotes(); },
  getNote(id) { return KSB2.getNote(id); },
  // Always a save to a client-generated id. There's no separate "create" call: a note's first
  // save and every save after it go through the same idempotent path, so retrying a save that
  // looked like it failed can never create a duplicate note \u2014 it just overwrites the same one.
  // Photos and audio go up first; the note itself \u2014 by then just text and references \u2014 follows.
  // Both the editor's saves and the offline queue come through here, so a queued note uploads
  // its media too.
  // Photos and audio are sent one file at a time, each checked against the bucket before the next
  // starts. `report` (optional) hears about every step: onPlan, onFileStart, onFileProgress,
  // onFileDone, onText.
  async saveNote(id, payload, report) {
    const r = report || {};
    KeepAwake.acquire();
    try {
      if (payload && payload.mediaKeep && payload.mediaKeep.length && window.KSMedia) {
        const up = await KSMedia.uploadPending(id, payload.mediaKeep, {
          sizes: payload.mediaSizes,
          onPlan: r.onPlan, onFileStart: r.onFileStart, onFileProgress: r.onFileProgress, onFileDone: r.onFileDone,
          shouldYield: r.shouldYield,
        });
        if (up && up.yielded) return { yielded: true };
      }
      if (r.shouldYield && r.shouldYield()) return { yielded: true };
      if (r.onText) r.onText('active', 0);
      const out = await KSB2.saveNote(id, payload, r.onText ? (f) => r.onText('active', f) : null);
      if (r.onText) r.onText('done', 1);
      return out;
    } finally {
      KeepAwake.release();
    }
  },
  deleteNote(id) { return KSB2.deleteNote(id); },
  getVault(id) { return KSB2.getVault(id); },
  exportNote(id) { return KSB2.exportNote(id); },
};

/* ---------------------------------------------------------------------
 * Image handling — resize/compress before it ever leaves the device
 * ------------------------------------------------------------------- */

function loadImageFromFile(file) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
    img.onerror = (e) => { URL.revokeObjectURL(url); reject(e); };
    img.src = url;
  });
}

async function fileToCompressedDataURL(file, maxDim = 1600, quality = 0.82) {
  const img = await loadImageFromFile(file);
  let { width, height } = img;
  if (!width || !height) throw new Error('Image has no valid dimensions');
  if (width > maxDim || height > maxDim) {
    const scale = maxDim / Math.max(width, height);
    width = Math.round(width * scale);
    height = Math.round(height * scale);
  }
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  // JPEG has no alpha: without a backdrop, transparent areas (PNG logos,
  // screenshots, stickers) come out solid black.
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, width, height);
  ctx.drawImage(img, 0, 0, width, height);
  return canvas.toDataURL('image/jpeg', quality);
}

function readFileAsDataURL(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result);
    r.onerror = () => reject(r.error);
    r.readAsDataURL(file);
  });
}

// Stores a photo the way the person chose in the Original / Compressed prompt. "Original" keeps
// the file's own bytes (after checking this browser can actually display it); "compressed"
// uses the strength set in Settings.
async function fileToStoredDataURL(file, mode) {
  if (mode === 'original') {
    await loadImageFromFile(file);
    let url = await readFileAsDataURL(file);
    // Some files arrive with no type at all; a note only reopens photos whose data: URL says image/...
    if (!/^data:image\//.test(url)) {
      const ext = ((/\.([a-z0-9]+)$/i.exec(file.name) || [])[1] || '').toLowerCase();
      const guess = { png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', heic: 'image/heic', heif: 'image/heif', bmp: 'image/bmp' }[ext] || 'image/jpeg';
      url = url.replace(/^data:[^;,]*/, 'data:' + guess);
    }
    return url;
  }
  const q = PHOTO_QUALITY[Config.photoQuality()];
  return fileToCompressedDataURL(file, q.maxDim, q.quality);
}

/* ---------------------------------------------------------------------
 * Size limits. A note is its written part (text, formatting, drawing) plus its photos and audio,
 * which are separate files in the bucket (media.js). The figure shown at the top of the editor is
 * the WHOLE note \u2014 all of that added up \u2014 against the one limit that really applies to it.
 *     1 GB  the most one note may carry in total (photos and audio are externalized via media.js).
 *    90 MB  the most one photo or clip may be.
 *    25 MB  the most the written part alone may take (it is saved as one file and re-sent whole).
 *   300 MB  from here a note is slower to open for the first time on a new device or on mobile data.
 *   700 MB  from here you are close to the limit.
 * ------------------------------------------------------------------- */
const MB = 1024 * 1024;
const NOTE_TOTAL_LIMIT = 1024 * MB;
const NOTE_HEAVY_BYTES = 300 * MB;
const NOTE_DANGER_BYTES = 700 * MB;
const NOTE_TEXT_LIMIT = 25 * MB;
const MEDIA_ITEM_MAX_BYTES = 90 * MB;
const NOTE_LIMIT_LABEL = '1 GB';
function limitWord() { return 'the ' + NOTE_LIMIT_LABEL + ' limit'; }
const STORAGE_WARN_RATIO = 0.7;
const STORAGE_DANGER_RATIO = 0.9;

// `total` is everything in the note; `content` is just its written part as it will be stored.
function noteSizeZone(total, content) {
  if (total > NOTE_TOTAL_LIMIT || (content || 0) > NOTE_TEXT_LIMIT) return 'over';
  if (total >= NOTE_DANGER_BYTES) return 'danger';
  if (total >= NOTE_HEAVY_BYTES) return 'heavy';
  return 'ok';
}

// What the note open in the editor will take up once saved — from string
// lengths, so it is cheap enough to run as you type. A locked note is bigger
// than its contents: the encrypted bytes are stored as base64 text.
function noteSizeBreakdown() {
  const body = document.getElementById('editor-body');
  // Measure only the written text and markup — never the hydrated <img src="data:..."> thumbnails
  // inside <ks-photo>, <ks-video>, or <ks-audio>, which are stripped to tiny tags on save.
  function measureBodyWrittenBytes(root) {
    let bytes = 0;
    const stack = [root];
    while (stack.length) {
      const node = stack.pop();
      for (let c = node.firstChild; c; c = c.nextSibling) {
        if (c.nodeType === 3) {
          bytes += utf8Len(c.nodeValue) * 2; // html + plain-text copy
        } else if (c.nodeType === 1) {
          const tag = c.tagName;
          if (tag === "KS-PHOTO" || tag === "KS-VIDEO" || tag === "KS-AUDIO") {
            bytes += 44; // serialized as <ks-photo data-id="..."></ks-photo>
          } else {
            bytes += tag.length * 2 + 5;
            if (c.firstChild) stack.push(c);
          }
        }
      }
    }
    return bytes;
  }
  const text = utf8Len(document.getElementById('editor-title').value) + measureBodyWrittenBytes(body);
  // Photos and audio: their real size (what the bucket stores). Only a short reference to each stays in the note itself.
  let photos = 0;
  const photoIds = photoIdsInBody();
  for (const id of photoIds) photos += estimateImageBytes(editorPhotos[id]);
  let audio = 0;
  let clips = 0;
  const seen = new Set();
  body.querySelectorAll('ks-audio').forEach((el) => {
    const id = el.getAttribute('data-id');
    if (seen.has(id) || !editorAudio[id]) return;
    seen.add(id);
    audio += estimateImageBytes(editorAudio[id].data);
    clips++;
  });
  const drawing = inkEstimateBytes();
  // Videos are kept in parts and never held in memory, so they don't count toward the 150 MB (that limit is about
  // what the editor holds). Only the small record each leaves in the note (poster + list of parts) is part of the text.
  let videoBytes = 0;
  let videoRecords = 0;
  const videoIds = videoIdsInBody();
  for (const id of videoIds) {
    const v = editorVideos[id];
    videoBytes += KSVideo.storedBytes(v);
    videoRecords += (v.poster || '').length + v.parts.length * 130 + 300;
  }
  const refs = photoIds.length * 200 + clips * 260 + videoRecords;
  let content = 160 + text + refs + drawing; // the written part, as the note file will hold it
  const locked = lockIsActive();
  let lockExtra = 0;
  if (locked) {
    const encrypted = Math.ceil((content + 16) * 4 / 3) + 80; // encrypted data is stored as text, about a third bigger
    lockExtra = encrypted - content;
    content = encrypted;
  }
  let fileBytes = 0;
  let fileCount = 0;
  let fileItemTotal = 0;
  const _bodyForFiles = document.getElementById('editor-body');
  if (_bodyForFiles) {
    _bodyForFiles.querySelectorAll('ks-file[data-id]').forEach((el) => {
      fileCount++;
      const fid = el.getAttribute('data-id') || '';
      const ftype = el.getAttribute('data-type') || 'file';
      let sz = Number(el.getAttribute('data-size') || 0);
      let cnt = ftype === 'folder' ? Number(el.getAttribute('data-count') || 0) : 1;
      if (window.KSFiles && fid) {
        const rec = typeof KSFiles.getItem === 'function' ? KSFiles.getItem(fid) : null;
        if (rec) {
          if (rec.type === 'folder' && typeof KSFiles.folderStats === 'function') {
            const st = KSFiles.folderStats(fid);
            if (st) {
              sz = st.bytes || 0;
              cnt = st.files || st.totalItems || 0;
            }
          } else if (typeof rec.size === 'number') {
            sz = rec.size;
            cnt = 1;
          }
        }
      }
      if (Number.isFinite(sz) && sz > 0) fileBytes += sz;
      if (Number.isFinite(cnt) && cnt > 0) fileItemTotal += cnt;
    });
  }
  const media = photos + audio;
  return { text, photos, photoCount: photoIds.length, audio, clips, drawing, lockExtra, locked, content, media, total: content + media, videoBytes, videoCount: videoIds.length, fileBytes, fileCount, fileItemTotal };
}

// Fast, higher-coverage fingerprint of a large base64 string (length + two FNV-1a hashes
// across dense strides + head/tail), so edits are reliably detected without copying megabytes.
function mediaSig(str) {
  str = String(str || '');
  const len = str.length;
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  const step = Math.max(1, Math.floor(len / 512));
  for (let i = 0; i < len; i += step) {
    const c = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193);
    h2 = Math.imul(h2 ^ str.charCodeAt(len - 1 - i), 0x01000193);
  }
  return `${len}:${(h1 >>> 0).toString(36)}:${(h2 >>> 0).toString(36)}:${str.slice(0, 24)}:${str.slice(-24)}`;
}

// Identity of a snapshot's photos + audio — what decides "Saving photos…".
function mediaKey(snapshot) {
  const audio = snapshot.audio || {};
  const videos = snapshot.videos || {};
  return JSON.stringify([
    (snapshot.images || []).map(mediaSig),
    Object.keys(audio).sort().map((id) => id + '|' + mediaSig(audio[id].data) + '|' + (audio[id].dur || 0) + '|' + (audio[id].name || '')),
    Object.keys(videos).sort().map((id) => id + '|' + videos[id].base + '|' + videos[id].parts.length + '|' + (videos[id].enc ? 1 : 0) + '|' + (videos[id].name || '')),
  ]);
}

// Same as JSON.stringify(snapshot) for "has anything changed?" purposes, but
// with the big media fingerprinted instead of copied.
function snapshotKey(snapshot) {
  const audio = {};
  for (const id of Object.keys(snapshot.audio || {}).sort()) {
    audio[id] = mediaSig(snapshot.audio[id].data) + '|' + snapshot.audio[id].dur + '|' + snapshot.audio[id].name;
  }
  const videos = {};
  for (const id of Object.keys(snapshot.videos || {}).sort()) {
    const v = snapshot.videos[id];
    videos[id] = `${v.base}|${v.parts.length}|${v.enc ? 1 : 0}|${v.name}`;
  }
  const { baseRev, baseUpdatedAt, createdAt, forceOverwrite, _lazyManifest, _lazyMediaKey, ...contentSnap } = snapshot;
  return JSON.stringify({ ...contentSnap, images: (snapshot.images || []).map(mediaSig), audio, videos });
}

// Precise-enough byte size of one compressed photo, straight from its
// base64 data URL — used both for the per-photo size shown under each
// thumbnail/in the lightbox, and (summed) for the 25MB ceiling check above.
let editorMediaManifest = {};
let editorMediaKey = null;
const lazyPhotoUrls = new Map(); // ks-media:<name> -> full-res blob: URL

function isLazyPhotoRef(s) {
  return !!(window.KSMedia && KSMedia.isRef && KSMedia.isRef(s));
}

function estimateImageBytes(dataUrl) { // works for base64 data: URLs AND lazy ks-media: refs
  dataUrl = String(dataUrl || '');
  if (isLazyPhotoRef(dataUrl)) {
    const name = KSMedia.refName(dataUrl);
    const meta = editorMediaManifest && editorMediaManifest[name];
    return meta && Number.isFinite(meta.n) ? meta.n : 0;
  }
  const len = dataUrl.length - (dataUrl.indexOf(',') + 1);
  const padding = dataUrl.endsWith('==') ? 2 : dataUrl.endsWith('=') ? 1 : 0;
  return Math.max(0, Math.round((len * 3) / 4) - padding);
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return Math.round(bytes / 1024) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

/* ---------------------------------------------------------------------
 * Size accounting — how many bytes a note takes up in the bucket. Measured
 * from string lengths (photos and audio are base64 text), not by
 * serialising, so it is cheap enough to run while you type.
 * ------------------------------------------------------------------- */

function utf8Len(s) {
  s = String(s || '');
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xD800 && c <= 0xDBFF) { n += 4; i++; }
    else n += 3;
  }
  return n;
}

// The size of a content object as it is stored.
function contentStoredBytes(c) {
  if (!c) return 0;
  if (typeof c.ciphertext === 'string') {
    return c.ciphertext.length + String(c.salt || '').length + String(c.iv || '').length + 80;
  }
  let n = 160;
  n += utf8Len(c.title) + utf8Len(c.body) + utf8Len(c.html);
  for (const src of c.images || []) n += typeof src === 'string' ? src.length + 4 : 0;
  if (c.audio) for (const k in c.audio) n += (c.audio[k] && typeof c.audio[k].data === 'string' ? c.audio[k].data.length : 0) + 120;
  if (c.drawing && Array.isArray(c.drawing.strokes)) for (const s of c.drawing.strokes) n += (s.p ? s.p.length : 0) * 7 + 40;
  return n;
}

/* ---------------------------------------------------------------------
 * IndexedDB — one database. Light records and heavy records live in
 * SEPARATE stores, because IndexedDB can only read or write a record whole:
 * keeping a note's multi-megabyte content next to its title meant every
 * little update (a title, a password, a "last seen" stamp) re-read and
 * re-wrote all of it. That was the main reason opening a note felt slow.
 *
 *   drafts         - a same-device safety net for an *abrupt* close only
 *                    (crash, dead battery, a swiped-away tab). Cleared the
 *                    moment its content reaches the server OR the outbox.
 *   noteCache      - LIGHT: one small record per note — its metadata, the
 *                    cached locked title / second password, flags and sizes.
 *                    The grid renders from this alone.
 *   noteContent    - HEAVY: the note's content (encrypted or plain, exactly
 *                    as the server stores it). Touched only when a note is
 *                    opened, downloaded or its content actually changes.
 *   outbox         - LIGHT: { id, op, queuedAt } for every note with a local
 *                    change the server hasn't seen (a save or a delete).
 *   outboxPayload  - HEAVY: the exact PUT payload for a queued save.
 * ------------------------------------------------------------------- */

const KEEPSAKE_DB_NAME = 'keepsake-drafts'; // unchanged so existing installs upgrade in place
const KEEPSAKE_DB_VERSION = 3;
const DRAFT_STORE = 'drafts';
const NOTE_CACHE_STORE = 'noteCache';
const NOTE_CONTENT_STORE = 'noteContent';
const OUTBOX_STORE = 'outbox';
const OUTBOX_PAYLOAD_STORE = 'outboxPayload';

// One shared connection instead of opening a fresh one for every little read.
let dbPromise = null;

function migrateToV3(tx) {
  // v2 kept content inside the noteCache records and payloads inside outbox
  // records. Move the heavy part out, once, and leave a light record behind.
  const cache = tx.objectStore(NOTE_CACHE_STORE);
  const content = tx.objectStore(NOTE_CONTENT_STORE);
  const cacheCur = cache.openCursor();
  cacheCur.onerror = () => { try { tx.abort(); } catch (_) {} };
  cacheCur.onsuccess = (e) => {
    const cur = e.target.result;
    if (!cur) return;
    const v = cur.value || {};
    const light = { ...v, hasContent: !!v.content };
    if (v.content) {
      content.put({ id: v.id, content: v.content });
      light.bytes = contentStoredBytes(v.content);
    }
    if (v.vault) light.vaultUpdatedAt = v.meta ? v.meta.updatedAt : undefined;
    delete light.content;
    cur.update(light);
    cur.continue();
  };
  const outbox = tx.objectStore(OUTBOX_STORE);
  const payloads = tx.objectStore(OUTBOX_PAYLOAD_STORE);
  const outboxCur = outbox.openCursor();
  outboxCur.onerror = () => { try { tx.abort(); } catch (_) {} };
  outboxCur.onsuccess = (e) => {
    const cur = e.target.result;
    if (!cur) return;
    const v = cur.value || {};
    if (v.payload) payloads.put({ id: v.id, payload: v.payload });
    cur.update({ id: v.id, op: v.op, queuedAt: v.queuedAt });
    cur.continue();
  };
}

function openKeepsakeDB() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    if (!window.indexedDB) { dbPromise = null; reject(new Error('IndexedDB unavailable')); return; }
    const req = indexedDB.open(KEEPSAKE_DB_NAME, KEEPSAKE_DB_VERSION);
    req.onupgradeneeded = (ev) => {
      const db = req.result;
      for (const [name, keyPath] of [
        [DRAFT_STORE, 'id'], [NOTE_CACHE_STORE, 'id'], [NOTE_CONTENT_STORE, 'id'],
        [OUTBOX_STORE, 'id'], [OUTBOX_PAYLOAD_STORE, 'id'],
      ]) {
        if (!db.objectStoreNames.contains(name)) db.createObjectStore(name, { keyPath });
      }
      if (ev.oldVersion > 0 && ev.oldVersion < 3) migrateToV3(req.transaction);
    };
    req.onsuccess = () => {
      const db = req.result;
      db.onversionchange = () => { db.close(); dbPromise = null; };
      db.onclose = () => { dbPromise = null; };
      resolve(db);
    };
    req.onblocked = () => { dbPromise = null; reject(new Error('IndexedDB blocked by another tab')); };
    req.onerror = () => { dbPromise = null; reject(req.error); };
  });
  return dbPromise;
}

// Runs fn(tx) in one transaction and resolves when it has committed.
function idbRun(db, stores, mode, fn, _retried) {
  return new Promise((resolve, reject) => {
    let tx;
    try {
      tx = db.transaction(stores, mode);
    } catch (e) {
      if (!_retried && e && e.name === 'InvalidStateError') {
        dbPromise = null;
        openKeepsakeDB().then((freshDb) => idbRun(freshDb, stores, mode, fn, true)).then(resolve, reject);
        return;
      }
      reject(e);
      return;
    }
    let result;
    try { result = fn(tx); } catch (e) { try { tx.abort(); } catch (e2) { /* already done */ } reject(e); return; }
    tx.oncomplete = () => resolve(result);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error || new Error('Transaction aborted'));
  });
}

function idbPut(db, store, value) { return idbRun(db, store, 'readwrite', (tx) => { tx.objectStore(store).put(value); }); }
function idbDelete(db, store, key) { return idbRun(db, store, 'readwrite', (tx) => { tx.objectStore(store).delete(key); }); }
function idbPutMany(db, entries) {
  return idbRun(db, [...new Set(entries.map((e) => e[0]))], 'readwrite', (tx) => {
    for (const [store, value] of entries) tx.objectStore(store).put(value);
  });
}
function idbDeleteMany(db, entries) {
  return idbRun(db, [...new Set(entries.map((e) => e[0]))], 'readwrite', (tx) => {
    for (const [store, key] of entries) tx.objectStore(store).delete(key);
  });
}

function idbRequest(db, store, method, arg, _retried) {
  return new Promise((resolve, reject) => {
    let tx;
    try {
      tx = db.transaction(store, 'readonly');
    } catch (e) {
      if (!_retried && e && e.name === 'InvalidStateError') {
        dbPromise = null;
        openKeepsakeDB().then((freshDb) => idbRequest(freshDb, store, method, arg, true)).then(resolve, reject);
        return;
      }
      reject(e);
      return;
    }
    const req = tx.objectStore(store)[method](arg);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function idbGet(db, store, key) { return (await idbRequest(db, store, 'get', key)) || null; }
async function idbGetAll(db, store) { return (await idbRequest(db, store, 'getAll')) || []; }
async function idbGetAllKeys(db, store) { return (await idbRequest(db, store, 'getAllKeys')) || []; }

// A draft is written about once a second while you type. Photos and audio can add up to 1 GB, and
// IndexedDB can only replace a record whole - so they live in a second record of their own
// ("<id>#media") that is rewritten only when the photos/audio themselves change. Typing then rewrites
// a few kilobytes, not the whole note's media.
const DRAFT_MEDIA_SUFFIX = '#media';
function safeRandomUUID() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
  }
  return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2);
}
const CURRENT_SESSION_ID = safeRandomUUID();
const draftMediaSigs = new Map(); // note id -> signature of the media last written
const draftGen = new Map();       // note id -> monotonic generation to prevent save/clear races
let activeDraftBannerId = null;   // note id currently displayed in #draft-banner
let draftCheckSeq = 0;

async function saveLocalDraft(id, title, body, images, imageIds, html, drawing, audio, videos, lazyManifest) {
  if (!id) return;
  const gen = (draftGen.get(id) || 0) + 1;
  draftGen.set(id, gen);
  try {
    const db = await openKeepsakeDB();
    if (draftGen.get(id) !== gen) return;
    const sig = mediaKey({ images, audio, videos });
    const rec = { id, title, body, html, drawing, imageIds, mediaSig: sig, savedAt: Date.now(), sessionId: CURRENT_SESSION_ID };
    if (lazyManifest && Object.keys(lazyManifest).length) rec._lazyManifest = lazyManifest;
    const entries = [[DRAFT_STORE, rec]];
    if (draftMediaSigs.get(id) !== sig) entries.push([DRAFT_STORE, { id: id + DRAFT_MEDIA_SUFFIX, images, audio, videos }]);
    await idbPutMany(db, entries); // one transaction: the two records never disagree
    if (draftGen.get(id) === gen) draftMediaSigs.set(id, sig);
  } catch (e) {
    // Best-effort only — local caching should never interrupt the editor.
  }
}

function saveSnapshotAsDraft(noteId, snapshot) {
  if (!noteId || !snapshot) return;
  if (snapshot.lock && snapshot.lock.type !== 'none') return; // never store locked plaintext in drafts
  saveLocalDraft(
    noteId,
    snapshot.title || '',
    snapshot.body || '',
    snapshot.images || [],
    snapshot.imageIds || [],
    snapshot.html || '',
    snapshot.drawing || null,
    snapshot.audio || {},
    snapshot.videos || {},
    snapshot._lazyManifest || null
  );
}

async function loadLocalDraft(id) {
  try {
    const db = await openKeepsakeDB();
    const rec = await idbGet(db, DRAFT_STORE, id);
    if (!rec) return null;
    if (rec.mediaSig !== undefined) { // newer layout: photos and audio are in the companion record
      const media = await idbGet(db, DRAFT_STORE, id + DRAFT_MEDIA_SUFFIX);
      return { ...rec, images: media ? media.images || [] : [], audio: media ? media.audio : undefined, videos: media ? media.videos : undefined };
    }
    return rec; // older drafts kept everything in one record
  } catch (e) { return null; }
}

async function clearLocalDraft(id) {
  if (!id) return;
  draftGen.set(id, (draftGen.get(id) || 0) + 1);
  draftMediaSigs.delete(id);
  let hidBanner = false;
  if (activeDraftBannerId === id) {
    activeDraftBannerId = null;
    hidBanner = true;
    const banner = typeof document !== 'undefined' && document.getElementById('draft-banner');
    if (banner) banner.classList.add('hidden');
  }
  try {
    const db = await openKeepsakeDB();
    await idbDeleteMany(db, [[DRAFT_STORE, id], [DRAFT_STORE, id + DRAFT_MEDIA_SUFFIX]]);
  } catch (e) {
    // Worst case an orphaned draft lingers and gets offered for recovery
    // again later, which is harmless.
  }
  if (hidBanner && typeof checkForRecoverableDrafts === 'function') {
    checkForRecoverableDrafts().catch(() => {});
  }
}

async function listLocalDraftIds() {
  try {
    const db = await openKeepsakeDB();
    return (await idbGetAllKeys(db, DRAFT_STORE)).filter((k) => !String(k).endsWith(DRAFT_MEDIA_SUFFIX));
  } catch (e) { return []; }
}

/* ---------------------------------------------------------------------
 * Note cache — the local mirror every render/open/download reads from.
 * ------------------------------------------------------------------- */

// `lockedTitle` is the title of a locked note as last seen decrypted on this
// device (older notes have no title on the server). Pass undefined to keep
// whatever is already cached, a string to set it, or null to clear it.
// The bytes a note's photos, audio and videos take in the bucket, read off the lists the note keeps of them. Used to
// fill in a note whose metadata doesn't say (saved by an older version, or migrated), so Storage still counts it.
function contentMediaBytes(c) {
  if (!c || typeof c !== 'object') return 0;
  let n = 0;
  if (c.media && typeof c.media === 'object') {
    for (const k of Object.keys(c.media)) { const e = c.media[k]; if (e && Number.isFinite(e.n) && e.n > 0) n += e.n; }
  }
  if (c.videos && typeof c.videos === 'object') {
    for (const k of Object.keys(c.videos)) {
      const v = c.videos[k];
      if (v && Array.isArray(v.parts)) for (const p of v.parts) if (p && Number.isFinite(p.n) && p.n > 0) n += p.n;
    }
  }
  return n;
}

const localMutationTimes = new Map();

async function cacheNote(meta, content, lockedTitle, opts) {
  try {
    localMutationTimes.set(meta.id, Date.now());
    const db = await openKeepsakeDB();
    const found = contentMediaBytes(content);
    if (found > 0 && !(meta.mediaSize > 0)) meta = { ...meta, mediaSize: found };
    const bytes = contentStoredBytes(content);
    const localSaveAt = opts && Number.isFinite(opts.localSaveAt) ? opts.localSaveAt : null;
    await idbRun(db, [NOTE_CACHE_STORE, NOTE_CONTENT_STORE], 'readwrite', (tx) => {
      const metaStore = tx.objectStore(NOTE_CACHE_STORE);
      const contentStore = tx.objectStore(NOTE_CONTENT_STORE);
      const r = metaStore.get(meta.id);
      r.onsuccess = () => {
        const existing = r.result;
        const prevLocalSaveAt = existing && Number.isFinite(existing.lastLocalSaveAt) ? existing.lastLocalSaveAt : undefined;
        const nextLocalSaveAt = localSaveAt != null
          ? (prevLocalSaveAt != null ? Math.max(prevLocalSaveAt, localSaveAt) : localSaveAt)
          : prevLocalSaveAt;
        metaStore.put({
          id: meta.id,
          meta,
          contentUpdatedAt: meta.updatedAt,
          hasContent: true,
          bytes,
          lockedTitle: lockedTitle === undefined ? (existing ? existing.lockedTitle : undefined) : lockedTitle,
          vault: existing ? existing.vault : undefined,
          vaultUpdatedAt: existing ? existing.vaultUpdatedAt : undefined,
          lastLocalSaveAt: nextLocalSaveAt,
          cachedAt: Date.now(),
        });
        contentStore.put({ id: meta.id, content });
      };
    });
  } catch (e) { /* best-effort */ }
}

async function cacheNoteMetaOnly(meta) {
  try {
    const db = await openKeepsakeDB();
    let written = false;
    await idbRun(db, [NOTE_CACHE_STORE], 'readwrite', (tx) => {
      const metaStore = tx.objectStore(NOTE_CACHE_STORE);
      const r = metaStore.get(meta.id);
      r.onsuccess = () => {
        const existing = r.result;
        let nextMeta = meta;
        if (existing && existing.meta && existing.meta.mediaSize > 0 && !(nextMeta.mediaSize > 0) && existing.contentUpdatedAt === nextMeta.updatedAt) {
          nextMeta = { ...nextMeta, mediaSize: existing.meta.mediaSize };
        }
        if (existing && JSON.stringify(existing.meta) === JSON.stringify(nextMeta)) return;
        written = true;
        metaStore.put({
          id: nextMeta.id,
          meta: nextMeta,
          contentUpdatedAt: existing ? existing.contentUpdatedAt : undefined,
          hasContent: !!(existing && existing.hasContent),
          bytes: existing ? existing.bytes : undefined,
          lockedTitle: existing ? existing.lockedTitle : undefined,
          vault: existing ? existing.vault : undefined,
          vaultUpdatedAt: existing ? existing.vaultUpdatedAt : undefined,
          lastLocalSaveAt: existing ? existing.lastLocalSaveAt : undefined,
          cachedAt: Date.now(),
        });
      };
    });
    return written;
  } catch (e) { /* best-effort */ }
  return false;
}

// Remembers a locked note's title once it's been seen decrypted on this
// device (after unlocking it). No-op if the note isn't cached yet.
async function setLockedTitle(id, title) {
  try {
    const db = await openKeepsakeDB();
    let changed = false;
    await idbRun(db, NOTE_CACHE_STORE, 'readwrite', (tx) => {
      const st = tx.objectStore(NOTE_CACHE_STORE);
      const req = st.get(id);
      req.onsuccess = () => {
        const existing = req.result;
        if (!existing || existing.lockedTitle === title) return;
        changed = true;
        st.put({ ...existing, lockedTitle: title });
      };
    });
    if (changed) await rerenderFromLocal();
  } catch (e) { /* best-effort */ }
}

// Notes locked long ago were stored with title:null. Once any listed note shows a
// string there, it's worth re-saving old locked notes (when they're next opened)
// to give them a title.
function learnServerTitleSupport(metas) {
  if (metas.some((m) => m && m.lockType !== 'none' && typeof m.title === 'string')) {
    try { localStorage.setItem('ks_titlesOnServer', '1'); } catch (e) { /* private mode — harmless */ }
  }
}

// `forUpdatedAt` is the version of the note this second password belongs to,
// so a copy from before the note was re-locked elsewhere is never trusted.
async function cacheVault(id, password2, forUpdatedAt) {
  try {
    const db = await openKeepsakeDB();
    await idbRun(db, NOTE_CACHE_STORE, 'readwrite', (tx) => {
      const st = tx.objectStore(NOTE_CACHE_STORE);
      const req = st.get(id);
      req.onsuccess = () => {
        const existing = req.result;
        if (!existing) return; // no meta for this note yet — nothing to attach it to
        st.put({
          ...existing,
          vault: password2,
          vaultUpdatedAt: forUpdatedAt != null ? forUpdatedAt : (existing.meta ? existing.meta.updatedAt : undefined),
          cachedAt: Date.now(),
        });
      };
    });
  } catch (e) { /* best-effort */ }
}

// Light record only (no content) — cheap.
async function getCachedMeta(id) {
  try {
    const db = await openKeepsakeDB();
    return await idbGet(db, NOTE_CACHE_STORE, id);
  } catch (e) { return null; }
}

async function getCachedContent(id) {
  try {
    const db = await openKeepsakeDB();
    const rec = await idbGet(db, NOTE_CONTENT_STORE, id);
    return rec ? rec.content : null;
  } catch (e) { return null; }
}

// Light record + content, joined (downloads and offline fallbacks).
async function getCachedNote(id) {
  try {
    const [light, content] = await Promise.all([getCachedMeta(id), getCachedContent(id)]);
    return light ? { ...light, content } : null;
  } catch (e) { return null; }
}

// Light records only — never loads any note's content.
async function getAllCachedNotes() {
  try {
    const db = await openKeepsakeDB();
    return await idbGetAll(db, NOTE_CACHE_STORE);
  } catch (e) { return []; }
}

async function removeCachedNote(id) {
  try {
    const db = await openKeepsakeDB();
    await idbDeleteMany(db, [[NOTE_CACHE_STORE, id], [NOTE_CONTENT_STORE, id]]);
  } catch (e) { /* best-effort */ }
  if (window.KSMedia) { try { await KSMedia.dropNote(id); } catch (e) { /* best-effort */ } }
}

// The list the grid actually renders: every cached note's metadata, flagged
// _pending when it has a queued-but-not-yet-synced change, with the size we
// know for it (from the server if it says, else measured from the cached copy).
// Notes this device may show. A master can switch normal notes, or locked notes, off for a device (devices.js);
// what the device was told is remembered, so this holds from the first instant of a start and with no connection.
function accessNow() { return window.KSDevices ? KSDevices.access() : { notes: true, locked: true, known: true }; }
function noteAllowed(meta) { return !window.KSDevices || KSDevices.allows(meta); }

async function buildNotesCacheFromLocal() {
  const [cachedAll, outboxIds] = await Promise.all([getAllCachedNotes(), getOutboxIds()]);
  const cached = cachedAll.filter((c) => noteAllowed(c.meta));
  const pending = new Set(outboxIds);
  const metas = cached.map((c) => ({
    ...c.meta,
    _pending: pending.has(c.id),
    _lockedTitle: c.lockedTitle || '',
    _bytes: typeof c.meta.size === 'number' ? c.meta.size : (typeof c.bytes === 'number' ? c.bytes : null),
    _media: typeof c.meta.mediaSize === 'number' ? c.meta.mediaSize : 0, // photos + audio held in Backblaze
  }));
  metas.sort((x, y) => ((y.createdAt || y.updatedAt || 0) - (x.createdAt || x.updatedAt || 0)) || String(y.id || '').localeCompare(String(x.id || '')));
  return metas;
}

/* ---------------------------------------------------------------------
 * Outbox — notes with a save or delete the server hasn't seen yet.
 * ------------------------------------------------------------------- */

// `info` (saves only) = { title, batch } where batch is { fileName: 'photo' | 'audio' } for the
// photos/audio that were still waiting to upload. It is carried over from an earlier queued save of
// the same note, so "43 of 100 photos" stays true across edits and across closing the app.
let lastOutboxQueuedAt = 0;

// Resolves with a unique monotonic queuedAt stamp (0 if it could not be written or was blocked by a queued delete).
async function queueOutbox(id, op, payload, info) {
  const queuedAt = Math.max(Date.now() * 1000, lastOutboxQueuedAt + 1);
  lastOutboxQueuedAt = queuedAt;
  let blockedByDelete = false;
  try {
    const db = await openKeepsakeDB();
    localMutationTimes.set(id, Date.now());
    await idbRun(db, [OUTBOX_STORE, OUTBOX_PAYLOAD_STORE], 'readwrite', (tx) => {
      const outStore = tx.objectStore(OUTBOX_STORE);
      const payloads = tx.objectStore(OUTBOX_PAYLOAD_STORE);
      const r = outStore.get(id);
      r.onsuccess = () => {
        const prev = r.result;
        // Atomic TOCTOU guard: never overwrite a queued 'delete' with a 'save'.
        if (op === 'save' && prev && prev.op === 'delete') { blockedByDelete = true; return; }
        let batch = {};
        if (op === 'save' && info && info.batch) {
          const keep = new Set((payload && payload.mediaKeep) || []);
          if (prev && prev.batch) for (const name of Object.keys(prev.batch)) if (keep.has(name)) batch[name] = prev.batch[name];
          Object.assign(batch, info.batch);
        }
        const rec = { id, op, queuedAt };
        if (op === 'save' && info) { rec.title = String(info.title || '').slice(0, 120); rec.batch = batch; }
        outStore.put(rec);
        if (op === 'save' && payload) payloads.put({ id, payload }); else payloads.delete(id);
      };
    });
  } catch (e) { await refreshOutboxCount(); return 0; }
  await refreshOutboxCount();
  return blockedByDelete ? 0 : queuedAt;
}

async function clearOutbox(id) {
  try {
    const db = await openKeepsakeDB();
    await idbDeleteMany(db, [[OUTBOX_STORE, id], [OUTBOX_PAYLOAD_STORE, id]]);
  } catch (e) { /* best-effort */ }
  await refreshOutboxCount();
}

// Clears the entry only if it is still the one this save wrote. A newer edit that replaced it
// in the meantime stays queued.
async function clearOutboxIfCurrent(id, queuedAt) {
  if (!queuedAt) return false;
  let cleared = false;
  try {
    const db = await openKeepsakeDB();
    await idbRun(db, [OUTBOX_STORE, OUTBOX_PAYLOAD_STORE], 'readwrite', (tx) => {
      const outStore = tx.objectStore(OUTBOX_STORE);
      const payloads = tx.objectStore(OUTBOX_PAYLOAD_STORE);
      const r = outStore.get(id);
      r.onsuccess = () => {
        const cur = r.result;
        if (cur && cur.queuedAt !== queuedAt) return;
        outStore.delete(id);
        payloads.delete(id);
        cleared = true;
      };
    });
  } catch (e) { return false; }
  if (cleared) await refreshOutboxCount();
  return cleared;
}

async function getOutbox() { // light entries only: { id, op, queuedAt }
  try {
    const db = await openKeepsakeDB();
    return await idbGetAll(db, OUTBOX_STORE);
  } catch (e) { return []; }
}

async function getOutboxIds() {
  try {
    const db = await openKeepsakeDB();
    return await idbGetAllKeys(db, OUTBOX_STORE);
  } catch (e) { return []; }
}

async function getOutboxItem(id) {
  try {
    const db = await openKeepsakeDB();
    return await idbGet(db, OUTBOX_STORE, id);
  } catch (e) { return null; }
}

async function getOutboxPayload(id) {
  const db = await openKeepsakeDB();
  const rec = await idbGet(db, OUTBOX_PAYLOAD_STORE, id);
  return rec ? rec.payload : null;
}

/* ---------------------------------------------------------------------
 * Small helpers
 * ------------------------------------------------------------------- */

function escapeHTML(str) {
  return String(str || '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function fmtDate(ts) {
  if (!ts) return '';
  return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function fmtDateTime(ts) {
  if (!ts) return '';
  return new Date(ts).toLocaleString(undefined, {
    month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit',
  });
}

// Time-locked notes are judged by Backblaze's clock (kept in step by b2.js); everything else
// in the app uses the phone's clock. Falls back to the phone's if the server was never reached.
function lockNow() { return window.KSB2 ? KSB2.clock.now() : Date.now(); }

function fmtCountdown(unlockAt) {
  let diff = unlockAt - lockNow();
  if (diff <= 0) return null;
  const days = Math.floor(diff / 86400000); diff -= days * 86400000;
  const hours = Math.floor(diff / 3600000); diff -= hours * 3600000;
  const mins = Math.floor(diff / 60000);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${Math.max(mins, 1)}m`;
}

function makePreview(body) {
  return String(body || '').replace(/\s+/g, ' ').trim().slice(0, 180);
}

function localDatetimeInputMin() {
  const d = new Date(lockNow() + 60000);
  d.setSeconds(0, 0);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

let toastTimer;
function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2400);
}

const dialogStack = [];
const dialogOpeners = new Map();
let overlayHistoryDepth = 0;
let ignorePopstateCount = 0;
let confirmCancelHandler = null;
const FOCUSABLE_SEL = 'a[href], button:not([disabled]):not([tabindex="-1"]), input:not([disabled]):not([type="hidden"]):not([tabindex="-1"]), select:not([disabled]):not([tabindex="-1"]), textarea:not([disabled]):not([tabindex="-1"]), [tabindex]:not([tabindex="-1"])';

function updateBackgroundInert() {
  const hasModal = dialogStack.length > 0;
  document.body.classList.toggle('modal-open', hasModal);
  const updPop = document.getElementById('update-popup');
  if (updPop) updPop.classList.toggle('is-in-modal', hasModal);
  const topEl = document.querySelector('header.top');
  const mainEl = document.querySelector('main');
  if (topEl) topEl.inert = hasModal;
  if (mainEl) mainEl.inert = hasModal;
  const topId = hasModal ? dialogStack[dialogStack.length - 1] : null;
  for (const id of dialogStack) {
    const ov = document.getElementById(id);
    if (ov) ov.inert = id !== topId;
  }
}

document.addEventListener('keydown', (e) => {
  if (e.key !== 'Tab' || !dialogStack.length) return;
  const topId = dialogStack[dialogStack.length - 1];
  const ov = document.getElementById(topId);
  if (!ov || ov.classList.contains('hidden')) return;
  const nodes = Array.from(ov.querySelectorAll(FOCUSABLE_SEL)).filter((n) => n.offsetParent !== null);
  if (!nodes.length) return;
  const first = nodes[0];
  const last = nodes[nodes.length - 1];
  if (e.shiftKey) {
    if (document.activeElement === first || !ov.contains(document.activeElement)) {
      e.preventDefault();
      last.focus();
    }
  } else if (document.activeElement === last || !ov.contains(document.activeElement)) {
    e.preventDefault();
    first.focus();
  }
});

function syncOverlayHistoryOnClose() {
  // Defer to a microtask so synchronous hide(a) -> show(b) transitions do not churn history.
  queueMicrotask(() => {
    if (dialogStack.length === 0 && overlayHistoryDepth > 0) {
      overlayHistoryDepth--;
      ignorePopstateCount++;
      try { history.back(); } catch (e) { ignorePopstateCount = Math.max(0, ignorePopstateCount - 1); }
    }
  });
}

function show(id) {
  const el = document.getElementById(id);
  if (!el) return;
  if (document.activeElement && !el.contains(document.activeElement)) {
    dialogOpeners.set(id, document.activeElement);
  }
  enhancePasswordInputs(el); // also covers the unlock dialog, whose fields are built fresh each time
  el.classList.remove('hidden');
  el.inert = false;
  const idx = dialogStack.indexOf(id);
  if (idx >= 0) dialogStack.splice(idx, 1);
  dialogStack.push(id);
  if (id !== 'ks-ov-lock' && overlayHistoryDepth === 0) {
    try {
      history.pushState({ ksOverlay: id }, '');
      overlayHistoryDepth = 1;
    } catch (e) { /* history API unavailable */ }
  }
  updateBackgroundInert();
  applyViewportFix();
  // Move focus inside modal dialogs (skip auto-focusing inputs inside editor so mobile keyboard stays closed)
  if (id !== 'overlay-editor' && !el.contains(document.activeElement)) {
    const first = el.querySelector(FOCUSABLE_SEL);
    if (first && first.focus) { try { first.focus({ preventScroll: true }); } catch (e) {} }
  }
}
function hide(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.add('hidden');
  el.inert = false;
  const idx = dialogStack.indexOf(id);
  const wasInStack = idx >= 0;
  if (wasInStack) dialogStack.splice(idx, 1);
  updateBackgroundInert();
  if (id === 'overlay-record') recorderTeardown();
  if (id === 'overlay-clip') pauseClipPreview();
  if (id === 'overlay-dupes') { dupesScanToken++; clearDupesBlobUrls(); }
  if (id === 'overlay-unlock') openSeq++;
  if (id === 'overlay-confirm' && confirmCancelHandler) {
    const onCancel = confirmCancelHandler;
    confirmCancelHandler = null;
    try { onCancel(); } catch (e) { /* ignore cancel handler errors */ }
  }
  if (id === 'overlay-editor') { autoConvertToken++; editorActivityHide(0); clearAudioUrls(); clearThumbUrls(); closeVideoPlayer(); stopVideoStatusTimer(); }
  if (id === 'overlay-file-viewer' && window.KSFiles && typeof KSFiles.closeViewer === 'function') { KSFiles.closeViewer({ fromHide: true }); }
  setPasswordsHidden(el); // never leave a password showing behind a closed dialog
  applyViewportFix();
  if (wasInStack && dialogStack.length === 0 && overlayHistoryDepth > 0) syncOverlayHistoryOnClose();
  const opener = dialogOpeners.get(id);
  dialogOpeners.delete(id);
  if (opener && opener.isConnected && !opener.closest('[inert]') && opener.focus) {
    try { opener.focus({ preventScroll: true }); } catch (e) {}
  }
}

/* ---------------------------------------------------------------------
 * Show/hide password (eye button)
 *
 * Every <input type="password"> gets an eye button the first time its
 * dialog opens. Dialogs re-hide their passwords when they close.
 * ------------------------------------------------------------------- */

const EYE_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.9 5.2A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6A16.5 16.5 0 0 0 2 12s3.6 7 10 7a9.7 9.7 0 0 0 4.4-1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path d="M3 3l18 18"/></svg>';

function setPasswordVisible(input, btn, visible) {
  input.type = visible ? 'text' : 'password';
  btn.setAttribute('aria-pressed', String(visible));
  btn.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
  btn.title = visible ? 'Hide password' : 'Show password';
  btn.innerHTML = visible ? EYE_OFF_ICON : EYE_ICON;
}

function enhancePasswordInputs(root) {
  root.querySelectorAll('input[type="password"]:not([data-pw-enhanced]):not([data-secret])').forEach((input) => {
    input.dataset.pwEnhanced = '1';
    // A revealed password shouldn't be autocorrected, capitalised or spell-checked.
    input.setAttribute('autocapitalize', 'off');
    input.setAttribute('autocorrect', 'off');
    input.setAttribute('spellcheck', 'false');
    const wrap = document.createElement('div');
    wrap.className = 'pw-field';
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pw-toggle';
    setPasswordVisible(input, btn, false);
    // Keep focus (and the on-screen keyboard) in the field while toggling.
    btn.addEventListener('pointerdown', (e) => e.preventDefault());
    btn.addEventListener('click', () => setPasswordVisible(input, btn, input.type === 'password'));
    wrap.appendChild(btn);
  });
}

function setPasswordsHidden(root) {
  root.querySelectorAll('input[data-pw-enhanced]').forEach((input) => {
    const btn = input.parentNode.querySelector('.pw-toggle');
    if (btn && input.type !== 'password') setPasswordVisible(input, btn, false);
  });
}

/* ---------------------------------------------------------------------
 * Keyboard viewport fix
 *
 * Mobile browsers (iOS Safari/standalone in particular, and Android
 * Chrome) resize the *visual* viewport when the keyboard opens but leave
 * the *layout* viewport — the box `position: fixed` elements are pinned
 * to — alone. The full-screen editor and the centred dialogs are all
 * `inset: 0`, so they'd keep sizing themselves to the old, taller box:
 * the editor would leave a dark gap behind the keyboard, and a centred
 * dialog would be centred on a screen that's half hidden by the keyboard,
 * putting its password fields under it. Keeping their height and offset
 * in sync with `visualViewport` fixes both — the toolbar sits right above
 * the keyboard, and dialogs re-centre in the space that's actually left.
 * ------------------------------------------------------------------- */

function applyViewportFix() {
  const vv = window.visualViewport;
  const isUnzoomed = !!(vv && Math.abs((vv.scale || 1) - 1) < 0.02);
  const kbOffset = isUnzoomed
    ? Math.max(0, Math.round(window.innerHeight - vv.height - vv.offsetTop))
    : 0;
  document.documentElement.style.setProperty('--kb-offset', kbOffset + 'px');
  const clearInline = !isUnzoomed || !vv || vv.height >= window.innerHeight - 1;
  document.querySelectorAll('#overlay-editor, .overlay').forEach((el) => {
    if (clearInline || el.classList.contains('hidden')) {
      el.style.top = '';
      el.style.height = '';
      return;
    }
    el.style.top = vv.offsetTop + 'px';
    el.style.height = vv.height + 'px';
  });
}

function setupKeyboardViewportFix() {
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', applyViewportFix);
    window.visualViewport.addEventListener('scroll', applyViewportFix);
  }
  // A focused field inside a dialog scrolls into the middle of what's left
  // once the keyboard has finished animating in.
  document.addEventListener('focusin', (e) => {
    const t = e.target;
    if (!t.closest || !t.closest('.modal') || !t.matches('input, textarea, select')) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    setTimeout(() => t.scrollIntoView({ block: 'center', behavior: reduce ? 'auto' : 'smooth' }), 250);
  });
}

/* ---------------------------------------------------------------------
 * Sync bar — one status strip used for every kind of background progress:
 * autosave, the background upload after Save/close, and client-side photo
 * processing. Centralizing it here (rather than a bar inside the editor)
 * is what keeps it visible no matter what's on screen — it can't end up
 * scrolled below a stretched textarea or hidden behind a full-screen
 * overlay, which is what made the old photo-upload progress bar invisible.
 * ------------------------------------------------------------------- */

let syncBarHideTimer = null;
let syncSrAnnouncedStart = false;
function announceSync(msg) {
  const sr = document.getElementById('sync-sr-announce');
  if (sr && sr.textContent !== msg) sr.textContent = msg;
}

// `steps` (optional) = one row per kind of thing being sent - photos, audio, note text - each with
// its own bar; see renderSyncSteps. Left out, the rows are hidden.
function syncBarSet(label, fraction /* number 0..1, or null for indeterminate */, steps, metaText, noteChips) {
  clearTimeout(syncBarHideTimer);
  const bar = document.getElementById('sync-bar');
  const wasShown = bar.classList.contains('show');
  bar.classList.remove('error', 'done');
  bar.classList.add('show');
  if (!wasShown && !syncSrAnnouncedStart) { syncSrAnnouncedStart = true; announceSync('Syncing changes'); }
  renderSyncSteps(steps);
  renderSyncNotes(noteChips);
  document.getElementById('sync-bar-label').textContent = label;
  const metaEl = document.getElementById('sync-bar-meta');
  if (metaEl) metaEl.textContent = metaText || '';
  document.getElementById('sync-bar-retry').classList.add('hidden');
  const track = document.getElementById('sync-bar-track');
  const fill = document.getElementById('sync-bar-fill');
  if (fraction == null) {
    track.classList.add('indeterminate');
  } else {
    track.classList.remove('indeterminate');
    fill.style.width = (Math.max(0, Math.min(1, fraction)) * 100) + '%';
  }
}

function renderSyncNotes(chips) {
  const wrap = document.getElementById('sync-notes');
  if (!wrap) return;
  if (!chips || !chips.length) { wrap.hidden = true; wrap.textContent = ''; return; }
  wrap.hidden = false;
  wrap.textContent = '';
  for (const c of chips) {
    const span = document.createElement('span');
    span.className = 'sync-note-chip';
    span.dataset.state = c.active ? 'active' : 'queued';
    const t = document.createElement('span');
    t.className = 'sync-note-chip-title';
    t.textContent = c.label;
    const d = document.createElement('span');
    d.className = 'sync-note-chip-detail';
    d.textContent = c.detail;
    span.append(t, d);
    wrap.appendChild(span);
  }
}

function syncBarHideSoon(delay = 1100) {
  clearTimeout(syncBarHideTimer);
  syncBarHideTimer = setTimeout(() => {
    document.getElementById('sync-bar').classList.remove('show');
    const metaEl = document.getElementById('sync-bar-meta');
    if (metaEl) metaEl.textContent = '';
    renderSyncNotes(null);
  }, delay);
}

function syncBarSuccess(label = 'Saved', steps) {
  syncBarSet(label, 1, steps, '', null);
  document.getElementById('sync-bar').classList.add('done'); // finished: stop the spinner
  syncSrAnnouncedStart = false;
  announceSync(label);
  syncBarHideSoon(steps ? 2200 : 1100);
}

function syncBarError(label, onRetry) {
  clearTimeout(syncBarHideTimer);
  const bar = document.getElementById('sync-bar');
  bar.classList.remove('done');
  bar.classList.add('show', 'error');
  document.getElementById('sync-bar-label').textContent = label;
  const metaEl = document.getElementById('sync-bar-meta');
  if (metaEl) metaEl.textContent = '';
  syncSrAnnouncedStart = false;
  announceSync(label);
  const retryBtn = document.getElementById('sync-bar-retry');
  if (retryBtn) {
    retryBtn.classList.remove('hidden');
    retryBtn.onclick = () => { bar.classList.remove('error'); onRetry(); };
  }
}

// One row per kind of thing being sent, each with its own bar and count:
//   Photos     [=====>    ]  3 / 60
//   Audio      [          ]  pending
//   Note text  [          ]  pending
function renderSyncSteps(steps) {
  const wrap = document.getElementById('sync-steps');
  if (!wrap) return;
  const bar = document.getElementById('sync-bar');
  if (bar) bar.classList.toggle('has-steps', !!(steps && steps.length)); // the rows carry the bars then
  if (!steps || !steps.length) { wrap.hidden = true; return; }
  wrap.hidden = false;
  const keep = new Set();
  steps.forEach((st, i) => {
    keep.add(st.key);
    let row = wrap.querySelector(`.sync-step[data-key="${CSS.escape(st.key)}"]`);
    if (!row) {
      row = document.createElement('div');
      row.className = 'sync-step';
      row.dataset.key = st.key;
      row.innerHTML = '<span class="sync-step-name"></span>'
        + '<span class="sync-step-track" role="progressbar" aria-valuemin="0" aria-valuemax="100"><span class="sync-step-fill"></span></span>'
        + '<span class="sync-step-count"></span>';
      wrap.appendChild(row);
    }
    if (wrap.children[i] !== row) wrap.insertBefore(row, wrap.children[i] || null);
    const f = Math.max(0, Math.min(1, st.frac || 0));
    row.dataset.state = st.state;
    row.style.setProperty('--f', f.toFixed(3));
    row.querySelector('.sync-step-name').textContent = st.label;
    row.querySelector('.sync-step-count').textContent = st.count;
    const track = row.querySelector('.sync-step-track');
    track.setAttribute('aria-valuenow', String(Math.round(f * 100)));
    track.setAttribute('aria-label', `${st.label}: ${st.aria || st.count}`);
  });
  wrap.querySelectorAll('.sync-step').forEach((r) => { if (!keep.has(r.dataset.key)) r.remove(); });
}

/* ---------------------------------------------------------------------
 * Upload progress model. Every note being sent is a "job": which photos and clips it still has to
 * send (each tagged photo / audio), which are done, the file in flight right now, and the state of
 * the note's text. The bar adds the jobs up, so a queue of several notes reads as one piece of work
 * instead of starting over for each.
 *
 * What counts as "this batch" lives in the outbox entry (see queueOutbox), not in memory - so after
 * the app is closed and reopened, "43 / 100 photos" is still 43 / 100.
 * ------------------------------------------------------------------- */

const SyncJobs = new Map(); // note id -> job
let syncRenderTimer = 0;
let syncSummaryShown = false; // the bar is showing the reopen summary, not a live upload

// Throughput & ETA estimator across the active upload session (tracks ONLY bytes sent in this
// session so resuming mid-batch or appending new photos never skews speed or ETA).
const SyncRate = { startedAt: 0, sentBytes: 0, lastSampleAt: 0, lastSampleBytes: 0, lastByteAt: 0, ewmaBps: 0 };

function resetSyncRate() {
  SyncRate.startedAt = 0;
  SyncRate.sentBytes = 0;
  SyncRate.lastSampleAt = 0;
  SyncRate.lastSampleBytes = 0;
  SyncRate.lastByteAt = 0;
  SyncRate.ewmaBps = 0;
}

function recordSyncBytes(deltaBytes) {
  if (!(deltaBytes > 0)) return;
  const now = Date.now();
  if (SyncRate.lastByteAt && (now - SyncRate.lastByteAt) > 4000) {
    resetSyncRate();
  }
  if (!SyncRate.startedAt) {
    SyncRate.startedAt = now;
    SyncRate.lastSampleAt = now;
    SyncRate.lastSampleBytes = 0;
  }
  SyncRate.sentBytes += deltaBytes;
  SyncRate.lastByteAt = now;
  const dt = (now - SyncRate.lastSampleAt) / 1000;
  if (dt >= 0.15) {
    const inst = (SyncRate.sentBytes - SyncRate.lastSampleBytes) / dt;
    SyncRate.ewmaBps = SyncRate.ewmaBps > 0 ? (SyncRate.ewmaBps * 0.6 + inst * 0.4) : inst;
    SyncRate.lastSampleAt = now;
    SyncRate.lastSampleBytes = SyncRate.sentBytes;
  }
  if (SyncJobs.size) scheduleSyncRender();
}

function currentUploadBps() {
  if (!SyncRate.startedAt || SyncRate.sentBytes <= 0) return 0;
  if (SyncRate.lastByteAt && (Date.now() - SyncRate.lastByteAt) > 5000) return 0;
  if (SyncRate.ewmaBps > 0) return SyncRate.ewmaBps;
  const elapsed = Math.max(0.15, (Date.now() - SyncRate.startedAt) / 1000);
  return SyncRate.sentBytes / elapsed;
}

window.KSUploadTelemetry = {
  onBytes(delta) { recordSyncBytes(delta); },
  currentBps: currentUploadBps,
};

function fmtEta(seconds) {
  if (!isFinite(seconds) || seconds < 0) return '';
  if (seconds < 1.5) return '~1s left';
  const s = Math.round(seconds);
  if (s < 60) return `~${s}s left`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return remS ? `~${m}m ${remS}s left` : `~${m}m left`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return remM ? `~${h}h ${remM}m left` : `~${h}h left`;
}

function fmtRate(bps) {
  if (!(bps > 0)) return '';
  return formatBytes(bps) + '/s';
}

function newSyncJob(noteId, title) {
  return { noteId, title: title || '', files: {}, inFlight: {}, current: null, text: 'wait', textFraction: 0, prep: null };
}

// Fills a job's file list from what this device knows about them (merging without losing done files).
async function fillJobFiles(job, batch) {
  const names = Object.keys(batch || {});
  if (!names.length || !window.KSMedia) return job;
  try {
    const d = await KSMedia.describe(job.noteId, names, batch);
    for (const name of names) {
      const f = d[name];
      const prev = job.files[name];
      const isDone = (prev && prev.done) || !(f && f.pending);
      job.files[name] = { kind: f ? f.kind : batch[name], size: f ? f.size : (prev ? prev.size : 0), done: isDone };
    }
  } catch (e) { /* these numbers are only for display */ }
  return job;
}

async function syncJobBegin(noteId, title, batch, owner, existingJob) {
  if (!SyncJobs.size) resetSyncRate();
  const job = existingJob || SyncJobs.get(noteId) || newSyncJob(noteId, title);
  if (!job.inFlight) job.inFlight = {};
  if (title) job.title = title;
  job.owner = owner || job.owner || 'editor';
  SyncJobs.set(noteId, job);
  syncSummaryShown = false;
  KeepAwake.syncUploadHold();
  await fillJobFiles(job, batch);
  refreshBootSyncBanner();
  scheduleSyncRender();
  return job;
}

function scheduleSyncRender() {
  if (syncRenderTimer) return;
  syncRenderTimer = setTimeout(() => { syncRenderTimer = 0; renderSyncJobs(); }, 80);
}

// What a job is told as its upload goes (passed to API.saveNote).
function jobReporter(noteId, state) {
  const job = () => SyncJobs.get(noteId);
  return {
    shouldYield: state ? () => !!state.queued && !deletedNotes.has(noteId) : null,
    onPlan({ todo }) {
      const j = job(); if (!j) return;
      const sending = new Set(todo.map((t) => t.name));
      for (const name of Object.keys(j.files)) if (!sending.has(name)) j.files[name].done = true; // already in the bucket
      for (const t of todo) {
        if (!j.files[t.name] || !j.files[t.name].done) {
          j.files[t.name] = { kind: t.kind, size: t.size, done: false };
        }
      }
      scheduleSyncRender();
    },
    onFileStart(f) {
      const j = job(); if (!j) return;
      if (!j.inFlight) j.inFlight = {};
      const rec = { name: f.name, kind: f.kind, size: f.size, loaded: 0, fraction: 0, index: f.index, count: f.count };
      j.inFlight[f.name] = rec;
      j.current = rec;
      j.prep = null;
      scheduleSyncRender();
    },
    onFileProgress(p) {
      const j = job(); if (!j) return;
      const rec = (p.name && j.inFlight && j.inFlight[p.name]) || j.current;
      if (!rec) return;
      const total = p.total || rec.size || p.loaded || 0;
      const loaded = Math.max(0, Math.min(total, p.loaded || 0));
      rec.loaded = loaded;
      rec.fraction = total ? Math.min(1, loaded / total) : 0;
      j.current = rec;
      scheduleSyncRender();
    },
    onFileDone(f) {
      const j = job(); if (!j) return;
      if (j.inFlight) delete j.inFlight[f.name];
      const e = j.files[f.name];
      if (e) e.done = true; else j.files[f.name] = { kind: f.kind, size: f.size, done: true };
      const remaining = j.inFlight ? Object.values(j.inFlight) : [];
      j.current = remaining.length ? remaining[remaining.length - 1] : null;
      scheduleSyncRender();
    },
    onText(st, frac) {
      const j = job(); if (!j) return;
      j.text = st; j.textFraction = frac;
      scheduleSyncRender();
    },
  };
}

function kindBucket(sum, kind) { return kind === 'audio' ? sum.audio : kind === 'video' ? sum.video : sum.photo; }

// Adds jobs up into what the bar shows.
function summarizeJobs(jobs) {
  const sum = {
    photo: { total: 0, done: 0, bytes: 0, bytesDone: 0 },
    audio: { total: 0, done: 0, bytes: 0, bytesDone: 0 },
    video: { total: 0, done: 0, bytes: 0, bytesDone: 0 }, // each part of a video counts as one file
    notes: 0, textDone: 0, textFrac: 0, current: null, currentJob: null, preparing: null, preparingJob: null, titles: [], jobs: [],
  };
  for (const j of jobs) {
    sum.notes++;
    sum.titles.push(j.title);
    sum.jobs.push(j);
    for (const f of Object.values(j.files)) {
      const k = kindBucket(sum, f.kind);
      k.total++; k.bytes += f.size || 0;
      if (f.done) { k.done++; k.bytesDone += f.size || 0; }
    }
    const inFlightList = j.inFlight ? Object.values(j.inFlight) : (j.current ? [j.current] : []);
    for (const cur of inFlightList) {
      if (j.files[cur.name] && j.files[cur.name].done) continue;
      const k = kindBucket(sum, cur.kind);
      k.bytesDone += (cur.size || 0) * (cur.fraction || 0);
    }
    if (inFlightList.length) {
      sum.current = j.current || inFlightList[inFlightList.length - 1];
      sum.currentJob = j;
    }
    if (j.prep) { sum.preparing = j.prep; sum.preparingJob = j; }
    if (j.text === 'done') { sum.textDone++; sum.textFrac += 1; } else if (j.text === 'active') { sum.textFrac += j.textFraction || 0; if (!sum.currentJob) sum.currentJob = j; }
  }
  return sum;
}

function stepFromKind(key, label, k, active) {
  const frac = k.bytes > 0 ? k.bytesDone / k.bytes : (k.total ? k.done / k.total : 0);
  const finished = k.total > 0 && k.done >= k.total;
  const state = finished ? 'done' : (active || k.done > 0 || k.bytesDone > 0) ? 'active' : 'wait';
  const sizePart = k.bytes > 0 ? ` \u00b7 ${formatBytes(Math.min(k.bytes, Math.round(k.bytesDone)))} / ${formatBytes(k.bytes)}` : '';
  const left = Math.max(0, k.total - k.done);
  const count = state === 'done'
    ? `${k.total} / ${k.total} done`
    : state === 'wait'
      ? `0 / ${k.total} pending`
      : `${k.done} / ${k.total} (${left} left)${sizePart}`;
  const noun = key === 'audio' ? (k.total === 1 ? 'clip' : 'clips') : key === 'video' ? (k.total === 1 ? 'video part' : 'video parts') : (k.total === 1 ? 'photo' : 'photos');
  return { key, label, frac: finished ? 1 : frac, state, count, aria: state === 'wait' ? `${k.total} ${noun} pending` : `${k.done} of ${k.total} ${noun} uploaded` };
}

function stepsFromSummary(sum) {
  if (sum.photo.total + sum.audio.total + sum.video.total === 0) return null; // a plain text save needs just the one line
  const steps = [];
  const cur = sum.current ? sum.current.kind : '';
  if (sum.photo.total) steps.push(stepFromKind('photo', 'Photos', sum.photo, cur === 'photo'));
  if (sum.audio.total) steps.push(stepFromKind('audio', 'Audio', sum.audio, cur === 'audio'));
  if (sum.video.total) steps.push(stepFromKind('video', 'Video', sum.video, cur === 'video'));
  const textFrac = sum.notes ? sum.textFrac / sum.notes : 0;
  const textDone = sum.notes > 0 && sum.textDone >= sum.notes;
  const textActive = !textDone && textFrac > 0;
  steps.push({
    key: 'text',
    label: 'Note text',
    frac: textDone ? 1 : textFrac,
    state: textDone ? 'done' : textActive ? 'active' : 'wait',
    count: textDone ? 'saved' : textActive ? (sum.notes > 1 ? `${sum.textDone} / ${sum.notes}` : `${Math.round(textFrac * 100)}%`) : 'waiting for media',
    aria: textDone ? 'saved' : 'waiting until media finishes uploading',
  });
  return steps;
}

function overallFraction(sum) {
  const count = sum.photo.total + sum.audio.total + sum.video.total;
  const textFrac = sum.notes ? sum.textFrac / sum.notes : 0;
  if (!count) return textFrac > 0 ? textFrac : null; // null = indeterminate
  const media = sum.photo.bytes + sum.audio.bytes + sum.video.bytes;
  const mediaFrac = media > 0 ? (sum.photo.bytesDone + sum.audio.bytesDone + sum.video.bytesDone) / media : (sum.photo.done + sum.audio.done + sum.video.done) / count;
  return Math.min(1, mediaFrac * 0.97 + textFrac * 0.03);
}

function jobLabelTitle(title) {
  const clean = String(title || '').trim();
  return clean ? `\u201c${clean.slice(0, 32)}${clean.length > 32 ? '\u2026' : ''}\u201d` : 'Untitled note';
}

function jobHeadline(sum) {
  const activeJob = sum.currentJob || sum.preparingJob || sum.jobs[0] || null;
  const noteName = activeJob ? jobLabelTitle(activeJob.title) : '';
  const extraQueue = sum.notes > 1 ? ` (+${sum.notes - 1} queued)` : '';
  const hasMedia = sum.photo.total + sum.audio.total + sum.video.total > 0;
  if (sum.current) {
    const c = sum.current;
    const k = kindBucket(sum, c.kind);
    const noun = c.kind === 'audio' ? 'audio clip' : c.kind === 'video' ? 'video part' : 'photo';
    return `Uploading ${noun} ${Math.min(k.total, k.done + 1)} of ${k.total} from ${noteName}${extraQueue}`;
  }
  if (sum.preparing) return `Preparing ${sum.preparing.what} for ${noteName} \u00b7 ${sum.preparing.done} of ${sum.preparing.total}`;
  if (hasMedia && sum.textFrac > 0) return `Saving note text for ${noteName}${extraQueue}\u2026`;
  if (hasMedia) return `Uploading ${noteName}${extraQueue}\u2026`;
  return noteName ? `Saving ${noteName}${extraQueue}\u2026` : 'Saving\u2026';
}

function jobMetaText(sum) {
  const totalFiles = sum.photo.total + sum.audio.total + sum.video.total;
  const bps = currentUploadBps();
  if (!totalFiles) {
    const parts = [];
    if (bps > 0) parts.push(fmtRate(bps));
    if (KeepAwake.isActive()) parts.push('Screen kept on');
    return parts.join(' \u00b7 ');
  }
  const totalBytes = sum.photo.bytes + sum.audio.bytes + sum.video.bytes;
  const doneBytes = Math.min(totalBytes, Math.round(sum.photo.bytesDone + sum.audio.bytesDone + sum.video.bytesDone));
  const remBytes = Math.max(0, totalBytes - doneBytes);
  const pct = Math.round((overallFraction(sum) || 0) * 100);
  const parts = [`${pct}%`];
  if (totalBytes > 0) parts.push(`${formatBytes(doneBytes)} / ${formatBytes(totalBytes)}`);
  if (bps > 0) {
    parts.push(fmtRate(bps));
    if (remBytes > 0) {
      const eta = fmtEta(remBytes / bps);
      if (eta) parts.push(eta);
    }
  } else if (sum.current && remBytes > 0) {
    parts.push('Estimating speed\u2026');
  }
  if (KeepAwake.isActive()) parts.push('Screen kept on');
  return parts.join(' \u00b7 ');
}

function noteChipsFromSummary(sum) {
  const totalFiles = sum.photo.total + sum.audio.total + sum.video.total;
  if (!totalFiles || !sum.jobs.length) return null;
  const activeId = (sum.currentJob || sum.preparingJob || sum.jobs[0]).noteId;
  return sum.jobs.map((j) => {
    const vals = Object.values(j.files);
    const total = vals.length;
    const done = vals.filter((f) => f.done).length;
    const bytes = vals.reduce((n, f) => n + (f.size || 0), 0);
    const isActive = j.noteId === activeId;
    const title = String(j.title || '').trim() || 'Untitled note';
    let detail = '';
    if (total > 0) {
      detail = `${done}/${total} files` + (bytes > 0 ? ` \u00b7 ${formatBytes(bytes)}` : '');
      if (isActive && j.current && j.current.size) detail += ` \u00b7 current ${formatBytes(j.current.size)}`;
    } else {
      detail = j.text === 'active' ? 'saving text' : 'queued';
    }
    return { active: isActive, label: (isActive ? 'Now: ' : 'Next: ') + title, detail };
  });
}

function renderSyncJobs() {
  if (!SyncJobs.size) return;
  const sum = summarizeJobs(SyncJobs.values());
  syncBarSet(jobHeadline(sum), overallFraction(sum), stepsFromSummary(sum), jobMetaText(sum), noteChipsFromSummary(sum));
}

let pendingSyncBatchError = null;

// Safely removes a job from SyncJobs and ensures the sync bar & boot spinner never stay stuck.
function syncJobDrop(noteId) {
  SyncJobs.delete(noteId);
  clearTimeout(syncRenderTimer); syncRenderTimer = 0;
  KeepAwake.syncUploadHold();
  if (SyncJobs.size) {
    renderSyncJobs();
  } else {
    pendingSyncBatchError = null;
    resetSyncRate();
    refreshBootSyncBanner();
    syncSrAnnouncedStart = false;
    if (typeof ksHasAnyActiveUploads === 'function' && ksHasAnyActiveUploads()) {
      ksUpdateMainUploadStatusBar();
    } else {
      syncBarHideSoon(250);
    }
  }
}

// A job is over. If it was the last one, close the bar out.
function syncJobEnd(noteId, outcome /* 'ok' | 'offline' | 'error' */, message, retry) {
  refreshVideoStatus();
  const job = SyncJobs.get(noteId);
  SyncJobs.delete(noteId);
  clearTimeout(syncRenderTimer); syncRenderTimer = 0;
  if (outcome === 'error') {
    pendingSyncBatchError = { message: message || 'Couldn\u2019t save \u2014 tap to retry', retry: retry || (() => flushOutbox({ manual: true })) };
  }
  KeepAwake.syncUploadHold();
  if (SyncJobs.size) { renderSyncJobs(); return; }
  resetSyncRate();
  refreshBootSyncBanner();
  if (pendingSyncBatchError) {
    const err = pendingSyncBatchError;
    pendingSyncBatchError = null;
    syncBarError(err.message, err.retry);
    return;
  }
  if (outcome === 'ok') {
    if (job) {
      for (const f of Object.values(job.files)) f.done = true;
      job.text = 'done'; job.textFraction = 1; job.current = null;
      syncBarSuccess(Object.keys(job.files).length ? 'Everything uploaded' : 'Saved', stepsFromSummary(summarizeJobs([job])));
    } else syncBarSuccess('Saved');
  } else {
    syncSrAnnouncedStart = false;
    syncBarHideSoon(300); // offline: the note is safe on this device; the header pill says what is waiting
  }
}

// After the app is reopened with data still waiting to go up: say so right away, with the counts,
// instead of sitting silent until the connection to Backblaze has been made.
async function showUnsyncedSummary() {
  if (SyncJobs.size || isFlushing) return;
  const items = (await getOutbox()).filter((i) => i.op === 'save');
  const jobs = [];
  for (const it of items) {
    if (it.batch && Object.keys(it.batch).length) jobs.push(await fillJobFiles(newSyncJob(it.id, it.title), it.batch));
  }
  const sum = summarizeJobs(jobs);
  const remaining = (sum.photo.total - sum.photo.done) + (sum.audio.total - sum.audio.done) + (sum.video.total - sum.video.done);
  if (!jobs.length || remaining <= 0) return;
  if (SyncJobs.size || isFlushing) return; // a live upload started while this was being read
  syncSummaryShown = true;
  syncBarSet(navigator.onLine ? 'Picking up where the upload stopped\u2026' : 'Offline \u2014 this is waiting to upload', overallFraction(sum), stepsFromSummary(sum));
  if (!navigator.onLine) syncBarHideSoon(7000);
}

/* ---------------------------------------------------------------------
 * Connection + sync status
 *
 * isOnline blends the browser's own online/offline events with what
 * actual requests report (navigator.onLine can say "online" on a dead
 * wifi network), and outboxCount is how many notes have a local change
 * the server hasn't seen yet. Together they drive the small pill in the
 * header, which is the one place "not synced" is shown.
 * ------------------------------------------------------------------- */

let isOnline = navigator.onLine;
let outboxCount = 0;
let isFlushing = false;

function updateSyncStatusUI() {
  const badge = document.getElementById('sync-status');
  if (!badge) return;
  if (!isOnline) {
    badge.textContent = outboxCount ? `Offline · ${outboxCount} not synced` : 'Offline';
    badge.className = 'sync-status';
  } else if (outboxCount > 0) {
    badge.textContent = outboxCount === 1 ? 'Not synced' : `${outboxCount} not synced`;
    badge.className = 'sync-status';
  } else {
    badge.textContent = '';
    badge.className = 'sync-status hidden';
  }
  refreshBootSyncBanner();
}

function setOnline(value) {
  if (isOnline === value) return;
  isOnline = value;
  updateSyncStatusUI();
}

async function refreshOutboxCount() {
  outboxCount = (await getOutboxIds()).length;
  updateSyncStatusUI();
}

async function rerenderFromLocal() {
  notesCache = await buildNotesCacheFromLocal();
  renderNotes();
  renderLocked();
  updateStoragePill();
  renderStorageSection();
}

function syncStateOf(noteId) {
  let st = syncStateByNote.get(noteId);
  if (!st) { st = { inFlight: false, queued: null }; syncStateByNote.set(noteId, st); }
  return st;
}

const flushErrorSeen = new Map(); // note id -> last error shown, so a retry timer doesn't re-raise the same one
const flushBlockedIds = new Set(); // note ids paused from automatic 30s retries after a permanent error (cleared on edit or manual Retry)

// Pushes every queued save/delete to the server, oldest first, ONE note at a time and - inside a
// note - one photo or clip at a time. Whatever the bucket already has is skipped, so after the app
// was closed or the connection dropped this carries on from the next unsent file. Stops at the first
// connection failure (the rest stay queued for next time); a real server error on one note leaves just
// that note queued and carries on.
async function flushOutbox(opts) {
  if (window.KSDevices && KSDevices.locked()) return;
  if (isFlushing || !navigator.onLine) return;
  const isManual = !!(opts && opts.manual);
  const forceOverwriteId = (opts && opts.forceOverwriteId) || '';
  if (isManual) { flushErrorSeen.clear(); flushBlockedIds.clear(); }
  isFlushing = true;
  const mine = []; // jobs this flush opened (an editor's own job for the same note is never touched)
  try {
    const allItems = (await getOutbox()).sort((a, b) => a.queuedAt - b.queuedAt);
    // Automatic background retries skip notes that failed with a permanent error until edited or manually retried.
    const items = isManual ? allItems : allItems.filter((it) => !flushBlockedIds.has(it.id));
    if (!items.length) {
      if (syncSummaryShown) { syncSummaryShown = false; syncBarHideSoon(300); }
      refreshBootSyncBanner();
      return;
    }
    // Register every queued save first, so the bar shows the whole queue as one piece of work.
    for (const item of items) {
      if (item.op !== 'save' || syncStateOf(item.id).inFlight || SyncJobs.has(item.id)) continue;
      await syncJobBegin(item.id, item.title, item.batch || {}, 'flush');
      mine.push(item.id);
    }
    // Prioritize deletes and text-only saves before heavy media/video uploads so one large video
    // never blocks quick text edits in other notes.
    const itemWeight = (it) => {
      if (it.op === 'delete') return 0;
      const b = it.batch || {};
      const kinds = Object.values(b);
      if (!kinds.length) return 1;
      if (kinds.includes('video')) return 3;
      return 2;
    };
    items.sort((a, b) => itemWeight(a) - itemWeight(b) || (a.queuedAt || 0) - (b.queuedAt || 0));
    for (const item of items) {
      // A live editor/background save is already handling this note - let it. Marking the note
      // in flight also makes the editor queue any new edit instead of racing this upload.
      const st = syncStateOf(item.id);
      if (st.inFlight) { if (mine.includes(item.id)) syncJobDrop(item.id); continue; }
      st.inFlight = true;
      try {
        let result = null;
        let payload = null;
        if (item.op === 'delete') {
          try {
            await API.deleteNote(item.id);
          } catch (delErr) {
            // 404 = the server never had this note (or it's already gone),
            // which is exactly the outcome a delete wants. Treating it as a
            // failure left the delete queued forever — that was the
            // permanent "Not synced" pill.
            if (delErr.status !== 404) throw delErr;
          }
        } else {
          try {
            payload = await getOutboxPayload(item.id);
          } catch (idbErr) {
            // Transient IndexedDB error: keep the outbox entry intact so it retries later.
            syncJobEnd(item.id, 'error', 'Couldn\u2019t read queued edit from this device \u2014 tap to retry', () => flushOutbox({ manual: true }));
            continue;
          }
          if (!payload) { await clearOutbox(item.id); syncJobEnd(item.id, 'offline'); continue; } // genuinely missing
          if (Number.isFinite(st.lastServerRev)) {
            payload = { ...payload, baseRev: Number.isFinite(payload.baseRev) ? Math.max(payload.baseRev, st.lastServerRev) : st.lastServerRev };
          }
          if (Number.isFinite(st.lastServerUpdatedAt)) {
            payload = { ...payload, baseUpdatedAt: Number.isFinite(payload.baseUpdatedAt) ? Math.max(payload.baseUpdatedAt, st.lastServerUpdatedAt) : st.lastServerUpdatedAt };
          }
          if (forceOverwriteId && forceOverwriteId === item.id) payload = { ...payload, forceOverwrite: true };
          result = await API.saveNote(item.id, payload, jobReporter(item.id, st));
          if (result && result.yielded) {
            // A mid-upload edit arrived for this note: keep its SyncJobs entry alive so syncRunOne
            // continues seamlessly from the already-uploaded files without resetting to zero.
            const j = SyncJobs.get(item.id);
            if (j) j.owner = 'editor';
            continue;
          }
        }
        setOnline(true);
        // If the note was edited again while this request was in flight, a
        // newer entry replaced this one in the outbox — leave that newer
        // one (and its cached copy) alone; the next flush sends it.
        // Atomically clear outbox ONLY if no newer edit replaced this exact queuedAt token.
        const stillCurrent = await clearOutboxIfCurrent(item.id, item.queuedAt);
        if (!stillCurrent) { syncJobDrop(item.id); continue; }
        if (item.op === 'delete') {
          await removeCachedNote(item.id);
        } else {
          if (result && result.note) {
            if (Number.isFinite(result.note.rev)) st.lastServerRev = result.note.rev;
            if (Number.isFinite(result.note.updatedAt)) st.lastServerUpdatedAt = result.note.updatedAt;
            if (item.id === editingNoteId) {
              if (Number.isFinite(result.note.rev)) editingBaseRev = result.note.rev;
              if (Number.isFinite(result.note.updatedAt)) editingBaseUpdatedAt = result.note.updatedAt;
            }
          }
          await cacheNote(result.note, payload.content);
          if (payload.lockType === 'time' && payload.password2 && payload.unlockAt && lockNow() >= payload.unlockAt) {
            await cacheVault(item.id, payload.password2, result.note.updatedAt);
          }
          await keepIfAllowed(result.note);
        }
        flushErrorSeen.delete(item.id);
        flushBlockedIds.delete(item.id);
        if (item.op === 'save') syncJobEnd(item.id, 'ok');
      } catch (e) {
        if (e.isNetworkError) { setOnline(false); break; }
        // Real server error for this one item — pause automatic 30s retries so sync never loops endlessly.
        if (item.op === 'save') {
          flushBlockedIds.add(item.id);
          const fresh = flushErrorSeen.get(item.id) !== e.message;
          flushErrorSeen.set(item.id, e.message);
          if (e.conflict) {
            if (fresh) toast('This note was edited on another device. Tap Retry to overwrite.');
            syncJobEnd(item.id, 'error', 'Conflict: edited on another device \u2014 tap Retry to overwrite', () => flushOutbox({ manual: true, forceOverwriteId: item.id }));
          } else if (fresh) {
            toast(e.message || 'Couldn\u2019t finish saving.');
            syncJobEnd(item.id, 'error', 'Couldn\u2019t finish saving \u2014 kept on this device, tap to retry', () => flushOutbox({ manual: true }));
          } else {
            syncJobEnd(item.id, 'offline');
          }
        } else if (item.op === 'delete') {
          flushBlockedIds.add(item.id);
          const fresh = flushErrorSeen.get(item.id) !== e.message;
          flushErrorSeen.set(item.id, e.message);
          if (fresh) toast(e.message || 'Couldn\u2019t finish deleting note.');
        }
      } finally {
        st.inFlight = false;
        maybeContinueQueued(item.id, st);
      }
    }
  } finally {
    isFlushing = false;
    // Anything this flush opened and did not finish (connection lost) goes quiet; it is still queued.
    let dropped = false;
    for (const id of mine) { const j = SyncJobs.get(id); if (j && j.owner === 'flush') { SyncJobs.delete(id); dropped = true; } }
    if (!SyncJobs.size) pendingSyncBatchError = null;
    if (dropped && !SyncJobs.size) { resetSyncRate(); syncSrAnnouncedStart = false; syncBarHideSoon(300); }
    refreshBootSyncBanner();
    await rerenderFromLocal();
  }
}

/* ---------------------------------------------------------------------
 * Icons (inline SVG strings, reused across cards)
 * ------------------------------------------------------------------- */

const lockGlyph = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
const downloadGlyph = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 4v11m0 0-4-4m4 4 4-4"/><path d="M4 18v1a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1"/></svg>';
const trashGlyph = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h16M9 7V5a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2m1 0-.8 12.2a2 2 0 0 1-2 1.8H8.8a2 2 0 0 1-2-1.8L6 7"/></svg>';

/* ---------------------------------------------------------------------
 * State
 * ------------------------------------------------------------------- */

let notesCache = [];
let notesLoaded = false;         // becomes true after the first successful list fetch
let currentView = 'notes';
// Locked cards whose download/delete buttons have been revealed by a tap
// this session (see handleOpenCard) — in-memory only, resets on reload,
// which is fine: it's meant as light friction, not a saved preference.
// A locked card's download/delete buttons appear on the first tap and tuck
// themselves away again: after a few seconds, when you tap anywhere else,
// switch tabs, or press Escape. (They used to stay out until the page reloaded.)
const REVEAL_MS = 5000;
const revealedLockedCards = new Set();
const revealTimers = new Map();

function cardElFor(id) {
  const open = document.querySelector(`.card-open[data-id="${CSS.escape(id)}"]`);
  return open ? open.closest('.card') : null;
}

function keepRevealed(id) { // (re)starts the countdown — touching the buttons keeps them around
  clearTimeout(revealTimers.get(id));
  revealTimers.set(id, setTimeout(() => unrevealCard(id), REVEAL_MS));
}

function unrevealCard(id) {
  clearTimeout(revealTimers.get(id));
  revealTimers.delete(id);
  revealedLockedCards.delete(id);
  const el = cardElFor(id);
  if (!el) return;
  el.classList.remove('revealed');
  // After a tap, the button you pressed keeps focus, and :focus-within then
  // holds the row open forever. Let go of it — unless it's keyboard focus,
  // where staying visible is the whole point of that rule.
  const ae = document.activeElement;
  if (ae && ae !== document.body && el.contains(ae) && !ae.matches(':focus-visible')) ae.blur();
}

function hideRevealedCards(exceptId) {
  for (const id of [...revealedLockedCards]) if (id !== exceptId) unrevealCard(id);
}

function revealLockedCard(id) {
  hideRevealedCards(id);
  revealedLockedCards.add(id);
  const el = cardElFor(id);
  if (el) el.classList.add('revealed');
  keepRevealed(id);
}
let editingNoteId = null;        // generated client-side the moment the editor opens — see openEditorWithContent
let editingBaseRev = null;       // server revision when opened (for multi-device conflict detection)
let editingBaseUpdatedAt = null;
let editingCreatedAt = null;     // creation timestamp locked when note is created/opened
let noteExistsOnServer = false;  // false until this note's first background save actually succeeds
let editorAudio = {};            // clip id -> { data (audio data: URL), dur (seconds), name }
let lightboxIndex = 0;
let pendingLock = null;          // { type: 'quick'|'time', password?, password2?, unlockAt?, existing? }
let currentUnlockCreds = null;   // { password, password2? } — kept only for this editing session

// Autosave for whichever note is currently open: a throttled local cache
// (~1s, IndexedDB) plus a debounced background sync to the server, with a
// periodic safety net so a long unbroken typing session still reaches the
// server every so often instead of waiting indefinitely for a pause.
let lastAutosavedJSON = null;    // snapshot key already saved (or in flight) for the open note
let localDraftThrottle = null;
let serverSyncDebounce = null;
let serverSyncSafetyInterval = null;

// Per-note in-flight/queued sync state, keyed by note id — deliberately a
// Map rather than one flag, because a background save for a note you just
// closed can still be running while you open and start editing a
// *different* note; keying by id is what stops the two from colliding.
const syncStateByNote = new Map(); // id -> { inFlight: bool, queued: snapshot|null }

/* ---------------------------------------------------------------------
 * Start-up panel
 *
 * Shows, on the front page, every step the app takes while it opens, with what each one found and how long it took.
 * The notes saved on this device are drawn first - before anything touches the network - and the panel says so the
 * moment they are on screen; the steps after that (asking Backblaze, merging changes, sending waiting edits...)
 * carry on underneath and tick off one by one. Once everything is done it folds into a single line.
 * ------------------------------------------------------------------- */

const plural = (n, one, many) => n + ' ' + (n === 1 ? one : many);

const Boot = (() => {
  const STEPS = [
    ['shell', 'App opened'],
    ['local', 'Reading the notes saved on this device'],
    ['queue', 'Checking for edits waiting to upload'],
    ['access', 'Checking what this device may open'],
    ['list', 'Asking Backblaze for the latest notes'],
    ['merge', 'Updating this device with what changed'],
    ['upload', 'Sending edits that were waiting'],
    ['drafts', 'Looking for unsaved drafts'],
    ['tidy', 'Tidying leftover video pieces'],
  ];
  const steps = new Map(STEPS.map(([id, label]) => [id, { id, label, status: 'pending', detail: '', at: 0, ms: 0 }]));
  const clock = () => (window.performance && performance.now ? performance.now() : Date.now());
  const ICON = { pending: '○', running: '', done: '✓', skipped: '–', error: '!' };
  const fmt = (ms) => (ms < 1000 ? Math.max(1, Math.round(ms)) + '\u00a0ms' : (ms / 1000).toFixed(1) + '\u00a0s');
  let built = false;
  let finished = false;
  let readyAt = 0;
  let userOpen = null;          // null until the person taps Details; then their choice wins

  const $ = (id) => document.getElementById(id);

  function build() {
    const ol = $('boot-steps');
    if (built || !ol) return;
    built = true;
    ol.innerHTML = STEPS.map(([id, label]) =>
      `<li class="boot-step" id="boot-step-${id}" data-state="pending"><span class="boot-step-icon" aria-hidden="true"></span><span class="boot-step-main"><span class="boot-step-name">${label}</span><span class="boot-step-detail"></span></span><span class="boot-step-time"></span></li>`).join('');
    const t = $('boot-toggle');
    const head = $('boot-head');
    const toggleOpen = () => {
      userOpen = !($('boot').dataset.open === 'true');
      $('boot').dataset.open = String(userOpen);
      if (t) {
        t.setAttribute('aria-expanded', String(userOpen));
        t.textContent = userOpen ? 'Hide' : 'Details';
      }
    };
    if (t) t.addEventListener('click', (e) => { e.stopPropagation(); toggleOpen(); });
    if (head) head.addEventListener('click', toggleOpen);
  }

  function paint() {
    const box = $('boot');
    if (!box) return;
    build();
    const all = [...steps.values()];
    const settled = all.filter((s) => s.status === 'done' || s.status === 'skipped' || s.status === 'error').length;
    const failed = all.filter((s) => s.status === 'error').length;
    const localDone = steps.get('local').status !== 'pending' && steps.get('local').status !== 'running';
    for (const s of all) {
      const li = $('boot-step-' + s.id);
      if (!li) continue;
      li.dataset.state = s.status;
      li.querySelector('.boot-step-icon').textContent = ICON[s.status] || '';
      li.querySelector('.boot-step-detail').textContent = s.detail;
      li.querySelector('.boot-step-time').textContent = s.ms ? fmt(s.ms) : '';
    }
    $('boot-fill').style.transform = 'scaleX(' + (settled / all.length).toFixed(3) + ')';
    const title = $('boot-title');
    const sub = $('boot-sub');
    if (settled === all.length) {
      finished = true;
      const activeUpload = SyncJobs.size > 0;
      const hasBlocked = outboxCount > 0 && flushBlockedIds.size > 0;
      const offlinePending = outboxCount > 0 && !isOnline;
      box.dataset.state = (failed || hasBlocked || offlinePending) ? 'attention' : (activeUpload ? 'working' : 'done');
      title.textContent = failed
        ? 'Ready — ' + plural(failed, 'step needs', 'steps need') + ' attention'
        : activeUpload
          ? 'Notes loaded — uploading pending changes'
          : offlinePending
            ? 'Notes loaded — waiting for connection to sync'
            : hasBlocked
              ? 'Notes loaded — some changes need attention'
              : 'Everything is up to date';
      sub.textContent = settled + ' steps · finished in ' + fmt(clock());
      // Always stay collapsed until the user explicitly taps the bar or Details.
    } else if (localDone) {
      box.dataset.state = 'working';
      title.textContent = 'Your notes are ready';
      sub.textContent = 'Checking for changes · ' + settled + '/' + all.length + ' steps';
    } else {
      box.dataset.state = 'starting';
      title.textContent = 'Opening your notes…';
      sub.textContent = settled + ' of ' + all.length + ' steps done';
    }
  }

  function set(id, status, detail) {
    const s = steps.get(id);
    if (!s || finished) return;
    if (status === 'running') { if (s.status !== 'pending') return; s.at = clock(); }
    else {
      if (s.status === 'done' || s.status === 'skipped' || s.status === 'error') return;
      s.ms = s.at ? clock() - s.at : 0;
      if (id === 'local' && !readyAt) readyAt = clock();
    }
    s.status = status;
    if (detail !== undefined) s.detail = detail;
    paint();
  }

  return {
    init() { build(); set('shell', 'running'); set('shell', 'done', 'v' + (window.KEEPSAKE_VERSION || '')); },
    begin: (id, detail) => set(id, 'running', detail || ''),
    done: (id, detail) => { const s = steps.get(id); if (s && s.status === 'pending') { s.at = clock(); s.status = 'running'; } set(id, 'done', detail || ''); },
    skip: (id, detail) => set(id, 'skipped', detail || ''),
    fail: (id, detail) => set(id, 'error', detail || ''),
    // Everything not yet finished is marked skipped (this device was not allowed in, or the app was not set up).
    skipRest(reason) { for (const s of steps.values()) if (s.status === 'pending' || s.status === 'running') { s.status = 'skipped'; s.detail = reason || ''; } paint(); },
    refreshSyncState() {
      if (!finished) return;
      const anyFailed = Array.from(steps.values()).some((st) => st.status === 'error');
      if (anyFailed) return;
      const box = $('boot');
      const title = $('boot-title');
      if (!box || !title) return;
      const activeUpload = SyncJobs.size > 0;
      const hasBlocked = outboxCount > 0 && flushBlockedIds.size > 0;
      const offlinePending = outboxCount > 0 && !isOnline;
      box.dataset.state = (hasBlocked || offlinePending) ? 'attention' : (activeUpload ? 'working' : 'done');
      title.textContent = activeUpload
        ? 'Notes loaded — uploading pending changes'
        : offlinePending
          ? 'Notes loaded — waiting for connection to sync'
          : hasBlocked
            ? 'Notes loaded — some changes need attention'
            : 'Everything is up to date';
    },
  };
})();
function refreshBootSyncBanner() {
  if (typeof Boot !== 'undefined' && Boot && Boot.refreshSyncState) Boot.refreshSyncState();
}

/* ---------------------------------------------------------------------
 * Rendering
 * ------------------------------------------------------------------- */

function emptyStateHTML(title, body) {
  return `<div class="empty-state"><h2>${escapeHTML(title)}</h2><p>${escapeHTML(body)}</p></div>`;
}

function cardHTML(meta) {
  const isLocked = meta.lockType !== 'none';
  const typeClass = meta.lockType === 'quick' ? 'type-quick' : meta.lockType === 'time' ? 'type-time' : '';
  const revealedClass = revealedLockedCards.has(meta.id) ? ' revealed' : '';

  let pill = '';
  if (meta.lockType === 'quick') {
    pill = `<span class="lock-pill quick">${lockGlyph}Quick lock</span>`;
  } else if (meta.lockType === 'time') {
    const left = fmtCountdown(meta.unlockAt);
    pill = `<span class="lock-pill time">${lockGlyph}${left ? left + ' left' : 'Ready to open'}</span>`;
  }

  // Saved on this device but not yet pushed to the server (offline, or a
  // save that failed to reach it) — see queueOutbox/buildNotesCacheFromLocal.
  const pendingBadge = meta._pending
    ? `<span class="pending-pill" title="Saved on this device — will sync once you\u2019re back online">Not synced</span>`
    : '';

  // Normal notes keep Download / Delete inside the note (editor toolbar).
  // Locked notes must keep them on the card: Download is the only way into
  // a time-locked note before its date, and that has to work while sealed.
  const actions = isLocked ? `
        <div class="card-actions">
          <button class="icon-btn" data-action="download" data-id="${escapeHTML(meta.id)}" title="Download" aria-label="Download">${downloadGlyph}</button>
          <button class="icon-btn" data-action="delete" data-id="${escapeHTML(meta.id)}" title="Delete" aria-label="Delete">${trashGlyph}</button>
        </div>` : '';

  // The title comes from the server (stored in plain text, even for locked
  // notes). Notes locked before titles were stored there fall back to a copy
  // remembered on this device, then to a generic label.
  const lockedTitle = isLocked ? (meta.title || meta._lockedTitle || '') : '';
  const titleText = isLocked ? (lockedTitle || 'Locked note') : (meta.title || 'Untitled');
  const titleClass = isLocked && !lockedTitle ? 'card-title is-placeholder' : 'card-title';
  let snippet = meta.preview || '';
  if (isLocked) {
    snippet = meta.lockType === 'time' && !fmtCountdown(meta.unlockAt)
      ? 'Its time lock has ended — open it with your password.'
      : 'Contents hidden until unlocked.';
  }

  return `
    <article class="card ${typeClass}${revealedClass}">
      <div class="card-open" data-action="open" data-id="${escapeHTML(meta.id)}" role="button" tabindex="0">
        <div class="card-badges">${pill}${pendingBadge}</div>
        <div class="${titleClass}">${escapeHTML(titleText)}</div>
        <div class="card-snippet">${escapeHTML(snippet)}</div>
      </div>
      <div class="card-footer">
        <span class="card-meta">${fmtDate(meta.createdAt || meta.updatedAt)}${(() => {
          const fs = (window.KSFiles && typeof KSFiles.noteStorageStats === 'function') ? KSFiles.noteStorageStats().byNoteId.get(meta.id) : null;
          const fileBytes = fs ? (fs.bytes + (fs.previewBytes || 0)) : 0;
          const baseBytes = typeof meta._bytes === 'number' ? meta._bytes : 0;
          const total = baseBytes + (meta._media || 0) + fileBytes;
          return (typeof meta._bytes === 'number' || fileBytes > 0) ? ' \u00b7 ' + formatBytes(total) : '';
        })()}</span>
        ${actions}
      </div>
    </article>`;
}

// Placeholder cards while the very first list is on its way (nothing is saved on this device yet): the page has its
// final shape straight away instead of an empty gap with a "Loading" line.
function skeletonHTML(n) {
  const card = '<div class="card skeleton" aria-hidden="true"><div class="sk-line sk-title"></div><div class="sk-line"></div><div class="sk-line sk-short"></div></div>';
  return '<span class="visually-hidden" role="status">Loading your notes…</span>' + card.repeat(n || 6);
}

// Hides what a master has switched off for this device: the Locked tab, the Notes tab, the "Write something" bar and
// the lock button in the editor. Cheap and idempotent, so the render functions simply call it.
function applyAccessUI() {
  const acc = accessNow();
  if (!acc.known) return; // wait for first check-in before hiding tabs
  const set = (id, show) => { const n = document.getElementById(id); if (n) n.hidden = !show; };
  set('tab-locked', acc.locked);
  set('tab-notes', acc.notes);
  // Writing, and locking a note, stay available on every device: what a master restricts is what a device SHOWS,
  // not what it may send. A note made here is saved to Backblaze under its own type (see keepIfAllowed).
  if (currentView === 'locked' && !acc.locked && acc.notes) switchView('notes');
  else if (currentView === 'notes' && !acc.notes && acc.locked) switchView('locked');
}

function renderNotes() {
  applyAccessUI();
  const grid = document.getElementById('grid-notes');
  if (accessNow().known && !accessNow().notes) {
    grid.innerHTML = emptyStateHTML('Notes are switched off for this device', 'A master turned them off. Log in as master under Settings → Devices to change that.');
    return;
  }
  const list = notesCache.filter((m) => m.lockType === 'none');
  grid.innerHTML = list.length
    ? list.map(cardHTML).join('')
    : emptyStateHTML('No notes yet', 'Tap "Write something…" above to add your first one.');
}

function renderLocked() {
  applyAccessUI();
  const grid = document.getElementById('grid-locked');
  const acc = accessNow();
  if (acc.known && !acc.locked) {
    grid.innerHTML = emptyStateHTML('Locked notes are off for this device', 'A master has to switch them on for this device. Log in as master under Settings → Devices to do it here.');
    return;
  }
  const list = notesCache.filter((m) => m.lockType !== 'none');
  grid.innerHTML = list.length
    ? list.map(cardHTML).join('')
    : emptyStateHTML('Nothing locked', 'Lock a note from its editor and it shows up here.');
}

// A master changed what this device may open (or this device became / stopped being a master). Whatever is no
// longer allowed is forgotten here - its saved text and files - except edits still waiting to upload; the lists are
// redrawn; and anything newly allowed is fetched.
let accessBusy = false;
let accessDirty = false;
async function onAccessChanged() {
  if (accessBusy) { accessDirty = true; return; }
  accessBusy = true;
  try {
    do {
      accessDirty = false;
      const keep = new Set(await getOutboxIds());
      for (const c of await getAllCachedNotes()) {
        if (!noteAllowed(c.meta) && !keep.has(c.id)) await removeCachedNote(c.id);
      }
      await rerenderFromLocal();
      if (Config.configured() && navigator.onLine && !(window.KSDevices && KSDevices.locked())) syncFromServer();
    } while (accessDirty);
  } catch (e) { /* the next start applies it again */ }
  finally { accessBusy = false; }
}
window.addEventListener('ks-access-changed', () => { onAccessChanged(); });
window.addEventListener('ks-master-changed', () => { onAccessChanged(); });

// Locked cards show a live countdown — update text nodes in place when locked view is visible.
setInterval(() => {
  if (document.hidden || currentView !== 'locked' || dialogStack.length > 0) return;
  if (!notesCache.some((m) => m.lockType === 'time')) return;
  const grid = document.getElementById('grid-locked');
  if (!grid) return;
  let needsFullRender = false;
  for (const m of notesCache) {
    if (m.lockType !== 'time') continue;
    const openEl = grid.querySelector(`.card-open[data-id="${CSS.escape(m.id)}"]`);
    const pill = openEl && openEl.querySelector('.lock-pill.time');
    if (!pill) { needsFullRender = true; break; }
    const left = fmtCountdown(m.unlockAt);
    const nextText = left ? left + ' left' : 'Ready to open';
    const textNode = Array.from(pill.childNodes).find((n) => n.nodeType === 3);
    if (textNode) {
      if (textNode.nodeValue !== nextText) textNode.nodeValue = nextText;
    } else {
      pill.appendChild(document.createTextNode(nextText));
    }
    const snippetEl = openEl.querySelector('.card-snippet');
    if (snippetEl && !left) {
      snippetEl.textContent = 'Its time lock has ended \u2014 open it with your password.';
    }
  }
  if (needsFullRender) renderLocked();
}, 60000);

// Records a note that just reached the server: refreshes its cached copy
// (metadata + content, and the vault password for time locks), drops any
// queued entry it supersedes, and redraws the grid — straight from the
// response already in hand rather than re-fetching the whole list. This is
// what makes a save actually feel instant in the list, not just the editor.
// A note this device may not show (a master switched its type off here) is still saved to Backblaze, as the type it
// was made as, and then forgotten by this device, so it never appears here. Says so once, so it does not look lost.
const toldNotShown = new Set();
async function keepIfAllowed(note) {
  if (!note || !accessNow().known || noteAllowed(note)) return true;   // before the first check-in nothing is hidden or forgotten
  await removeCachedNote(note.id);
  if (toldNotShown.has(note.id)) return false;                          // autosaves of the same note: say it once
  toldNotShown.add(note.id);
  toast(note.lockType === 'none'
    ? 'Saved to Backblaze. This device is not set to show normal notes, so it will not appear here.'
    : 'Saved as a locked note in Backblaze. This device is not set to show locked notes, so it will not appear here.');
  return false;
}

const deletedNotes = new Set();

async function applySavedNote(noteId, note, payload, title, queuedAt) {
  const pending = await getOutboxItem(noteId);
  // Deleted while this save was in flight — never resurrect the note, and re-delete from server if needed.
  if (deletedNotes.has(noteId) || (pending && pending.op === 'delete')) {
    if (deletedNotes.has(noteId)) API.deleteNote(noteId).catch(() => {});
    return;
  }
  // The outbox entry is cleared only if it is still the one this save wrote; an edit that has
  // replaced it since stays queued, and its newer cached copy is left alone.
  if (!(await clearOutboxIfCurrent(noteId, queuedAt))) return;
  await cacheNote(note, payload.content, lockedTitleFor(payload, title), { localSaveAt: Date.now() });
  if (payload.lockType === 'time' && payload.password2 && payload.unlockAt && lockNow() >= payload.unlockAt) {
    await cacheVault(noteId, payload.password2, note.updatedAt);
  }
  if (!(await keepIfAllowed(note))) { await rerenderFromLocal(); return; }
  // Forget this device's copies of photos/audio the saved note no longer refers to.
  if (payload.mediaKeep && window.KSMedia) { try { await KSMedia.reconcile(noteId, payload.mediaKeep); } catch (e) { /* best-effort */ } }
  await rerenderFromLocal();
}

// The offline counterpart: no server response exists, so the metadata is
// built here exactly the way b2.js's metaFromBody would build it, the
// note is cached + queued for the next flush, and the grid shows it as a
// normal card marked "Not synced". Queueing is a plain put keyed by note
// id, so a later edit while still offline simply replaces this entry.
function lockedTitleFor(payload, title) {
  return payload.lockType === 'none' ? null : String(title || '');
}

function synthesizeMeta(id, payload) {
  const existing = notesCache.find((m) => m.id === id);
  const now = Date.now();
  const createdAt = existing && Number.isFinite(existing.createdAt)
    ? existing.createdAt
    : (Number.isFinite(payload.createdAt) && payload.createdAt > 0 ? payload.createdAt : now);
  const rev = existing && Number.isFinite(existing.rev)
    ? existing.rev
    : (Number.isFinite(payload.baseRev) ? payload.baseRev : undefined);
  return {
    id,
    createdAt,
    updatedAt: now,
    ...(rev !== undefined ? { rev } : {}),
    lockType: payload.lockType,
    unlockAt: payload.lockType === 'time' ? (payload.unlockAt || null) : null,
    title: String(payload.title || ''),
    preview: payload.lockType === 'none' ? String(payload.preview || '') : null,
    size: contentStoredBytes(payload.content),
    mediaSize: payload.mediaBytes > 0 ? payload.mediaBytes : undefined,
    counts: payload.mediaCounts || undefined,
  };
}

// Local-first: before a single byte goes to the bucket, the note exactly as it is about to be sent
// (text, lock, references to its photos and audio) is cached on this device AND queued in the outbox,
// and the photos/audio themselves already sit in the media store. From that moment closing the app,
// losing the connection or being killed mid-upload cannot lose the change - not even a lock - and the
// upload simply carries on from where it stopped the next time. Resolves with the outbox stamp (0 if
// the note was deleted meanwhile and nothing was written).
async function persistLocalFirst(noteId, payload, title, info) {
  if (deletedNotes.has(noteId)) return 0; // deleted meanwhile - don't resurrect it
  const queuedAt = await queueOutbox(noteId, 'save', payload, { title, batch: (info && info.batch) || {} });
  if (!queuedAt) return 0; // a queued 'delete' took precedence or outbox write failed
  const meta = synthesizeMeta(noteId, payload);
  await cacheNote(meta, payload.content, lockedTitleFor(payload, title), { localSaveAt: Date.now() });
  if (payload.lockType === 'time' && payload.password2 && payload.unlockAt && lockNow() >= payload.unlockAt) {
    await cacheVault(noteId, payload.password2, meta.updatedAt);
  }
  if (payload.mediaKeep && window.KSMedia) { try { await KSMedia.reconcile(noteId, payload.mediaKeep); } catch (e) { /* best-effort */ } }
  const st = syncStateByNote.get(noteId);
  if (!st || !st.queued) await clearLocalDraft(noteId);
  return queuedAt;
}

let lastListErrorMessage = null;
let lastServerSyncAt = 0;

// Refreshes the local cache from the server (when reachable), then pushes
// anything queued. Never throws and never blanks the grid: whatever is
// cached stays on screen if the request fails.
let syncFromServerRunning = null;
async function syncFromServer() {
  if (window.KSDevices && KSDevices.locked()) return;
  if (syncFromServerRunning) return syncFromServerRunning;
  syncFromServerRunning = _syncFromServerImpl().finally(() => { syncFromServerRunning = null; });
  return syncFromServerRunning;
}

async function _syncFromServerImpl() {
  if (!navigator.onLine) {
    setOnline(false);
    Boot.skip('list', 'No connection — showing what is saved on this device');
    Boot.skip('merge', 'Waits for a connection');
    Boot.skip('upload', 'Waits for a connection');
    return;
  }
  const listStartedAt = Date.now();
  Boot.begin('list');
  let notes;
  try {
    ({ notes } = await API.listNotes());
  } catch (e) {
    if (e.isNetworkError) {
      setOnline(false);
      Boot.fail('list', 'Could not reach Backblaze — showing what is saved on this device');
    } else {
      lastListErrorMessage = e.message;
      if (!notesLoaded) toast('Could not load notes: ' + e.message);
      Boot.fail('list', e.message);
    }
    Boot.skip('merge', 'Needs the list first');
    Boot.skip('upload', 'Waits for a connection');
    return;
  }
  lastListErrorMessage = null;
  lastServerSyncAt = Date.now();
  setOnline(true);
  Boot.done('list', plural(notes.length, 'note', 'notes') + ' in your bucket');
  learnServerTitleSupport(notes);
  // A time-locked note exists: make sure the server clock is current (a no-op while Date headers keep it fresh).
  if (window.KSB2 && notes.some((n) => n && n.lockType === 'time')) KSB2.clock.ensureFresh(30 * 60 * 1000).catch(() => {});

  Boot.begin('merge');
  const outboxIds = new Set(await getOutboxIds());
  // Notes this device may not open (a master can switch normal or locked notes off per device) are not kept here at
  // all. Until the device has been told what it may open nothing is filtered or forgotten, so that never depends on a
  // slow connection.
  const visible = accessNow().known ? notes.filter(noteAllowed) : notes;
  const serverIds = new Set(visible.map((n) => n.id));
  let changed = 0;
  // A note with a queued local change keeps its local version — a possibly
  // stale server copy must not overwrite work the server hasn't seen yet.
  const freshOutbox = new Set(await getOutboxIds());
  for (const meta of visible) {
    if (accessNow().known && !noteAllowed(meta)) continue;
    if ((localMutationTimes.get(meta.id) || 0) >= listStartedAt) continue;
    if (!freshOutbox.has(meta.id) && await cacheNoteMetaOnly(meta)) changed++;
  }
  // Cached but gone from the server (and not a local creation still waiting
  // to upload or mutated since listNotes started) means it was deleted from another device.
  let removed = 0;
  for (const c of await getAllCachedNotes()) {
    if ((localMutationTimes.get(c.id) || 0) >= listStartedAt) continue;
    if (!serverIds.has(c.id) && !freshOutbox.has(c.id)) { await removeCachedNote(c.id); removed++; }
  }
  Boot.done('merge', changed || removed ? [changed ? plural(changed, 'note', 'notes') + ' new or changed' : '', removed ? plural(removed, 'note', 'notes') + ' removed' : ''].filter(Boolean).join(' · ') : 'Already up to date');

  notesLoaded = true;
  await rerenderFromLocal();
  Boot.begin('upload', freshOutbox.size ? 'Sending ' + plural(freshOutbox.size, 'edit', 'edits') + ' (progress is in the bar at the top)' : '');
  await flushOutbox();
  Boot.done('upload', freshOutbox.size ? plural(freshOutbox.size, 'edit', 'edits') + ' handled' : 'Nothing was waiting');
  // Nothing is downloaded in the background any more. A note's text and files come when you open it, or when you press
  // Download under Settings → Offline copy (offline.js).
}

async function refreshNotes() {
  if (window.KSDevices && KSDevices.locked()) return;
  // Cards come from the local cache first — instant, and the only source
  // when there's no connection. The server fetch below just refreshes it.
  notesCache = await buildNotesCacheFromLocal();
  await refreshOutboxCount();
  if (notesCache.length) {
    notesLoaded = true;
    renderNotes();
    renderLocked();
  } else if (!notesLoaded) {
    document.getElementById('grid-notes').innerHTML = skeletonHTML(6);
    document.getElementById('grid-locked').innerHTML = skeletonHTML(3);
  }

  await syncFromServer();

  // Only reachable on a genuinely empty start: nothing cached yet AND the
  // server couldn't be reached. (A successful fetch of zero notes sets
  // notesLoaded and renders the normal "No notes yet" state instead.)
  if (!notesLoaded && !notesCache.length) {
    const offline = !navigator.onLine || !isOnline;
    const empty = emptyStateHTML(
      offline ? 'You\u2019re offline' : 'Could not load notes',
      offline
        ? 'Your notes will appear here once you\u2019ve connected at least once.'
        : (lastListErrorMessage || 'Check your connection and try again.')
    );
    document.getElementById('grid-notes').innerHTML = empty;
    document.getElementById('grid-locked').innerHTML = empty;
  }
}

function switchView(view) {
  hideRevealedCards();
  currentView = view;
  const tabNotes = document.getElementById('tab-notes');
  const tabLocked = document.getElementById('tab-locked');
  tabNotes.setAttribute('aria-selected', String(view === 'notes'));
  tabLocked.setAttribute('aria-selected', String(view === 'locked'));
  tabNotes.tabIndex = view === 'notes' ? 0 : -1;
  tabLocked.tabIndex = view === 'locked' ? 0 : -1;
  document.getElementById('grid-notes').classList.toggle('hidden', view !== 'notes');
  document.getElementById('grid-locked').classList.toggle('hidden', view !== 'locked');
}

/* ---------------------------------------------------------------------
 * Editor
 * ------------------------------------------------------------------- */

// Photos live in the text, like audio clips: each is a <ks-photo data-id> element (see hydratePhotos),
// and the photo's data: URL is kept here by id. A photo is part of the note only while its element
// is still in the text - the same rule clips follow - and it is removed from the photo viewer, never
// by a stray tap on the grid.
const PHOTO_ID_RE = /^p[a-z0-9]{6,31}$/;
let editorPhotos = {};   // photo id -> data: URL
let editorVideos = {};   // video id -> the note's record of it: { base, name, dur, w, h, parts: [{n,h,iv?}], poster, ... } (the bytes stay in parts on disk)
let lightboxIds = [];    // the photos the viewer is paging through, in text order

function newPhotoId() {
  return 'p' + Array.from(crypto.getRandomValues(new Uint8Array(8)), (x) => x.toString(16).padStart(2, '0')).join('');
}

// Ids of the photos still in the text, in the order they appear (a photo shown twice counts once).
function photoIdsInBody() {
  const seen = new Set();
  const out = [];
  document.querySelectorAll('#editor-body ks-photo').forEach((el) => {
    const id = el.getAttribute('data-id');
    if (editorPhotos[id] && !seen.has(id)) { seen.add(id); out.push(id); }
  });
  return out;
}

function editorImageList() { return photoIdsInBody().map((id) => editorPhotos[id]); }

// A grid cell is at most ~170px wide, so a 360px copy stays sharp on a phone screen. Decoding a
// full-size photo for every cell would be the slow part of a 100-photo note, so the copies are made
// two at a time, and only for cells near the screen.
const thumbUrls = new Map(); // fingerprint -> object URL
const thumbQueue = [];
let thumbActive = 0;
let thumbObserver = null;
const thumbPending = new Map(); // sig -> Promise<string>
const LAZY_PHOTO_LRU_MAX = 6;

function getLazyPhotoUrl(src) {
  const url = lazyPhotoUrls.get(src);
  if (!url) return null;
  lazyPhotoUrls.delete(src);
  lazyPhotoUrls.set(src, url);
  return url;
}

function setLazyPhotoUrl(src, blob) {
  const existing = getLazyPhotoUrl(src);
  if (existing) return existing;
  const url = URL.createObjectURL(blob);
  lazyPhotoUrls.set(src, url);
  while (lazyPhotoUrls.size > LAZY_PHOTO_LRU_MAX) {
    const oldestKey = lazyPhotoUrls.keys().next().value;
    const oldestUrl = lazyPhotoUrls.get(oldestKey);
    lazyPhotoUrls.delete(oldestKey);
    if (oldestUrl && oldestUrl.startsWith('blob:')) URL.revokeObjectURL(oldestUrl);
  }
  return url;
}

function clearThumbUrls() {
  thumbQueue.length = 0;
  thumbPending.clear();
  if (thumbObserver) { thumbObserver.disconnect(); thumbObserver = null; }
  for (const url of thumbUrls.values()) if (url.startsWith('blob:')) URL.revokeObjectURL(url);
  thumbUrls.clear();
  for (const url of lazyPhotoUrls.values()) if (url.startsWith('blob:')) URL.revokeObjectURL(url);
  lazyPhotoUrls.clear();
}

const lazyPhotoPending = new Map();

async function resolveLazyBlob(src, noteId) {
  const pendingKey = noteId + '|' + src;
  if (lazyPhotoPending.has(pendingKey)) return lazyPhotoPending.get(pendingKey);
  const p = (async () => {
    const name = KSMedia.refName(src);
    const meta = editorMediaManifest && editorMediaManifest[name];
    const loaded = await KSMedia.loadOne(noteId, name, meta, editorMediaKey);
    const fullUrl = setLazyPhotoUrl(src, loaded.blob);
    return { blob: loaded.blob, fullUrl };
  })().finally(() => { lazyPhotoPending.delete(pendingKey); });
  lazyPhotoPending.set(pendingKey, p);
  return p;
}

async function makeThumbURL(src, noteId) {
  const sig = mediaSig(src);
  if (thumbUrls.has(sig)) return thumbUrls.get(sig);
  if (thumbPending.has(sig)) return thumbPending.get(sig);
  const pending = (async () => {
    let blob = null;
    let alreadyThumb = false;
    if (isLazyPhotoRef(src)) {
      const name = KSMedia.refName(src);
      const meta = editorMediaManifest && editorMediaManifest[name];
      const loaded = KSMedia.loadThumb
        ? await KSMedia.loadThumb(noteId, name, meta, editorMediaKey)
        : await KSMedia.loadOne(noteId, name, meta, editorMediaKey);
      blob = loaded.blob;
      alreadyThumb = !!loaded.fromThumb;
    } else {
      try { blob = await (await fetch(src)).blob(); } catch (e) { blob = null; }
    }
    let url = src;
    let createdBlobUrl = false;
    if (blob && alreadyThumb) {
      url = URL.createObjectURL(blob);
      createdBlobUrl = true;
    } else if (blob) {
      try {
        const bitmap = await createImageBitmap(blob);
        const scale = Math.min(1, 360 / Math.max(bitmap.width, bitmap.height));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(bitmap.width * scale));
        canvas.height = Math.max(1, Math.round(bitmap.height * scale));
        const ctx = canvas.getContext('2d');
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
        if (bitmap.close) bitmap.close();
        const small = await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.8));
        if (small) { url = URL.createObjectURL(small); createdBlobUrl = true; }
      } catch (e) {
        if (isLazyPhotoRef(src)) { url = URL.createObjectURL(blob); createdBlobUrl = true; }
      }
    }
    if (editingNoteId !== noteId || thumbUrls.has(sig)) {
      if (createdBlobUrl && url.startsWith('blob:')) URL.revokeObjectURL(url);
      return thumbUrls.get(sig) || url;
    }
    thumbUrls.set(sig, url);
    return url;
  })().finally(() => { thumbPending.delete(sig); });
  thumbPending.set(sig, pending);
  return pending;
}

function pumpThumbs() {
  while (thumbActive < 4 && thumbQueue.length) {
    const job = thumbQueue.shift();
    if (!job.img.isConnected || job.noteId !== editingNoteId) continue;
    thumbActive++;
    const tile = job.img.closest('.photo-tile');
    makeThumbURL(job.src, job.noteId)
      .then((url) => {
        if (!job.img.isConnected || job.noteId !== editingNoteId) return;
        job.img.src = url;
        if (tile) { tile.classList.remove('is-loading', 'is-error'); }
      })
      .catch(() => {
        if (!job.img.isConnected || job.noteId !== editingNoteId) return;
        if (tile) {
          tile.classList.remove('is-loading');
          tile.classList.add('is-error');
          if (!tile.querySelector('.photo-err-msg')) {
            const msg = document.createElement('span');
            msg.className = 'photo-err-msg';
            msg.textContent = 'Tap to load';
            tile.appendChild(msg);
          }
        }
      })
      .finally(() => { thumbActive--; pumpThumbs(); });
  }
}

function wantThumb(img) {
  const src = editorPhotos[img.dataset.photoId];
  if (!src) return;
  const tile = img.closest('.photo-tile');
  const cached = thumbUrls.get(mediaSig(src));
  if (cached) {
    img.src = cached;
    if (tile) tile.classList.remove('is-loading', 'is-error');
    return;
  }
  if (tile && isLazyPhotoRef(src)) tile.classList.add('is-loading');
  thumbQueue.push({ img, src, noteId: editingNoteId });
  pumpThumbs();
}

function prioritizePhotoThumb(photoId) {
  const src = editorPhotos[photoId];
  if (!src || !isLazyPhotoRef(src)) return;
  const idx = thumbQueue.findIndex((item) => item.src === src);
  if (idx > 0) {
    const [item] = thumbQueue.splice(idx, 1);
    thumbQueue.unshift(item);
    pumpThumbs();
  } else if (idx < 0 && !thumbUrls.has(mediaSig(src))) {
    const img = document.querySelector(`#editor-body .photo-tile[data-id="${CSS.escape(photoId)}"] img`);
    if (img) {
      thumbQueue.unshift({ img, src, noteId: editingNoteId });
      pumpThumbs();
    }
  }
}

function observeThumb(img) {
  if (!('IntersectionObserver' in window)) { wantThumb(img); return; }
  if (!thumbObserver) {
    thumbObserver = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) { thumbObserver.unobserve(e.target); wantThumb(e.target); }
    }, { root: document.querySelector('.editor-scroll'), rootMargin: '700px 0px' });
  }
  thumbObserver.observe(img);
}

// Gives every <ks-photo> its tile: the picture, its size, and a button that opens the viewer.
function hydratePhotos(root) {
  root.querySelectorAll('ks-photo').forEach((el) => {
    el.setAttribute('contenteditable', 'false');
    el.textContent = '';
    const id = el.getAttribute('data-id');
    const tile = document.createElement('button');
    tile.type = 'button';
    tile.className = 'photo-tile';
    tile.dataset.id = id;
    const src = editorPhotos[id];
    if (!src) {
      tile.classList.add('is-missing');
      tile.disabled = true;
      tile.textContent = 'Photo missing';
      el.appendChild(tile);
      return;
    }
    if (isLazyPhotoRef(src) && !thumbUrls.has(mediaSig(src))) tile.classList.add('is-loading');
    const img = document.createElement('img');
    img.alt = '';
    img.draggable = false;
    img.dataset.photoId = id;
    const size = document.createElement('span');
    size.className = 'photo-size';
    size.textContent = formatBytes(estimateImageBytes(src));
    tile.append(img, size);
    el.appendChild(tile);
    observeThumb(img);
  });
  labelPhotoTiles();
}

function labelPhotoTiles() {
  const ids = photoIdsInBody();
  document.querySelectorAll('#editor-body .photo-tile[data-id]').forEach((tile) => {
    const n = ids.indexOf(tile.dataset.id) + 1;
    if (n) tile.setAttribute('aria-label', `Open photo ${n} of ${ids.length}`);
  });
}

// Where a batch of new photos goes: in a block of their own right after the line the cursor was in,
// so they sit between lines of text rather than splitting one. Photos from one batch share the block
// and so form one grid.
function beginPhotoBatch() {
  const body = document.getElementById('editor-body');
  const { todayHeader, nextSection, lastNode } = ksGetTodaySectionTail(body);
  let anchor = lastNode || todayHeader;
  // Only honor savedBodyRange if it is ALREADY inside today's top section (never accidentally drop new uploads into an older day!)
  if (savedBodyRange && body.contains(savedBodyRange.endContainer)) {
    let n = savedBodyRange.endContainer;
    while (n && n.parentNode !== body) n = n.parentNode;
    if (n && n.parentNode === body) {
      let inToday = false;
      let walk = todayHeader ? todayHeader.nextSibling : body.firstChild;
      while (walk && walk !== nextSection) {
        if (walk === n) { inToday = true; break; }
        walk = walk.nextSibling;
      }
      if (inToday) anchor = n;
    }
  }
  return { anchor, wrap: null };
}

function addPhotoToBatch(batch, dataUrl, replaceEl) {
  const body = document.getElementById('editor-body');
  const id = newPhotoId();
  editorPhotos[id] = dataUrl;
  if (!batch.wrap || !batch.wrap.isConnected) {
    const wrap = document.createElement('div');
    if (batch.anchor && batch.anchor.parentNode === body) body.insertBefore(wrap, batch.anchor.nextSibling);
    else body.appendChild(wrap);
    if (!wrap.nextSibling || (wrap.nextSibling.nodeType === 1 && wrap.nextSibling.tagName === 'KS-DATE')) {
      const line = document.createElement('div'); line.appendChild(document.createElement('br'));
      body.insertBefore(line, wrap.nextSibling);
    }
    batch.wrap = wrap;
  }
  const el = document.createElement('ks-photo');
  el.setAttribute('data-id', id);
  if (replaceEl && replaceEl.parentNode === batch.wrap) batch.wrap.replaceChild(el, replaceEl);
  else batch.wrap.appendChild(el);
  hydratePhotos(el.parentNode);
  const range = document.createRange();
  range.setStartAfter(batch.wrap);
  range.collapse(true);
  savedBodyRange = range;
  return id;
}

let allowExplicitMediaRemoval = false;
let mediaGuardObserver = null;

function runAllowingMediaRemoval(fn) {
  allowExplicitMediaRemoval = true;
  try {
    return fn();
  } finally {
    // Synchronously drain queued MutationRecords BEFORE clearing the flag so the async
    // MutationObserver microtask never sees intentional removals or note reloads.
    if (mediaGuardObserver) mediaGuardObserver.takeRecords();
    allowExplicitMediaRemoval = false;
  }
}

// Ensures there is always a clean editable line after a trailing photo/video block so the user
// can always click/tap below photos and type text immediately.
function ensureTrailingEditableLine(bodyEl) {
  if (!bodyEl) return;
  // Remove empty non-br wrapper divs left behind by photo removals
  Array.from(bodyEl.children).forEach((ch) => {
    if (ch.tagName === 'DIV' && !ch.childNodes.length) ch.remove();
  });
  const last = bodyEl.lastElementChild;
  if (last && (last.tagName === 'KS-PHOTO' || last.tagName === 'KS-VIDEO' || last.querySelector('ks-photo, ks-video'))) {
    const line = document.createElement('div');
    line.appendChild(document.createElement('br'));
    bodyEl.appendChild(line);
  }
}

function removePhoto(id) {
  runAllowingMediaRemoval(() => {
    delete editorPhotos[id];
    document.querySelectorAll(`#editor-body ks-photo[data-id="${CSS.escape(id)}"]`).forEach((el) => {
      const wrap = el.parentNode;
      el.remove();
      if (wrap && wrap.id !== 'editor-body' && wrap.tagName === 'DIV' && !wrap.childNodes.length) wrap.remove();
    });
    ensureTrailingEditableLine(document.getElementById('editor-body'));
  });
  labelPhotoTiles();
  updateSizeMeter();
  onEditorContentChanged();
}

function isMediaNode(node) {
  return !!(node && node.nodeType === 1 && (node.tagName === 'KS-PHOTO' || node.tagName === 'KS-VIDEO'));
}

function nodeHasMedia(node) {
  return isMediaNode(node) || !!(node && node.nodeType === 1 && node.querySelector('ks-photo, ks-video'));
}

// True if a non-collapsed selection intersects or contains any photo or video tile.
function selectionTouchesMedia() {
  const body = document.getElementById('editor-body');
  const sel = window.getSelection();
  if (!body || !sel || !sel.rangeCount || sel.isCollapsed) return false;
  const r = sel.getRangeAt(0);
  const media = body.querySelectorAll('ks-photo, ks-video');
  for (let i = 0; i < media.length; i++) {
    try { if (r.intersectsNode(media[i])) return true; } catch (e) { /* ignore */ }
  }
  return false;
}

// Finds the nearest meaningful leaf/element inside a container on the side facing the caret.
function boundaryChild(container, backward) {
  let cur = backward ? container.lastChild : container.firstChild;
  while (cur) {
    if (cur.nodeType === 3) {
      if (cur.nodeValue && cur.nodeValue.replace(/[\u200B\uFEFF]/g, '').length > 0) return cur;
    } else if (cur.nodeType === 1) {
      if (isMediaNode(cur)) return cur;
      if (cur.tagName === 'BR') {
        const next = backward ? cur.previousSibling : cur.nextSibling;
        if (!next) return cur;
      } else {
        const inner = boundaryChild(cur, backward);
        if (inner) return inner;
      }
    }
    cur = backward ? cur.previousSibling : cur.nextSibling;
  }
  return null;
}

// Backspace/Delete right next to a photo/video (including across <div> line boundaries,
// inside empty lines after a photo grid, or with a selection spanning photos) must NEVER
// quietly delete photos or videos from the note.
function photoNextToCaret(backward) {
  const body = document.getElementById('editor-body');
  const sel = window.getSelection();
  if (!body || !sel || !sel.rangeCount) return false;
  if (!sel.isCollapsed) return selectionTouchesMedia();
  const r = sel.getRangeAt(0);
  let node = r.startContainer;
  if (!body.contains(node)) return false;

  // If caret/focus is somehow inside a ks-photo or ks-video wrapper itself, block deletion.
  const hostEl = node.nodeType === 1 ? node : node.parentElement;
  if (hostEl && hostEl.closest && hostEl.closest('ks-photo, ks-video')) return true;

  // If inside a text node with non-empty characters between caret and the boundary, safe to delete text.
  if (node.nodeType === 3) {
    const val = node.nodeValue || '';
    const slice = backward ? val.slice(0, r.startOffset) : val.slice(r.startOffset);
    if (slice.replace(/[\u200B\uFEFF]/g, '').length > 0) return false;
  }

  // Walk outward from the caret position up to #editor-body looking for the adjacent sibling.
  let cur = node;
  let offset = r.startOffset;
  while (cur && cur !== body) {
    let sib = null;
    if (cur.nodeType === 1 && cur === node) {
      sib = backward ? cur.childNodes[offset - 1] : cur.childNodes[offset];
    } else {
      sib = backward ? cur.previousSibling : cur.nextSibling;
    }
    while (sib) {
      if (sib.nodeType === 3) {
        if (sib.nodeValue && sib.nodeValue.replace(/[\u200B\uFEFF]/g, '').length > 0) return false;
      } else if (sib.nodeType === 1) {
        if (isMediaNode(sib)) return true;
        if (nodeHasMedia(sib)) {
          const edge = boundaryChild(sib, backward);
          if (isMediaNode(edge)) return true;
          return false;
        }
        if (sib.tagName !== 'BR') return false;
      }
      sib = backward ? sib.previousSibling : sib.nextSibling;
    }
    // Check if cur itself is at the edge of its parent; keep walking up to check the parent's sibling.
    cur = cur.parentNode;
  }

  // Also check when caret is directly inside #editor-body at an element offset.
  if (node === body) {
    let sib = backward ? body.childNodes[r.startOffset - 1] : body.childNodes[r.startOffset];
    while (sib) {
      if (sib.nodeType === 3) {
        if (sib.nodeValue && sib.nodeValue.replace(/[\u200B\uFEFF]/g, '').length > 0) return false;
      } else if (sib.nodeType === 1) {
        if (isMediaNode(sib)) return true;
        if (nodeHasMedia(sib)) {
          const edge = boundaryChild(sib, backward);
          if (isMediaNode(edge)) return true;
          return false;
        }
        if (sib.tagName !== 'BR') return false;
      }
      sib = backward ? sib.previousSibling : sib.nextSibling;
    }
  }
  return false;
}

/* ---------------------------------------------------------------------
 * Videos in the text. A video is a <ks-video data-id> card (poster, length, size, and whether it is safely
 * uploaded). The video itself is never in memory: it is a list of 4 MB parts on this device (video.js), so
 * a note can hold gigabytes and still open at once. Tap the card to watch it in the player.
 * ------------------------------------------------------------------- */

const VIDEO_PLAY_ICON = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M8 5.2v13.6a1 1 0 0 0 1.5.86l11-6.8a1 1 0 0 0 0-1.72l-11-6.8A1 1 0 0 0 8 5.2z"/></svg>';
const VIDEO_FILM_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M7.5 4.5v15M16.5 4.5v15M3 9.5h4.5M3 14.5h4.5M16.5 9.5H21M16.5 14.5H21"/></svg>';
const VIDEO_STATE = {
  new:     { text: () => 'Waiting to upload', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V5m0 0-4 4m4-4 4 4"/><path d="M5 19h14"/></svg>' },
  partial: { text: (s) => `${s.total - s.pending} of ${s.total} parts uploaded`, icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V5m0 0-4 4m4-4 4 4"/><path d="M5 19h14"/></svg>' },
  synced:  { text: () => 'Saved', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>' },
  cloud:   { text: () => 'In the cloud', icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 18a4.5 4.5 0 0 1-.6-8.96A6 6 0 0 1 18 10.5a3.75 3.75 0 0 1-.5 7.5z"/></svg>' },
};
let videoStatusTimer = 0;

function videoIdsInBody() {
  const seen = new Set();
  const out = [];
  document.querySelectorAll('#editor-body ks-video').forEach((el) => {
    const id = el.getAttribute('data-id');
    if (editorVideos[id] && !seen.has(id)) { seen.add(id); out.push(id); }
  });
  return out;
}

function videoSub(v) {
  return [fmtDur(v.dur), formatBytes(KSVideo.storedBytes(v)), v.mode === 'compressed' ? 'Compressed' : 'Original'].filter(Boolean).join(' \u00b7 ');
}

function videoFileName(v) {
  const ext = { 'video/mp4': 'mp4', 'video/webm': 'webm', 'video/quicktime': 'mov', 'video/x-matroska': 'mkv', 'video/3gpp': '3gp' }[v.t] || 'mp4';
  const clean = (v.name || '').replace(/\.[a-z0-9]{2,5}$/i, '').replace(/[^\p{L}\p{N}\- ]+/gu, '').trim();
  const title = (document.getElementById('editor-title').value || 'note').replace(/[^\p{L}\p{N}\- ]+/gu, '').trim().slice(0, 40) || 'note';
  return `${clean || title + ' - video'}.${ext}`.replace(/\s+/g, '-');
}

// Gives every <ks-video> its tile.
function hydrateVideos(root) {
  root.querySelectorAll('ks-video').forEach((el) => {
    el.setAttribute('contenteditable', 'false');
    el.textContent = '';
    const id = el.getAttribute('data-id');
    const v = editorVideos[id];
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'video-card';
    card.dataset.id = id;
    if (!v) {
      card.classList.add('is-missing');
      card.disabled = true;
      card.textContent = 'Video missing';
      el.appendChild(card);
      return;
    }
    card.dataset.mode = v.mode;
    setVideoTileLabel(card, v, '');
    if (v.poster) {
      const img = document.createElement('img');
      img.className = 'vc-poster';
      img.alt = '';
      img.draggable = false;
      img.src = v.poster;
      card.appendChild(img);
    } else {
      const ph = document.createElement('span');
      ph.className = 'vc-placeholder';
      ph.innerHTML = VIDEO_FILM_ICON;
      card.appendChild(ph);
    }
    const bits = [['vc-shade', ''], ['vc-play', VIDEO_PLAY_ICON], ['vc-size', formatBytes(KSVideo.storedBytes(v))], ['vc-state', '']];
    if (v.dur > 0) bits.splice(2, 0, ['vc-dur', fmtDur(v.dur)]);
    for (const [cls, html] of bits) {
      const sp = document.createElement('span');
      sp.className = cls;
      sp.setAttribute('aria-hidden', 'true');
      if (cls === 'vc-play') sp.innerHTML = html; else sp.textContent = html;
      card.appendChild(sp);
    }
    el.appendChild(card);
  });
  refreshVideoStatus();
  if (editingNoteId && !document.getElementById('overlay-editor').classList.contains('hidden')) startVideoStatusTimer();
}

// What a screen reader and a long-press tooltip say about a tile (the tile itself only has room for icons).
function setVideoTileLabel(card, v, stateText) {
  const label = `Play video${v.name ? ' ' + v.name : ''}, ${fmtDur(v.dur)}, ${formatBytes(KSVideo.storedBytes(v))}, ${v.mode === 'compressed' ? 'compressed' : 'original'}${stateText ? ', ' + stateText : ''}`;
  card.setAttribute('aria-label', label);
  card.title = label.replace(/^Play video/, 'Video');
}

// The icon on each tile: waiting, partly uploaded, saved, or only in the cloud.
async function refreshVideoStatus() {
  if (!window.KSVideo || !editingNoteId) return;
  const noteId = editingNoteId;
  for (const card of document.querySelectorAll('#editor-body .video-card[data-id]')) {
    const v = editorVideos[card.dataset.id];
    const chip = card.querySelector('.vc-state');
    if (!v || !chip) continue;
    let st;
    try { st = await KSVideo.status(noteId, v); } catch (e) { continue; }
    if (noteId !== editingNoteId) return;
    const key = st.pending === st.total ? 'new' : st.pending > 0 ? 'partial' : st.local < st.total ? 'cloud' : 'synced';
    const def = VIDEO_STATE[key];
    chip.dataset.state = key;
    chip.innerHTML = def.icon;
    card.dataset.state = key;
    setVideoTileLabel(card, v, def.text(st));
  }
}

function startVideoStatusTimer() {
  if (videoStatusTimer) return;
  videoStatusTimer = setInterval(() => {
    if (!document.querySelector('#editor-body .video-card')) { stopVideoStatusTimer(); return; }
    refreshVideoStatus();
  }, 3000);
}
function stopVideoStatusTimer() { clearInterval(videoStatusTimer); videoStatusTimer = 0; }

// Puts a new video tile into the grid for this batch (the same kind of grid photos use), right after the line the
// cursor was in. Videos added together share one grid.
function addVideoToBatch(batch, id, entry) {
  editorVideos[id] = entry;
  const body = document.getElementById('editor-body');
  if (!batch.wrap || !batch.wrap.isConnected) {
    const wrap = document.createElement('div');
    if (batch.anchor && batch.anchor.parentNode === body) body.insertBefore(wrap, batch.anchor.nextSibling);
    else body.appendChild(wrap);
    if (!wrap.nextSibling || (wrap.nextSibling.nodeType === 1 && wrap.nextSibling.tagName === 'KS-DATE')) { const line = document.createElement('div'); line.appendChild(document.createElement('br')); body.insertBefore(line, wrap.nextSibling); }
    batch.wrap = wrap;
  }
  const el = document.createElement('ks-video');
  el.setAttribute('data-id', id);
  batch.wrap.appendChild(el);
  hydrateVideos(batch.wrap);
  const range = document.createRange();
  range.setStartAfter(batch.wrap);
  range.collapse(true);
  savedBodyRange = range;
  if (batch.wrap.scrollIntoView) batch.wrap.scrollIntoView({ block: 'nearest' });
}

function removeVideo(id) {
  runAllowingMediaRemoval(() => {
    const v = editorVideos[id];
    if (v && window.KSVideo && typeof KSVideo.release === 'function') KSVideo.release(v.base); else if (v && window.KSMedia) KSMedia.release(v.base);
    delete editorVideos[id];
    document.querySelectorAll(`#editor-body ks-video[data-id="${CSS.escape(id)}"]`).forEach((el) => {
      const wrap = el.parentNode;
      el.remove();
      if (wrap && wrap.id !== 'editor-body' && wrap.tagName === 'DIV' && !wrap.childNodes.length) wrap.remove();
    });
    ensureTrailingEditableLine(document.getElementById('editor-body'));
  });
  updateSizeMeter();
  onEditorContentChanged();
}

function closeVideoPlayer() { if (window.KSPlayer && KSPlayer.isOpen()) KSPlayer.close(); }

function openVideo(id) {
  const v = editorVideos[id];
  if (!v || !window.KSPlayer) return;
  const noteId = editingNoteId;
  KSPlayer.open({
    title: v.name || 'Video',
    sub: videoSub(v),
    poster: v.poster,
    dur: v.dur,
    getSource: (onProgress, isCancelled) => KSVideo.open(noteId, v, { onProgress, isCancelled, stream: true }),
    onDownload: () => downloadVideo(id),
    onDetails: () => { closeVideoPlayer(); openVideoDetails(id); },
    onCompress: KSVideo.canCompress() && v.dur > 0 && v.w > 0 && KSVideo.estimate({ ok: true, dur: v.dur, w: v.w, h: v.h }, KSVideo.storedBytes(v), KSVideo.PRESETS[Config.videoQuality()]).shrinks
      ? () => { closeVideoPlayer(); compressSavedVideo(id); } : null,
    onRemove: () => openConfirm('Remove this video?', 'It is taken out of the note. This can\u2019t be undone once the note is saved.', () => { closeVideoPlayer(); removeVideo(id); }, 'Remove video'),
  });
}

let lastVideoDownloadUrl = null;
function revokeLastVideoDownloadUrl() {
  if (lastVideoDownloadUrl) {
    URL.revokeObjectURL(lastVideoDownloadUrl);
    lastVideoDownloadUrl = null;
  }
}
window.addEventListener('pagehide', revokeLastVideoDownloadUrl);

async function downloadVideo(id) {
  const v = editorVideos[id];
  if (!v) return;
  const filename = videoFileName(v);
  let fileHandle = null;
  if (typeof window.showSaveFilePicker === 'function') {
    try {
      fileHandle = await window.showSaveFilePicker({ suggestedName: filename });
    } catch (e) {
      if (e && e.name === 'AbortError') return; // user cancelled save dialog
      fileHandle = null; // fall back to <a download>
    }
  }
  let openedSrc = null;
  try {
    let blob = (window.KSPlayer && KSPlayer.isOpen()) ? KSPlayer.currentBlob() : null;
    if (!blob) {
      syncBarSet('Getting video ready \u00b7 0%', 0);
      openedSrc = await KSVideo.open(editingNoteId, v, {
        onProgress: (d, t, b, bt) => syncBarSet(`Getting video ready \u00b7 ${d} of ${t} parts`, bt ? b / bt : d / t),
      });
      blob = openedSrc && openedSrc.blob;
      if (!blob) throw new Error('Video blob unavailable');
      syncBarHideSoon(300);
    }
    if (fileHandle) {
      const writable = await fileHandle.createWritable();
      await writable.write(blob);
      await writable.close();
      if (openedSrc && typeof openedSrc.revoke === 'function') openedSrc.revoke();
      toast('Saved');
      return;
    }
    revokeLastVideoDownloadUrl();
    const url = URL.createObjectURL(blob);
    lastVideoDownloadUrl = url;
    const a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    if (openedSrc && typeof openedSrc.revoke === 'function') {
      const srcRef = openedSrc;
      setTimeout(() => { try { srcRef.revoke(); } catch (_) {} }, 60000);
    }
    toast('Download started');
  } catch (e) {
    if (openedSrc && typeof openedSrc.revoke === 'function') { try { openedSrc.revoke(); } catch (_) {} }
    syncBarHideSoon(300);
    toast(e && e.userMessage ? e.message : 'Couldn\u2019t download this video');
  }
}

/* ---- compressing a video that is already in the note ---- */

async function compressSavedVideo(id) {
  const v = editorVideos[id];
  if (!v || !window.KSVideo) return;
  const noteId = editingNoteId;
  const preset = KSVideo.PRESETS[Config.videoQuality()];
  const est = KSVideo.estimate({ ok: true, dur: v.dur, w: v.w, h: v.h }, KSVideo.storedBytes(v), preset);
  if (!KSVideo.canCompress() || !est.shrinks) { toast('This video is already small \u2014 compressing wouldn\u2019t shrink it'); return; }
  openConfirm(
    'Compress this video?',
    `${formatBytes(KSVideo.storedBytes(v))} \u2192 about ${formatBytes(est.bytes)} (saves about ${formatBytes(KSVideo.storedBytes(v) - est.bytes)}), ${preset.label.toLowerCase()} strength. It plays through once, so it takes about ${mmss(v.dur)} and needs this screen open. The compressed copy replaces the original when the note is saved.`,
    async () => {
      vprepOpen('Compressing video', v.name || 'Video', v.poster);
      KeepAwake.acquire();
      try {
        vprepSet('Getting the video ready\u2026', 0, 'Joining its parts so it can be re-encoded.');
        const src = await KSVideo.open(noteId, v, {
          onProgress: (d, t) => vprepSet('Getting the video ready\u2026', (d / t) * 0.08, `Part ${d} of ${t}`),
          isCancelled: () => VPrep.cancelled,
        });
        let out;
        try {
          out = await KSVideo.compress(src.blob, preset, {
            info: { ok: true, dur: v.dur, w: v.w, h: v.h },
            onProgress: (f) => vprepSet('Compressing\u2026', 0.08 + f * 0.82, `Plays through once, so it takes as long as the video${etaText(f)}. Keep this screen open.`),
            shouldStop: () => VPrep.cancelled || !editorShowing(noteId),
          });
        } finally { src.revoke(); }
        if (!out || out.size >= KSVideo.storedBytes(v) * 0.98) { vprepClose(); toast('Kept the original \u2014 compressing wouldn\u2019t have made it smaller'); return; }
        if (!editorShowing(noteId) || !editorVideos[id]) { vprepClose(); return; }
        const nk = lockIsActive() || v.enc ? await KSMedia.noteKey(noteId, true) : null;
        const outSizeFn = KSVideo.outputSize || (KSVideo._test && KSVideo.outputSize);
        const outDim = outSizeFn ? outSizeFn({ ok: true, dur: v.dur, w: v.w, h: v.h }, preset) : { w: v.w, h: v.h };
        const entry = await KSVideo.ingest(out, { name: v.name, type: out.type, dur: v.dur, w: out.ksWidth || outDim.w, h: out.ksHeight || outDim.h, poster: v.poster, mode: 'compressed' }, {
          noteId, enc: nk,
          onProgress: (d, t) => vprepSet('Splitting into parts\u2026', 0.9 + (d / t) * 0.1, `Part ${d} of ${t}`),
          shouldStop: () => VPrep.cancelled,
        });
        if (!editorShowing(noteId) || !editorVideos[id]) { await KSVideo.discard(noteId, entry); vprepClose(); return; }
        const was = KSVideo.storedBytes(v);
        KSVideo.release(v.base);                 // the original's parts are cleaned up (here and in the bucket) once the note is saved
        editorVideos[id] = entry;
        document.querySelectorAll(`#editor-body ks-video[data-id="${CSS.escape(id)}"]`).forEach((el) => hydrateVideos(el.parentNode));
        vprepSet('Done', 1, '');
        const resultEl = document.getElementById('vprep-result');
        resultEl.textContent = `Final size ${formatBytes(KSVideo.storedBytes(entry))} (was ${formatBytes(was)})`;
        resultEl.hidden = false;
        document.getElementById('vprep-detail').hidden = true;
        document.getElementById('btn-vprep-cancel').hidden = true;
        await new Promise((r) => setTimeout(r, 1500));
        vprepClose();
        updateSizeMeter();
        onEditorContentChanged();
        toast('Video compressed \u2014 save the note to keep the smaller copy');
      } catch (e) {
        vprepClose();
        if (!(e && e.cancelled)) toast(e && e.userMessage ? e.message : 'Couldn\u2019t compress this video');
      } finally { KeepAwake.release(); }
    },
    'Compress',
    true, // not a delete: the normal button, not the red one
  );
}

/* ---- upload details: one cell per part, and a way to send what's missing ---- */

const VPARTS = { id: null, busy: false };
const VPARTS_TEXT = { saved: 'saved', waiting: 'waiting to upload', lost: 'lost \u2014 can be re-sent', gone: 'missing everywhere', unknown: 'unknown' };

async function openVideoDetails(id) {
  const v = editorVideos[id];
  if (!v) return;
  VPARTS.id = id;
  document.getElementById('vparts-name').textContent = `${v.name || 'Video'} \u00b7 ${v.parts.length} part${v.parts.length === 1 ? '' : 's'} \u00b7 ${formatBytes(KSVideo.storedBytes(v))}`;
  document.getElementById('vparts-sum').textContent = 'Checking your bucket\u2026';
  document.getElementById('vparts-grid').textContent = '';
  document.getElementById('vparts-hint').textContent = '';
  document.getElementById('btn-vparts-fix').disabled = true;
  show('overlay-vparts');
  await renderVideoDetails();
}

async function renderVideoDetails() {
  const v = editorVideos[VPARTS.id];
  if (!v) return;
  let r;
  try { r = await KSVideo.inspect(editingNoteId, v); } catch (e) { document.getElementById('vparts-sum').textContent = 'Couldn\u2019t check this video.'; return; }
  const grid = document.getElementById('vparts-grid');
  grid.textContent = '';
  r.parts.forEach((p) => {
    const cell = document.createElement('span');
    cell.className = 'vparts-cell';
    cell.dataset.state = p.state;
    cell.title = `Part ${p.index + 1} of ${r.parts.length} \u00b7 ${formatBytes(p.n)} \u00b7 ${VPARTS_TEXT[p.state]}`;
    grid.appendChild(cell);
  });
  const bits = [['saved', r.saved], ['waiting', r.waiting], ['lost', r.lost], ['missing everywhere', r.gone]].filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`);
  const summary = bits.join(' \u00b7 ') || 'No parts to show';
  grid.setAttribute('aria-label', `${r.parts.length} parts: ${summary}`);
  document.getElementById('vparts-sum').textContent = (r.online ? '' : 'Can\u2019t reach Backblaze right now \u2014 showing what this device remembers. ') + summary;
  const hint = document.getElementById('vparts-hint');
  const fixable = r.waiting + r.lost;
  if (r.gone) hint.textContent = `${r.gone} part${r.gone === 1 ? ' is' : 's are'} in neither your bucket nor this device, so this video can\u2019t be fully restored. Remove it and add it again from the original file.`;
  else if (r.lost) hint.textContent = 'Some parts have gone missing from your bucket. This device still has them: send them again below.';
  else if (r.waiting) hint.textContent = 'These parts upload when the note is saved, or send them now below.';
  else if (r.online) hint.textContent = 'Every part is in your bucket at the right size. Each save checks this again.';
  document.getElementById('btn-vparts-fix').disabled = !r.online || fixable === 0 || VPARTS.busy;
  document.getElementById('btn-vparts-fix').textContent = fixable ? `Send ${fixable} missing part${fixable === 1 ? '' : 's'}` : 'Send missing parts';
}

async function fixVideoParts() {
  const v = editorVideos[VPARTS.id];
  if (!v || VPARTS.busy) return;
  VPARTS.busy = true;
  const btn = document.getElementById('btn-vparts-fix');
  btn.disabled = true;
  KeepAwake.acquire();
  try {
    const sent = await KSVideo.repair(editingNoteId, v, {
      onProgress: (d, t) => { document.getElementById('vparts-sum').textContent = `Sending part ${Math.min(d + 1, t)} of ${t}\u2026`; },
    });
    toast(sent ? `Sent ${sent} part${sent === 1 ? '' : 's'}` : 'Nothing was missing');
  } catch (e) {
    toast(e && e.userMessage ? e.message : e && e.isNetworkError ? 'No connection \u2014 try again when you\u2019re online' : (e && e.message) || 'Couldn\u2019t send the parts');
  } finally {
    KeepAwake.release();
    VPARTS.busy = false;
    await renderVideoDetails();
    refreshVideoStatus();
  }
}

/* ---- the "Adding video" sheet: compress -> split into parts, with a way to stop ---- */

const VPrep = { cancelled: false, t0: 0 };

function vprepOpen(heading, name, poster) {
  VPrep.cancelled = false; VPrep.t0 = Date.now();
  document.getElementById('vprep-heading').textContent = heading;
  document.getElementById('vprep-name').textContent = name;
  const img = document.getElementById('vprep-thumb');
  if (poster) { img.src = poster; img.hidden = false; } else { img.removeAttribute('src'); img.hidden = true; }
  document.getElementById('vprep-result').hidden = true;
  document.getElementById('vprep-detail').hidden = false;
  document.getElementById('btn-vprep-cancel').hidden = false;
  vprepSet('Starting\u2026', 0, '');
  show('overlay-vprep');
}

function vprepSet(phase, frac, detail) {
  document.getElementById('vprep-phase').textContent = phase;
  document.getElementById('vprep-fill').style.transform = `scaleX(${Math.max(0, Math.min(1, frac)).toFixed(4)})`;
  document.getElementById('vprep-track').setAttribute('aria-valuenow', String(Math.round(frac * 100)));
  document.getElementById('vprep-pct').textContent = Math.round(frac * 100) + '%';
  document.getElementById('vprep-detail').textContent = detail || '';
}

function vprepClose() { hide('overlay-vprep'); }

const etaText = (frac) => {
  if (frac < 0.04) return '';
  const left = (Date.now() - VPrep.t0) / frac * (1 - frac) / 1000;
  return left > 3 ? ` \u00b7 about ${mmss(left)} left` : '';
};

/* ---- adding video files ---- */

const VIDEO_EXT_RE = /\.(mp4|m4v|mov|webm|mkv|avi|3gp|3g2|ogv)$/i;

// Reads each file, asks Original or Compressed (showing what each would come to), then adds them one by one.
async function attachVideoFiles(files) {
  if (!window.KSVideo || !window.KSMedia || !KSMedia.available()) {
    toast('Videos are kept in your Backblaze bucket \u2014 set it up in Settings first.');
    return 0;
  }
  const targetNoteId = editingNoteId;
  const items = [];
  let notVideo = 0;
  syncBarSet('Reading video\u2026', null);
  for (const f of files) {
    if (!/^video\//.test(f.type) && !VIDEO_EXT_RE.test(f.name)) { notVideo++; continue; }
    items.push({ file: f, name: f.name, size: f.size, info: await KSVideo.probe(f) });
  }
  syncBarHideSoon(200);
  if (!items.length) { toast(notVideo === 1 ? 'That file isn\u2019t a video' : 'Those files aren\u2019t videos'); return 0; }
  if (!editorShowing(targetNoteId)) return 0;
  const mode = await askMediaQuality('video', items);
  if (!mode) return 0;

  let added = 0; let kept = 0; let failed = 0; let compressFailed = 0; const results = [];
  const batch = beginPhotoBatch();
  try {
    for (let n = 0; n < items.length; n++) {
      const outcome = await addOneVideo(items[n], mode, n, items.length, targetNoteId, batch);
      if (outcome.cancelled) break;
      if (outcome.added) added++;
      if (outcome.compressionFailed) compressFailed++;
      else if (outcome.keptOriginal) kept++;
      if (outcome.error) { failed++; toast(outcome.error); }
      if (outcome.result) results.push(outcome.result);
    }
  } finally {
    vprepClose();
  }
  if (!failed && compressFailed) toast(compressFailed === 1 ? 'Video compression failed \u2014 kept the original file instead' : `Compression failed for ${compressFailed} videos \u2014 kept the originals instead`);
  else if (!failed && kept) toast(kept === 1 ? 'Kept the original \u2014 compressing wouldn\u2019t have made it smaller' : `Kept ${kept} originals \u2014 compressing wouldn\u2019t have made them smaller`);
  if (added) {
    updateSizeMeter();
    onEditorContentChanged();
    if (!failed && !kept && !compressFailed) toast(added === 1 ? 'Video added \u2014 it uploads in parts when the note is saved' : `${added} videos added`);
  }
  return added;
}

async function addOneVideo(item, mode, index, count, noteId, batch) {
  const file = item.file;
  const info = item.info;
  const preset = KSVideo.PRESETS[Config.videoQuality()];
  const heading = count > 1 ? `Adding video ${index + 1} of ${count}` : 'Adding video';
  const videoPh = ksCreateUploadPlaceholder({ noteId, kind: 'video', name: file.name, status: 'Preparing video…', pct: 0.05 });
  vprepOpen(heading, file.name, info.poster);
  let source = file;
  let usedMode = 'original';
  let result = '';
  let keptOriginal = false;
  let compressionFailed = false;
  try {
    if (mode === 'compressed') {
      const est = KSVideo.estimate(info, file.size, preset);
      if (!KSVideo.canCompress() || !info.ok || !est.shrinks) {
        keptOriginal = true; // already small, or this browser can't re-encode it
      } else {
        KeepAwake.acquire();
        try {
          const out = await KSVideo.compress(file, preset, {
            info,
            onProgress: (f) => vprepSet('Compressing\u2026', f * 0.9, `Plays through once, so it takes as long as the video${etaText(f)}. Keep this screen open.`),
            shouldStop: () => VPrep.cancelled || !editorShowing(noteId),
          });
          if (out && out.size < file.size * 0.98) {
            source = out; usedMode = 'compressed';
            result = `${formatBytes(file.size)} \u2192 ${formatBytes(out.size)}`;
          } else keptOriginal = true;
        } catch (e) {
          if (e && e.cancelled) { videoPh.remove(); return { cancelled: true }; }
          compressionFailed = true;
        } finally { KeepAwake.release(); }
      }
    }
    if (VPrep.cancelled || !editorShowing(noteId)) { videoPh.remove(); return { cancelled: true }; }

    const nk = await KSMedia.noteKey(noteId, true);
    const base = usedMode === 'compressed' ? 0.9 : 0;
    const outSizeFn = KSVideo.outputSize || (KSVideo._test && KSVideo.outputSize);
    const outDim = (usedMode === 'compressed' && outSizeFn) ? outSizeFn(info, preset) : { w: info.w, h: info.h };
    const entry = await KSVideo.ingest(source, {
      name: file.name, type: usedMode === 'compressed' ? source.type : (file.type || guessVideoType(file.name)),
      dur: info.dur,
      w: usedMode === 'compressed' ? (source.ksWidth || outDim.w) : info.w,
      h: usedMode === 'compressed' ? (source.ksHeight || outDim.h) : info.h,
      poster: info.poster, mode: usedMode,
    }, {
      noteId, enc: nk,
      onProgress: (done, total) => {
        const frac = base + (done / total) * (1 - base);
        videoPh.update(`Saving part ${done} of ${total} (${Math.round(frac * 100)}%)…`, frac);
        vprepSet('Splitting into parts\u2026', frac, `Part ${done} of ${total} \u00b7 each is checked and saved on this device before it uploads`);
      },
      shouldStop: () => VPrep.cancelled || !editorShowing(noteId),
    });
    if (VPrep.cancelled || !editorShowing(noteId)) { videoPh.remove(); await KSVideo.discard(noteId, entry); return { cancelled: true }; }
    // The real final size, before the card appears.
    vprepSet('Done', 1, '');
    const resultEl = document.getElementById('vprep-result');
    resultEl.textContent = usedMode === 'compressed'
      ? `Final size ${formatBytes(KSVideo.storedBytes(entry))} (was ${formatBytes(file.size)})`
      : `Final size ${formatBytes(KSVideo.storedBytes(entry))} \u00b7 ${entry.parts.length} part${entry.parts.length === 1 ? '' : 's'}`;
    resultEl.hidden = false;
    document.getElementById('vprep-detail').hidden = true;
    document.getElementById('btn-vprep-cancel').hidden = true;
    await new Promise((r) => setTimeout(r, usedMode === 'compressed' ? 1500 : 700));
    videoPh.remove();
    addVideoToBatch(batch, KSVideo.newVideoId(), entry);
    return { added: true, keptOriginal, compressionFailed, result };
  } catch (e) {
    if (e && e.cancelled) { videoPh.remove(); return { cancelled: true }; }
    videoPh.fail(e && e.userMessage ? e.message : 'Video failed');
    return { error: e && e.userMessage ? e.message : `Couldn\u2019t add ${file.name}`, keptOriginal };
  }
}

function guessVideoType(name) {
  const ext = ((/\.([a-z0-9]+)$/i.exec(name) || [])[1] || '').toLowerCase();
  return { mp4: 'video/mp4', m4v: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm', mkv: 'video/x-matroska', '3gp': 'video/3gpp', ogv: 'video/ogg' }[ext] || 'video/mp4';
}

// Parts left on this device by notes that were never saved or videos that were abandoned.
async function sweepVideoOrphans() {
  if (!window.KSMedia) return;
  try {
    const known = new Set((await getAllCachedNotes()).map((c) => c.id));
    (await getOutboxIds()).forEach((id) => known.add(id));
    (await listLocalDraftIds()).forEach((id) => known.add(id));
    if (editingNoteId && editorOpen()) known.add(editingNoteId);
    await KSMedia.sweepOrphans(known);
  } catch (e) { /* housekeeping only */ }
}

/* ---------------------------------------------------------------------
 * Lightbox — full-screen photo viewer with left/right paging, opened by
 * tapping any photo in the text. It is also the only place a photo can be
 * removed from a note, so that can't happen by a stray tap on the grid.
 * ------------------------------------------------------------------- */

function openLightbox(id) {
  const ids = photoIdsInBody();
  const i = ids.indexOf(id);
  if (i < 0) return;
  lightboxIndex = i;
  renderLightbox();
  show('overlay-lightbox');
}

function setLightboxHdLoading(loading) {
  const badge = document.getElementById('lightbox-hd-badge');
  if (badge) badge.classList.toggle('hidden', !loading);
}

function closeLightbox() {
  setLightboxHdLoading(false);
  const img = document.getElementById('lightbox-img');
  if (img) img.removeAttribute('src');
  hide('overlay-lightbox');
}

function lightboxStep(delta) {
  const total = photoIdsInBody().length;
  if (!total) return;
  lightboxIndex = (lightboxIndex + delta + total) % total;
  renderLightbox();
}

let lightboxRenderSeq = 0;

function renderLightbox() {
  const mySeq = ++lightboxRenderSeq;
  lightboxIds = photoIdsInBody();
  const total = lightboxIds.length;
  if (!total) { closeLightbox(); return; }
  if (lightboxIndex >= total) lightboxIndex = total - 1;
  if (lightboxIndex < 0) lightboxIndex = 0;
  const src = editorPhotos[lightboxIds[lightboxIndex]];
  const imgEl = document.getElementById('lightbox-img');
  const thumb = thumbUrls.get(mediaSig(src));
  const targetIdx = lightboxIndex;
  const targetNoteId = editingNoteId;
  if (isLazyPhotoRef(src)) {
    const readyFull = getLazyPhotoUrl(src);
    if (readyFull) {
      setLightboxHdLoading(false);
      imgEl.src = readyFull;
    } else {
      // Immediately display the low-quality thumbnail (fetching it if not yet in RAM)
      // and show the "Loading HD photo..." indicator until the full-resolution image arrives.
      if (thumb) {
        imgEl.src = thumb;
      } else {
        imgEl.removeAttribute('src');
        makeThumbURL(src, targetNoteId).then((tUrl) => {
          if (mySeq === lightboxRenderSeq && lightboxIndex === targetIdx && editingNoteId === targetNoteId && !document.getElementById('overlay-lightbox').classList.contains('hidden') && !getLazyPhotoUrl(src)) {
            imgEl.src = tUrl;
          }
        }).catch(() => {});
      }
      setLightboxHdLoading(true);
      resolveLazyBlob(src, targetNoteId).then(({ fullUrl }) => {
        if (mySeq === lightboxRenderSeq && lightboxIndex === targetIdx && editingNoteId === targetNoteId && !document.getElementById('overlay-lightbox').classList.contains('hidden')) {
          imgEl.src = fullUrl;
          setLightboxHdLoading(false);
        }
      }).catch((e) => {
        if (mySeq === lightboxRenderSeq && lightboxIndex === targetIdx && editingNoteId === targetNoteId && !document.getElementById('overlay-lightbox').classList.contains('hidden')) {
          setLightboxHdLoading(false);
          if (thumb || imgEl.getAttribute('src')) toast('Showing preview — connect to load HD photo.');
          else toast((e && e.message) || 'Could not load photo');
        }
      });
    }
  } else if (thumb && thumb !== src) {
    setLightboxHdLoading(true);
    imgEl.src = thumb;
    const fullImg = new Image();
    fullImg.onload = () => {
      if (mySeq === lightboxRenderSeq && lightboxIndex === targetIdx && editingNoteId === targetNoteId && !document.getElementById('overlay-lightbox').classList.contains('hidden')) {
        imgEl.src = src;
        setLightboxHdLoading(false);
      }
    };
    fullImg.onerror = () => {
      if (mySeq === lightboxRenderSeq) setLightboxHdLoading(false);
    };
    fullImg.src = src;
  } else {
    setLightboxHdLoading(false);
    imgEl.src = src;
  }
  document.getElementById('lightbox-caption').textContent =
    total > 1
      ? `${lightboxIndex + 1} of ${total} — ${formatBytes(estimateImageBytes(src))}`
      : formatBytes(estimateImageBytes(src));
  const showNav = total > 1;
  document.getElementById('btn-lightbox-prev').style.visibility = showNav ? 'visible' : 'hidden';
  document.getElementById('btn-lightbox-next').style.visibility = showNav ? 'visible' : 'hidden';
}

function confirmRemovePhoto() {
  const id = lightboxIds[lightboxIndex];
  if (!id) return;
  openConfirm('Remove this photo?', 'It is taken out of the note. This can\u2019t be undone once the note is saved.', () => {
    removePhoto(id);
    renderLightbox();
  }, 'Remove photo');
}

function setupLightbox() {
  document.getElementById('btn-lightbox-close').addEventListener('click', closeLightbox);
  document.getElementById('btn-lightbox-compress').addEventListener('click', compressSavedPhoto);
  document.getElementById('btn-lightbox-remove').addEventListener('click', confirmRemovePhoto);
  document.getElementById('btn-lightbox-prev').addEventListener('click', () => lightboxStep(-1));
  document.getElementById('btn-lightbox-next').addEventListener('click', () => lightboxStep(1));

  // Tapping the dark backdrop (but not the photo itself) closes, same as
  // most native photo viewers.
  document.getElementById('overlay-lightbox').addEventListener('click', (e) => {
    if (e.target.id === 'overlay-lightbox') closeLightbox();
  });

  document.addEventListener('keydown', (e) => {
    if (document.getElementById('overlay-lightbox').classList.contains('hidden')) return;
    if (dialogStack.length && dialogStack[dialogStack.length - 1] !== 'overlay-lightbox') return;
    if (e.key === 'ArrowLeft') lightboxStep(-1);
    else if (e.key === 'ArrowRight') lightboxStep(1);
  });

  // Swipe left/right to page between photos on touch devices.
  let touchStartX = null;
  let touchStartY = null;
  const lightbox = document.getElementById('overlay-lightbox');
  lightbox.addEventListener('touchstart', (e) => {
    if (e.touches.length > 1) { touchStartX = null; touchStartY = null; return; }
    touchStartX = e.changedTouches[0].clientX;
    touchStartY = e.changedTouches[0].clientY;
  }, { passive: true });
  lightbox.addEventListener('touchend', (e) => {
    if (touchStartX === null || touchStartY === null) return;
    if (e.touches.length > 0) { touchStartX = null; touchStartY = null; return; }
    const dx = e.changedTouches[0].clientX - touchStartX;
    const dy = e.changedTouches[0].clientY - touchStartY;
    touchStartX = null;
    touchStartY = null;
    if (Math.abs(dx) < 40 || Math.abs(dx) < Math.abs(dy) * 1.5) return; // not a deliberate horizontal swipe
    lightboxStep(dx < 0 ? 1 : -1);
  }, { passive: true });
}

function lockIsActive() { return !!(pendingLock && pendingLock.type !== 'none'); }

function renderLockSummary() {
  const el = document.getElementById('editor-lock-summary');
  const removeBtn = document.getElementById('btn-remove-lock');
  const lockBtn = document.getElementById('btn-open-lock-chooser');
  const active = lockIsActive();
  if (removeBtn) removeBtn.style.display = active ? '' : 'none';
  // The padlock is the way back into the lock settings, so it says so — and
  // lights up while a lock is on, instead of looking identical either way.
  if (lockBtn) {
    const label = active ? 'Change lock' : 'Lock this note';
    lockBtn.title = label;
    lockBtn.setAttribute('aria-label', label);
    lockBtn.setAttribute('aria-pressed', String(active));
  }
  if (!active) { el.innerHTML = ''; return; }
  let text;
  if (pendingLock.type === 'quick') {
    text = 'Quick lock on \u2014 tap the padlock to change it.';
  } else if (!pendingLock.unlockAt) {
    text = 'Time lock on \u2014 tap the padlock to change it.';
  } else if (pendingLock.unlockAt > lockNow()) {
    text = `Time-locked until ${fmtDateTime(pendingLock.unlockAt)}. Tap the padlock to change it.`;
  } else {
    text = `Time lock ended ${fmtDateTime(pendingLock.unlockAt)} \u2014 this note opens with your password.`;
  }
  el.innerHTML = `<p class="hint">${escapeHTML(text)}</p>`;
}

function noteHasContent() {
  const title = document.getElementById('editor-title').value.trim();
  const body = document.getElementById('editor-body').textContent.trim();
  const bodyEl = document.getElementById('editor-body');
  return !!(title || body || bodyEl.querySelector('ks-photo') || Ink.strokes.length
    || bodyEl.querySelector('ks-audio') || bodyEl.querySelector('ks-video')
    || bodyEl.querySelector('ks-file') || ksHasActiveUploadsForNote(editingNoteId));
}

// The Download / Delete buttons in the editor only make sense once the
// note exists (has been saved at least once).
function setExistingNoteButtons(exists) {
  document.getElementById('btn-delete-note').style.display = exists ? '' : 'none';
  document.getElementById('btn-download-note').style.display = exists ? '' : 'none';
}

// Fills every editor field from a stored content object. Old notes only
// have plain `body` text; newer ones also carry `html` and `drawing`.
/* ---------------------------------------------------------------------
 * In-note date separation system & inline file/folder attachments
 * ------------------------------------------------------------------- */

const KS_DATE_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function ksLocalDateKey(ts) {
  const d = new Date(Number.isFinite(ts) ? ts : Date.now());
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function ksFormatDateHeader(dateKey) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateKey || ''));
  if (!m) return String(dateKey || '');
  const monthIdx = Math.max(0, Math.min(11, parseInt(m[2], 10) - 1));
  return `${parseInt(m[3], 10)} ${KS_DATE_MONTHS[monthIdx]} ${m[1]}`;
}

function ksFormatCreatedStamp(ts) {
  const d = new Date(Number.isFinite(ts) ? ts : Date.now());
  const datePart = `${d.getDate()} ${KS_DATE_MONTHS[d.getMonth()]} ${d.getFullYear()}`;
  let hrs = d.getHours();
  const ampm = hrs >= 12 ? 'PM' : 'AM';
  hrs = hrs % 12 || 12;
  const mins = String(d.getMinutes()).padStart(2, '0');
  return `Created ${datePart}, ${hrs}:${mins} ${ampm}`;
}

function ksCreateDateHeaderEl(dateKey) {
  const el = document.createElement('ks-date');
  el.setAttribute('data-date', dateKey);
  el.setAttribute('contenteditable', 'false');
  el.className = 'ks-date-section';
  el.textContent = ksFormatDateHeader(dateKey);
  return el;
}

function ksHydrateDateHeaders(bodyEl) {
  if (!bodyEl) return;
  bodyEl.querySelectorAll('ks-date').forEach((el) => {
    const dk = el.getAttribute('data-date') || '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dk)) { el.remove(); return; }
    el.setAttribute('contenteditable', 'false');
    el.className = 'ks-date-section';
    el.textContent = ksFormatDateHeader(dk);
  });
}

function ksEnsureTodayHeaderOnTop(bodyEl) {
  if (!bodyEl) return null;
  const todayKey = ksLocalDateKey(Date.now());
  let todayHeader = Array.from(bodyEl.querySelectorAll('ks-date')).find((el) => el.getAttribute('data-date') === todayKey);
  if (!todayHeader) {
    todayHeader = ksCreateDateHeaderEl(todayKey);
    const blank = document.createElement('div');
    blank.innerHTML = '<br>';
    bodyEl.insertBefore(blank, bodyEl.firstChild);
    bodyEl.insertBefore(todayHeader, blank);
  }
  return todayHeader;
}

function ksGetTodaySectionTail(bodyEl) {
  const todayHeader = ksEnsureTodayHeaderOnTop(bodyEl);
  if (!todayHeader) return { todayHeader: null, nextSection: null, lastNode: null };
  let cur = todayHeader.nextSibling;
  let lastNode = todayHeader;
  while (cur && !(cur.nodeType === 1 && cur.tagName === 'KS-DATE')) {
    lastNode = cur;
    cur = cur.nextSibling;
  }
  return { todayHeader, nextSection: cur, lastNode };
}

function ksEnsureDateSectionsOnOpen(bodyEl, createdAt, isExisting) {
  if (!bodyEl) return;
  const todayKey = ksLocalDateKey(Date.now());
  const createdKey = ksLocalDateKey(createdAt);
  const existingHeaders = bodyEl.querySelectorAll('ks-date');

  // Legacy note with content but no date headers yet: anchor existing content under its original createdAt date
  if (existingHeaders.length === 0) {
    const hasContent = bodyEl.textContent.trim().length > 0 || bodyEl.querySelector('ks-photo, ks-audio, ks-video, ks-file');
    const firstKey = (isExisting && hasContent) ? createdKey : todayKey;
    bodyEl.insertBefore(ksCreateDateHeaderEl(firstKey), bodyEl.firstChild);
  }

  // Newer days ALWAYS appear at the VERY TOP of the note body (above older date sections).
  const todayHeader = ksEnsureTodayHeaderOnTop(bodyEl);
  if (todayHeader) {
    let firstLine = todayHeader.nextSibling;
    if (!firstLine || (firstLine.nodeType === 1 && firstLine.tagName === 'KS-DATE')) {
      firstLine = document.createElement('div');
      firstLine.innerHTML = '<br>';
      bodyEl.insertBefore(firstLine, todayHeader.nextSibling);
    }
    // Point savedBodyRange at today's top section so new text/media automatically starts there
    const range = document.createRange();
    range.setStart(firstLine, 0);
    range.collapse(true);
    savedBodyRange = range;
  }
  ksHydrateDateHeaders(bodyEl);
  ksRehydrateActiveUploads(bodyEl, editingNoteId);
  const scroller = document.querySelector('.editor-scroll');
  if (scroller) scroller.scrollTop = 0;
}

function ksInsertUnderTodaySection(node, replaceEl) {
  const bodyEl = document.getElementById('editor-body');
  if (!bodyEl || !node) return;
  if (replaceEl && replaceEl.parentNode) {
    replaceEl.parentNode.replaceChild(node, replaceEl);
    return;
  }
  const { nextSection } = ksGetTodaySectionTail(bodyEl);
  if (nextSection) bodyEl.insertBefore(node, nextSection);
  else bodyEl.appendChild(node);
  const after = document.createElement('div');
  after.innerHTML = '<br>';
  if (node.nextSibling) bodyEl.insertBefore(after, node.nextSibling);
  else bodyEl.appendChild(after);
}

const ksActiveUploads = new Map();
let ksUploadSeq = 0;
let ksHadActiveUploads = false;

function ksHasActiveUploadsForNote(noteId) {
  if (!noteId) return false;
  for (const u of ksActiveUploads.values()) {
    if (u.noteId === noteId && !u.done && !u.error) return true;
  }
  return false;
}

function ksHasAnyActiveUploads() {
  for (const u of ksActiveUploads.values()) {
    if (!u.done && !u.error) return true;
  }
  return false;
}

function ksUpdateMainUploadStatusBar() {
  const active = [];
  for (const u of ksActiveUploads.values()) {
    if (!u.done && !u.error) active.push(u);
  }
  KeepAwake.syncUploadHold();
  if (active.length > 0) {
    ksHadActiveUploads = true;
    const avgPct = active.reduce((s, u) => s + (typeof u.pct === 'number' ? Math.max(0, Math.min(1, u.pct)) : 0), 0) / active.length;
    const pctInt = Math.round(avgPct * 100);
    const liveSpd = fmtRate(currentUploadBps());
    let label = '';
    let meta = '';
    if (active.length === 1) {
      const u = active[0];
      label = `${u.kind === 'folder' ? 'Uploading folder' : 'Uploading'} ${u.name}`;
      meta = u.status || `${pctInt}%`;
      if (liveSpd && !meta.includes('/s')) meta += ` · ${liveSpd}`;
    } else {
      label = `Uploading ${active.length} items…`;
      meta = `${pctInt}%` + (liveSpd ? ` · ${liveSpd}` : '');
    }
    if (KeepAwake.isActive() && !meta.includes('Screen')) {
      meta += ' · Screen kept on';
    }
    if (!SyncJobs.size) {
      syncBarSet(label, avgPct, null, meta, null);
    }
    if (editingNoteId && editorShowing(editingNoteId) && active.some((u) => u.noteId === editingNoteId)) {
      if (typeof editorActivitySet === 'function') {
        editorActivitySet(`${label} · ${meta}`, avgPct);
      }
    }
  } else if (ksHadActiveUploads) {
    ksHadActiveUploads = false;
    if (!SyncJobs.size) {
      syncBarSuccess('Upload complete');
    }
    if (typeof editorActivityHide === 'function') {
      editorActivityHide(400);
    }
  }
}

function ksBuildUploadPlaceholderEl(entry) {
  const isPhoto = entry.kind === 'photo';
  const el = document.createElement('ks-upload-ph');
  el.setAttribute('contenteditable', 'false');
  el.setAttribute('data-up-id', entry.id);
  el.className = (isPhoto ? 'ks-up-photo' : 'ks-up-card') + (entry.error ? ' is-error' : '');
  if (isPhoto) {
    el.innerHTML =
      (entry.error ? '' : '<span class="ks-up-spin" aria-hidden="true"></span>') +
      '<span class="ks-up-status">' + escapeHTML(entry.error || entry.status || 'Uploading…') + '</span>';
  } else {
    const pctW = Math.max(4, Math.min(100, Math.round((entry.pct || 0) * 100)));
    el.innerHTML =
      (entry.error ? '' : '<span class="ks-up-spin" aria-hidden="true"></span>') +
      '<span class="ks-up-body">' +
        '<span class="ks-up-name">' + escapeHTML(entry.name || 'Uploading…') + '</span>' +
        '<span class="ks-up-status">' + escapeHTML(entry.error || entry.status || 'Starting…') + '</span>' +
        (entry.error ? '' : '<span class="ks-up-track"><span class="ks-up-fill" style="width:' + pctW + '%"></span></span>') +
      '</span>';
  }
  if (entry.error) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ks-up-dismiss';
    btn.textContent = '×';
    btn.title = 'Dismiss';
    btn.setAttribute('aria-label', 'Dismiss failed upload');
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      ksActiveUploads.delete(entry.id);
      el.remove();
    };
    el.appendChild(btn);
  } else if (typeof entry.onCancel === 'function') {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ks-up-cancel';
    btn.textContent = '×';
    btn.title = 'Cancel upload';
    btn.setAttribute('aria-label', 'Cancel upload');
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      btn.disabled = true;
      entry.onCancel();
    };
    el.appendChild(btn);
  }
  return el;
}

function ksRehydrateActiveUploads(bodyEl, noteId) {
  if (!bodyEl || !noteId) return;
  const pending = [];
  for (const entry of ksActiveUploads.values()) {
    if (entry.noteId === noteId && !entry.done) pending.push(entry);
  }
  if (!pending.length) return;
  let photoWrap = null;
  for (const entry of pending) {
    const existing = bodyEl.querySelector(`ks-upload-ph[data-up-id="${entry.id}"]`);
    if (existing) {
      entry.el = existing;
      continue;
    }
    const el = ksBuildUploadPlaceholderEl(entry);
    entry.el = el;
    if (entry.kind === 'photo') {
      if (!photoWrap) {
        photoWrap = document.createElement('div');
        ksInsertUnderTodaySection(photoWrap);
      }
      photoWrap.appendChild(el);
    } else {
      ksInsertUnderTodaySection(el);
    }
  }
  ksUpdateMainUploadStatusBar();
}

function ksCreateUploadPlaceholder(opts) {
  const o = opts || {};
  const entry = {
    id: 'up_' + (++ksUploadSeq),
    noteId: o.noteId || editingNoteId || '',
    kind: o.kind || 'file',
    name: o.name || 'Uploading…',
    status: o.status || 'Starting…',
    pct: typeof o.pct === 'number' ? o.pct : 0,
    error: null,
    done: false,
    onCancel: typeof o.onCancel === 'function' ? o.onCancel : null,
    el: null,
  };
  ksActiveUploads.set(entry.id, entry);

  const el = ksBuildUploadPlaceholderEl(entry);
  entry.el = el;
  if (o.parentWrap && o.parentWrap.isConnected) {
    o.parentWrap.appendChild(el);
  } else if (entry.noteId && entry.noteId === editingNoteId && editorShowing(entry.noteId)) {
    ksInsertUnderTodaySection(el);
  }
  ksUpdateMainUploadStatusBar();

  return {
    id: entry.id,
    get el() { return entry.el; },
    isDone() { return entry.done; },
    update(status, pct) {
      if (entry.done) return;
      if (status != null) entry.status = status;
      if (typeof pct === 'number' && !Number.isNaN(pct)) entry.pct = pct;
      const curEl = entry.el;
      if (curEl && curEl.isConnected) {
        const st = curEl.querySelector('.ks-up-status');
        if (st && status != null) st.textContent = status;
        const fill = curEl.querySelector('.ks-up-fill');
        if (fill && typeof pct === 'number' && !Number.isNaN(pct)) {
          fill.style.width = Math.max(4, Math.min(100, Math.round(pct * 100))) + '%';
        }
      }
      ksUpdateMainUploadStatusBar();
    },
    fail(msg) {
      if (entry.done) return;
      entry.error = msg || 'Upload failed';
      const curEl = entry.el;
      if (curEl && curEl.isConnected) {
        const fresh = ksBuildUploadPlaceholderEl(entry);
        curEl.parentNode.replaceChild(fresh, curEl);
        entry.el = fresh;
      }
      ksUpdateMainUploadStatusBar();
    },
    remove() {
      entry.done = true;
      ksActiveUploads.delete(entry.id);
      if (entry.el && entry.el.isConnected) entry.el.remove();
      ksUpdateMainUploadStatusBar();
    },
  };
}

async function ksAppendFileCardToClosedNote(targetNoteId, rec, stats) {
  if (!targetNoteId || !rec) return;
  try {
    const cached = await getCachedNote(targetNoteId);
    if (!cached || !cached.content) return;
    const meta = cached.meta || {};
    // Never overwrite a locked/encrypted note without decryption credentials.
    if ((meta.lockType && meta.lockType !== 'none') || cached.content.ciphertext) {
      toast('File uploaded — reopen and unlock the note to attach it.');
      return;
    }
    const cardHtml =
      '<ks-file data-id="' + escapeHTML(rec.id) +
      '" data-type="' + escapeHTML(rec.type || 'file') +
      '" data-name="' + escapeHTML(rec.name || '') +
      '" data-size="' + escapeHTML(String(rec.size || (stats && stats.bytes) || 0)) +
      '" data-count="' + escapeHTML(String((stats && stats.totalItems) || 0)) +
      '" data-mime="' + escapeHTML(rec.mime || '') + '"></ks-file><div><br></div>';
    const rawHtml = cached.content.html || textToHTML(cached.content.body || '');
    const doc = new DOMParser().parseFromString('<!doctype html><body>' + String(rawHtml || ''), 'text/html');
    const existingCard = doc.body.querySelector(`ks-file[data-id="${CSS.escape(rec.id)}"]`);
    if (existingCard) {
      existingCard.setAttribute('data-name', rec.name || '');
      existingCard.setAttribute('data-size', String(rec.size || (stats && stats.bytes) || 0));
      existingCard.setAttribute('data-count', String((stats && stats.totalItems) || 0));
      existingCard.setAttribute('data-mime', rec.mime || '');
    } else {
    const todayKey = ksLocalDateKey(Date.now());
    let todayHeader = doc.body.querySelector(`ks-date[data-date="${todayKey}"]`);
    if (!todayHeader) {
      todayHeader = doc.createElement('ks-date');
      todayHeader.setAttribute('data-date', todayKey);
      todayHeader.setAttribute('contenteditable', 'false');
      doc.body.insertBefore(todayHeader, doc.body.firstChild);
    }
    const frag = new DOMParser().parseFromString('<!doctype html><body>' + cardHtml, 'text/html').body;
    const nextSec = Array.from(doc.body.querySelectorAll('ks-date')).find((h) => h !== todayHeader) || null;
    while (frag.firstChild) {
      if (nextSec) doc.body.insertBefore(frag.firstChild, nextSec);
      else doc.body.appendChild(frag.firstChild);
    }
    }
    const newHtml = sanitizeHTML(doc.body.innerHTML);
    const snapshot = {
      title: cached.content.title || meta.title || '',
      html: newHtml,
      body: htmlToText(newHtml),
      images: Array.isArray(cached.content.images) ? cached.content.images.slice() : [],
      imageIds: Array.isArray(cached.content.imageIds) ? cached.content.imageIds.slice() : [],
      audio: (cached.content.audio && !Array.isArray(cached.content.audio)) ? { ...cached.content.audio } : {},
      videos: (cached.content.videos && !Array.isArray(cached.content.videos)) ? { ...cached.content.videos } : {},
      drawing: cached.content.drawing || null,
      _lazyManifest: cached.content._lazyManifest || null,
      _lazyMediaKey: cached.content._lazyMediaKey || null,
      createdAt: meta.createdAt || cached.content.createdAt || Date.now(),
      updatedAt: Date.now(),
      baseRev: (() => {
        const st = syncStateByNote.get(targetNoteId);
        const sRev = st && Number.isFinite(st.lastServerRev) ? st.lastServerRev : null;
        const mRev = Number.isFinite(meta.rev) ? meta.rev : null;
        return (mRev != null && sRev != null) ? Math.max(mRev, sRev) : (sRev != null ? sRev : mRev);
      })(),
      baseUpdatedAt: (() => {
        const st = syncStateByNote.get(targetNoteId);
        const sUpd = st && Number.isFinite(st.lastServerUpdatedAt) ? st.lastServerUpdatedAt : null;
        const mUpd = Number.isFinite(meta.updatedAt) ? meta.updatedAt : null;
        return (mUpd != null && sUpd != null) ? Math.max(mUpd, sUpd) : (sUpd != null ? sUpd : mUpd);
      })(),
      lock: null,
    };
    runSync(targetNoteId, snapshot);
  } catch (e) {
    console.warn('ksAppendFileCardToClosedNote failed:', e);
  }
}

function ksStripEmptyTopDateSection(html) {
  const doc = new DOMParser().parseFromString('<!doctype html><body>' + String(html || ''), 'text/html');
  doc.body.querySelectorAll('ks-upload-ph').forEach((n) => n.remove());
  const headers = Array.from(doc.body.querySelectorAll('ks-date'));
  if (headers.length > 1) {
    const first = headers[0];
    const second = headers[1];
    let hasStuff = false;
    let cur = first.nextSibling;
    const toRemove = [];
    while (cur && cur !== second) {
      toRemove.push(cur);
      if (cur.nodeType === 3 && cur.nodeValue.trim().length > 0) hasStuff = true;
      if (cur.nodeType === 1) {
        if (cur.textContent.trim().length > 0 || cur.querySelector('ks-photo, ks-audio, ks-video, ks-file') || /^KS-(PHOTO|AUDIO|VIDEO|FILE)$/.test(cur.tagName)) {
          hasStuff = true;
        }
      }
      cur = cur.nextSibling;
    }
    if (!hasStuff) {
      toRemove.forEach((n) => n.remove());
      first.remove();
    }
  }
  return doc.body.innerHTML;
}

function setEditorContent(content) {
  document.getElementById('editor-title').value = content.title || '';
  editorMediaManifest = (content._lazyManifest && typeof content._lazyManifest === 'object') ? { ...content._lazyManifest } : {};
  editorMediaKey = content._lazyMediaKey || null;
  clearAudioUrls();
  editorAudio = sanitizeAudioMap(content.audio);
  const bodyEl = document.getElementById('editor-body');
  bodyEl.innerHTML = content.html ? sanitizeHTML(content.html) : textToHTML(content.body);
  hydrateAudioChips(bodyEl);
  // Videos: a card whose record is gone is dropped; a record with no card yet goes at the end.
  closeVideoPlayer();
  editorVideos = window.KSVideo ? KSVideo.sanitizeMap(content.videos) : {};
  bodyEl.querySelectorAll('ks-video').forEach((el) => { if (!editorVideos[el.getAttribute('data-id')]) el.remove(); });
  const videoPlaced = new Set(Array.from(bodyEl.querySelectorAll('ks-video')).map((el) => el.getAttribute('data-id')));
  let videoWrap = null;
  for (const id of Object.keys(editorVideos)) {
    if (videoPlaced.has(id)) continue;
    if (!videoWrap) { videoWrap = document.createElement('div'); bodyEl.appendChild(videoWrap); }
    const el = document.createElement('ks-video'); el.setAttribute('data-id', id); videoWrap.appendChild(el);
  }
  hydrateVideos(bodyEl);
  clearThumbUrls();
  // Accept both data:image/... URLs and lazy ks-media:<name> references (loaded on scroll).
  editorPhotos = {};
  const loose = [];
  (content.images || []).forEach((s, i) => {
    if (typeof s !== 'string' || (!/^data:image\//.test(s) && !isLazyPhotoRef(s))) return;
    const given = Array.isArray(content.imageIds) ? content.imageIds[i] : '';
    const id = PHOTO_ID_RE.test(given || '') && !editorPhotos[given] ? given : newPhotoId();
    editorPhotos[id] = s;
    loose.push(id);
  });
  // Drop any orphaned or duplicate <ks-photo data-id> DOM nodes so one id never renders twice.
  const seenPhotoDomIds = new Set();
  bodyEl.querySelectorAll('ks-photo').forEach((el) => {
    const id = el.getAttribute('data-id');
    if (!editorPhotos[id] || seenPhotoDomIds.has(id)) { el.remove(); return; }
    seenPhotoDomIds.add(id);
  });
  const placed = new Set(Array.from(bodyEl.querySelectorAll('ks-photo')).map((el) => el.getAttribute('data-id')));
  const unplaced = loose.filter((id) => !placed.has(id));
  if (unplaced.length) {
    const wrap = document.createElement('div');
    for (const id of unplaced) { const el = document.createElement('ks-photo'); el.setAttribute('data-id', id); wrap.appendChild(el); }
    bodyEl.appendChild(wrap);
  }
  hydratePhotos(bodyEl);
  ksHydrateDateHeaders(bodyEl);
  if (window.KSFiles && typeof KSFiles.hydrateInNote === 'function') {
    if (typeof KSFiles.unlockNoteFiles === 'function' && editingNoteId) {
      const targetNoteId = editingNoteId;
      KSFiles.unlockNoteFiles(targetNoteId).then(() => {
        if (bodyEl.isConnected && editingNoteId === targetNoteId) KSFiles.hydrateInNote(bodyEl, targetNoteId);
      }).catch(() => {});
    }
    KSFiles.hydrateInNote(bodyEl, editingNoteId);
  }
  ensureTrailingEditableLine(bodyEl);
  inkLoad(content.drawing);
  updateSizeMeter();
}

function openEditorWithContent(meta, content, opts) {
  const isExisting = !!(meta && meta.id);
  const fromDraft = !!(opts && opts.fromDraft);
  // A fresh note gets its id right now, up front, rather than whenever it
  // first gets saved. Every save — the Save button, autosave, a retry —
  // then PUTs to this same id, which is what makes them all idempotent:
  // there's no "create" request that a double-tap or a network retry
  // could ever fire twice into two different notes.
  editingNoteId = isExisting ? meta.id : safeRandomUUID();
  const prevSyncState = isExisting ? syncStateByNote.get(meta.id) : null;
  const metaRev = isExisting && Number.isFinite(meta.rev) ? meta.rev : null;
  const stateRev = prevSyncState && Number.isFinite(prevSyncState.lastServerRev) ? prevSyncState.lastServerRev : null;
  editingBaseRev = (metaRev != null && stateRev != null) ? Math.max(metaRev, stateRev) : (stateRev != null ? stateRev : metaRev);
  const metaUpd = isExisting && Number.isFinite(meta.updatedAt) ? meta.updatedAt : null;
  const stateUpd = prevSyncState && Number.isFinite(prevSyncState.lastServerUpdatedAt) ? prevSyncState.lastServerUpdatedAt : null;
  editingBaseUpdatedAt = (metaUpd != null && stateUpd != null) ? Math.max(metaUpd, stateUpd) : (stateUpd != null ? stateUpd : metaUpd);
  editingCreatedAt = isExisting && Number.isFinite(meta.createdAt) ? meta.createdAt : Date.now();
  noteExistsOnServer = isExisting;
  stopAutosaveTimers();

  document.getElementById('editor-heading').textContent = isExisting ? 'Edit note' : 'New note';
  const createdStampEl = document.getElementById('editor-created-stamp');
  if (createdStampEl) createdStampEl.textContent = ksFormatCreatedStamp(editingCreatedAt);
  setDrawMode(false);
  runAllowingMediaRemoval(() => {
    setEditorContent(content);
    ksEnsureDateSectionsOnOpen(document.getElementById('editor-body'), editingCreatedAt, isExisting);
  });
  if (isExisting && meta.lockType && meta.lockType !== 'none') setLockedTitle(meta.id, String(content.title || ''));
  setExistingNoteButtons(noteExistsOnServer);

  pendingLock = (meta && meta.lockType && meta.lockType !== 'none')
    ? { type: meta.lockType, unlockAt: meta.unlockAt, existing: true }
    : null;
  renderLockSummary();
  // Baseline must be built the same way later snapshots are (captureSnapshot,
  // which carries the resolved lock passwords) or a locked note would always
  // look "changed" and get re-encrypted and re-uploaded just for being opened.
  const openedSnapshot = captureSnapshot();
  // When resuming a recovered draft, leave lastAutosavedJSON null so Save/close actually
  // persists the recovered text instead of returning early as "unchanged".
  lastAutosavedJSON = fromDraft ? null : snapshotKey(openedSnapshot);
  // A note locked before titles were stored has none. Make closing this note re-save it
  // once so every device gets the title — no edit needed.
  let titlesOnServer = false;
  try { titlesOnServer = localStorage.getItem('ks_titlesOnServer') === '1'; } catch (e) { /* private mode */ }
  if (isExisting && meta.lockType !== 'none' && meta.title == null && titlesOnServer) {
    lastAutosavedJSON = null;
  }
  seedSyncStateImages(editingNoteId, openedSnapshot);
  show('overlay-editor');
  pumpAudioQueue();
  // No auto-focus here on purpose — opening a note (new or existing)
  // should never force the keyboard open by itself. It comes up only
  // once the person actually taps into the title or body.

  // If an earlier session ended abruptly (crash, dead battery, a
  // swiped-away tab) before its background save could finish, offer to
  // bring those changes back rather than silently showing the older,
  // already-saved version underneath them.
  if (!fromDraft) maybeOfferDraftRestore(editingNoteId, content);
}

function draftContentKey(c) {
  if (!c) return '';
  return JSON.stringify({
    title: c.title || '',
    html: sanitizeHTML(c.html || textToHTML(c.body)),
    images: (c.images || []).map(mediaSig),
    audio: Object.keys(c.audio || {}).sort(),
    videos: Object.keys(c.videos || {}).sort(),
    drawing: (c.drawing && c.drawing.strokes && c.drawing.strokes.length) ? c.drawing.strokes : null,
  });
}

async function maybeOfferDraftRestore(noteId, serverContent) {
  const draft = await loadLocalDraft(noteId);
  if (!draft || !editorShowing(noteId)) return;
  if (draft.sessionId && draft.sessionId === CURRENT_SESSION_ID) return;
  const st = syncStateByNote.get(noteId);
  if ((st && (st.inFlight || st.queued)) || SyncJobs.has(noteId)) return;
  const cachedMeta = await getCachedMeta(noteId);
  if (!editorShowing(noteId)) return;
  if (cachedMeta && Number.isFinite(cachedMeta.lastLocalSaveAt) && Number.isFinite(draft.savedAt) && draft.savedAt <= cachedMeta.lastLocalSaveAt) {
    await clearLocalDraft(noteId);
    return;
  }
  const draftKey = draftContentKey(draft);
  const serverKey = draftContentKey(serverContent);
  if (draftKey === serverKey) { await clearLocalDraft(noteId); return; }
  if (!editorShowing(noteId)) return; // the user has already closed or switched notes

  openConfirm(
    'Restore unsaved draft?',
    'This note has changes from an earlier session that never made it to the server. Restore them?',
    async () => {
      if (!editorShowing(noteId)) return;
      const mergedDraft = {
        ...draft,
        _lazyManifest: { ...(editorMediaManifest || {}), ...(draft._lazyManifest || {}) },
        _lazyMediaKey: editorMediaKey || draft._lazyMediaKey || null,
      };
      runAllowingMediaRemoval(() => setEditorContent(mergedDraft));
      ksEnsureDateSectionsOnOpen(document.getElementById('editor-body'), editingCreatedAt, !!(editingNoteId && notesCache.some((m) => m.id === editingNoteId)));
      Object.values(editorVideos).forEach((v) => { if (window.KSMedia && v && v.base) KSMedia.hold(v.base); });
      onEditorContentChanged();
      toast('Draft restored');
    },
    'Restore',
    true,
    () => { clearLocalDraft(noteId); }
  );
}

/* ---------------------------------------------------------------------
 * Save payload building — shared by the Save button, autosave, and retries
 * ------------------------------------------------------------------- */

// Resolves pendingLock (plus any unlock-session password) into a plain,
// self-contained description with the actual password strings baked in.
// Doing this synchronously, the moment a save is triggered, means the
// result can be safely used by an async save later even if the user has
// since closed this note and opened a different one — it no longer
// depends on any live, mutable state.
function resolveLockForSnapshot() {
  if (!pendingLock || pendingLock.type === 'none') return null;
  const password = pendingLock.password || (currentUnlockCreds && currentUnlockCreds.password) || null;
  if (pendingLock.type === 'quick') {
    return { type: 'quick', password };
  }
  if (pendingLock.type === 'time') {
    let password2 = pendingLock.password2 || (currentUnlockCreds && currentUnlockCreds.password2) || null;
    if (!password2) {
      // Generated once and cached on pendingLock so a later autosave tick
      // (or a retry) reuses this exact value instead of silently rotating
      // it out from under a copy the note owner may already have.
      password2 = generateSecondPassword();
      pendingLock.password2 = password2;
    }
    return { type: 'time', password, password2, unlockAt: pendingLock.unlockAt };
  }
  return null;
}

function captureSnapshot() {
  const html = sanitizeHTML(ksStripEmptyTopDateSection(document.getElementById('editor-body').innerHTML));
  const imageIds = photoIdsInBody();
  return {
    title: document.getElementById('editor-title').value.trim(),
    body: htmlToText(html), // plain-text copy: previews, search, and readers that predate formatting
    html,
    images: imageIds.map((id) => editorPhotos[id]),
    imageIds,
    audio: snapshotAudio(html),
    videos: snapshotVideos(html),
    drawing: inkGetData(),
    _lazyManifest: editorMediaManifest,
    _lazyMediaKey: editorMediaKey,
    lock: resolveLockForSnapshot(),
    baseRev: editingBaseRev,
    baseUpdatedAt: editingBaseUpdatedAt,
    createdAt: editingCreatedAt,
  };
}

// Only clips that are still in the text get saved — a clip you deleted (or
// undid) doesn't linger in the note's data.
function snapshotMediaFromHtml(html) {
  const audio = {};
  const videos = {};
  const doc = new DOMParser().parseFromString('<!doctype html><body>' + String(html || ''), 'text/html');
  doc.body.querySelectorAll('ks-audio[data-id]').forEach((el) => {
    const id = el.getAttribute('data-id');
    if (id && editorAudio[id]) audio[id] = editorAudio[id];
  });
  doc.body.querySelectorAll('ks-video[data-id]').forEach((el) => {
    const id = el.getAttribute('data-id');
    if (id && editorVideos[id]) videos[id] = editorVideos[id];
  });
  return { audio, videos };
}

function snapshotAudio(html) { return snapshotMediaFromHtml(html).audio; }
function snapshotVideos(html) { return snapshotMediaFromHtml(html).videos; }

// Same, for the local-draft safety net.
function isPersistedLocked(noteId) {
  if (!noteId) return false;
  const meta = notesCache.find((m) => m.id === noteId);
  return !!(meta && meta.lockType && meta.lockType !== 'none');
}

function saveDraftNow(noteId) {
  // Never write plaintext drafts for currently locked notes OR notes still locked on the server (APP2-003 / REG-011).
  if (lockIsActive() || isPersistedLocked(noteId)) return;
  const html = sanitizeHTML(ksStripEmptyTopDateSection(document.getElementById('editor-body').innerHTML));
  const imageIds = photoIdsInBody();
  const media = snapshotMediaFromHtml(html);
  saveLocalDraft(noteId, document.getElementById('editor-title').value, htmlToText(html),
    imageIds.map((id) => editorPhotos[id]), imageIds, html, inkGetData(), media.audio, media.videos,
    editorMediaManifest);
}

async function buildSavePayload(snapshot, noteId, onPrepare) {
  const { title, body, html, images, drawing, lock } = snapshot;
  const audio = snapshot.audio || {};
  const content = { title, body, html, images };
  if (snapshot.imageIds && snapshot.imageIds.length) content.imageIds = snapshot.imageIds; // where each photo sits in the text
  if (Object.keys(audio).length) content.audio = audio;
  const hasVideos = !!(snapshot.videos && Object.keys(snapshot.videos).length);
  if (hasVideos) content.videos = snapshot.videos;
  if (snapshot._lazyManifest && Object.keys(snapshot._lazyManifest).length) content._lazyManifest = snapshot._lazyManifest;
  if (snapshot._lazyMediaKey) content._lazyMediaKey = snapshot._lazyMediaKey;
  if (drawing) content.drawing = drawing;

  // With Backblaze set up, photos and audio leave the note here \u2014 before any locking, so a
  // locked note's media is encrypted too. `stored` is what actually gets saved (and encrypted).
  let stored = content;
  let mediaKeep = null;
  let mediaBytes = 0;
  let mediaKinds = {};
  let mediaSizes = {};
  let mediaCounts = null;
  let preparedVideos = null;
  let releaseBases = [];
  let batch = {};
  const hasAudioClips = Object.keys(audio).length > 0;
  const prepWhat = hasAudioClips ? (images.length ? 'photos and audio' : 'audio') : 'photos';
  if (hasVideos && !(noteId && window.KSMedia && KSMedia.available() && window.KSVideo)) {
    throw Object.assign(new Error('Videos are kept in your Backblaze bucket \u2014 set it up in Settings first.'), { userMessage: true });
  }
  if (noteId && window.KSMedia && KSMedia.available()) {
    try {
      const ext = await KSMedia.externalize(noteId, content, !!(lock && lock.type !== 'none'),
        onPrepare ? (done, total, what) => onPrepare(done, total, what || prepWhat) : null);
      stored = ext.content;
      mediaKeep = ext.keep;
      mediaBytes = ext.bytes;
      mediaKinds = ext.kinds;
      mediaSizes = ext.sizes;
      mediaCounts = ext.counts;
      preparedVideos = ext.content.videos || null;
      releaseBases = ext.releaseBases || [];
      batch = await KSMedia.pendingKinds(noteId, ext.keep, ext.kinds); // what still has to be sent
    } catch (e) {
      const hasLazyRefs = images.some((s) => KSMedia.isRef(s)) || !!(content && content._lazyManifest);
      if ((e && (e.tooBig || e.userMessage)) || hasVideos || hasLazyRefs) throw e; // never write raw ks-media: refs, _lazyManifest, or videos into B2
      // Couldn't move the media out (say this browser won't keep it locally): fall back to
      // keeping it inside the note, exactly as before.
      stored = content; mediaKeep = null; mediaBytes = 0;
    }
  }
  let payload;

  if (!lock || lock.type === 'none') {
    payload = { lockType: 'none', title, preview: makePreview(body) || (drawing ? 'Drawing' : ''), content: stored };
  } else if (lock.type === 'quick') {
    if (!lock.password) throw new Error('missing password for quick lock');
    const record = await encryptNote(lock.password, stored);
    payload = { lockType: 'quick', title, content: record };
  } else if (lock.type === 'time') {
    if (!lock.password) throw new Error('missing password for time lock');
    const record = await encryptNote(combine(lock.password, lock.password2), stored);
    payload = { lockType: 'time', title, unlockAt: lock.unlockAt, password2: lock.password2, content: record };
  }
  if (mediaKeep) { payload.mediaKeep = mediaKeep; payload.mediaBytes = mediaBytes; payload.mediaKinds = mediaKinds; payload.mediaSizes = mediaSizes; payload.mediaCounts = mediaCounts; }
  if (Number.isFinite(snapshot.baseRev)) payload.baseRev = snapshot.baseRev;
  if (Number.isFinite(snapshot.baseUpdatedAt)) payload.baseUpdatedAt = snapshot.baseUpdatedAt;
  if (Number.isFinite(snapshot.createdAt) && snapshot.createdAt > 0) payload.createdAt = snapshot.createdAt;
  if (snapshot.forceOverwrite) payload.forceOverwrite = true;

  return { payload, batch, hasImages: images.length > 0 || hasAudioClips || hasVideos, videos: preparedVideos, releaseBases };
}

/* ---------------------------------------------------------------------
 * Background save — used by both the Save button and autosave. Always a
 * save to a note id generated client-side (see b2.js's saveNote), so
 * it's idempotent: saving the same content twice — a double-tap, a
 * retried request after a flaky connection, autosave racing the Save
 * button — just overwrites the same note instead of ever creating a
 * duplicate.
 * ------------------------------------------------------------------- */

// Called once, right when a note is opened, so the "have the photos
// actually changed since the server last saw them?" check below has a
// real baseline from the start — otherwise the very first autosave of an
// existing, already-synced note would look like a fresh photo upload.
function seedSyncStateImages(noteId, snapshot) {
  let state = syncStateByNote.get(noteId);
  if (!state) { state = { inFlight: false, queued: null }; syncStateByNote.set(noteId, state); }
  state.lastSyncedImagesJSON = mediaKey(snapshot);
}

function runSync(noteId, snapshot) {
  let state = syncStateByNote.get(noteId);
  if (!state) { state = { inFlight: false, queued: null, inFlightKey: '' }; syncStateByNote.set(noteId, state); }
  flushBlockedIds.delete(noteId); // fresh user edit clears any previous auto-retry block
  const key = snapshotKey(snapshot);

  if (state.inFlight) {
    if (key && key === state.inFlightKey && !snapshot.forceOverwrite) return; // identical to what is already uploading
    state.queued = snapshot; // latest wins — picked up cooperatively right after the current file
    if (snapshot && snapshot.lock && snapshot.lock.type !== 'none') clearLocalDraft(noteId);
    else saveSnapshotAsDraft(noteId, snapshot);
    const activeJob = SyncJobs.get(noteId);
    if (activeJob && snapshot && typeof snapshot.title === 'string') {
      activeJob.title = snapshot.title;
      scheduleSyncRender();
    }
    return;
  }
  state.inFlight = true;
  state.inFlightKey = key;
  syncRunOne(noteId, snapshot, state);
}

// editingNoteId is left set after the editor is hidden, so "is this note on screen right now?" needs the overlay too.
function editorShowing(noteId) {
  return noteId === editingNoteId && !document.getElementById('overlay-editor').classList.contains('hidden');
}

async function syncRunOne(noteId, snapshot, state, inheritedJob) {
  const editing = () => editorShowing(noteId);
  let releaseBases = [];
  let handoffJob = null;
  try {
    if (deletedNotes.has(noteId)) return;
    const job = await syncJobBegin(noteId, snapshot.title, {}, 'editor', inheritedJob || SyncJobs.get(noteId));

    // 1. Turn photos/audio into stored files (encrypting them first for a locked note). Each one is
    //    saved on this device as it is made, so this is also where "100 photos" is worked through
    //    one at a time rather than all at once.
    let built;
    try {
      built = await buildSavePayload(snapshot, noteId, (done, total, what) => {
        job.prep = { done, total, what };
        scheduleSyncRender();
      });
    } catch (e) {
      const tooBig = !!(e && e.tooBig);
      const said = !!(e && e.userMessage);
      const isLocked = !!(snapshot.lock && snapshot.lock.type !== 'none');
      const fallbackToast = isLocked
        ? 'Could not lock note \u2014 try setting the lock again.'
        : 'Couldn\u2019t prepare note to save \u2014 try again.';
      const fallbackBar = said
        ? 'Couldn\u2019t save \u2014 tap to retry'
        : tooBig
          ? 'Couldn\u2019t save \u2014 a file is too big'
          : (isLocked ? 'Couldn\u2019t save \u2014 check the lock' : 'Couldn\u2019t save \u2014 tap to retry');
      toast(tooBig || said ? e.message : fallbackToast);
      syncJobEnd(noteId, 'error', fallbackBar, () => runSync(noteId, snapshot));
      return;
    }
    job.prep = null;
    const { payload, batch } = built;
    releaseBases = built.releaseBases || [];
    // A video encrypted for a lock now lives under new part names: the editor must use those from here on, or the
    // next autosave would encrypt (and upload) it all over again.
    if (built.videos && editing()) {
      for (const [vid, nv] of Object.entries(built.videos)) {
        if (editorVideos[vid]) editorVideos[vid] = { ...editorVideos[vid], base: nv.base, parts: nv.parts, enc: nv.enc };
      }
      refreshVideoStatus();
    }

    // 2. Write it down - note, lock and queue - BEFORE uploading anything.
    let queuedAt = 0;
    try {
      queuedAt = await persistLocalFirst(noteId, payload, snapshot.title, { batch });
    } catch (e) { /* handled below via savedLocally check */ }
    const savedLocally = queuedAt > 0;
    if (deletedNotes.has(noteId) || (!savedLocally && (await getOutboxItem(noteId) || {}).op === 'delete')) {
      syncJobDrop(noteId);
      return;
    }
    if (editing() && savedLocally) {
      noteExistsOnServer = true;
      setExistingNoteButtons(true);
      document.getElementById('editor-heading').textContent = 'Edit note';
      lastAutosavedJSON = snapshotKey(snapshot); // covered now: autosave need not send the same thing again
    }
    const queued = savedLocally ? await getOutboxItem(noteId) : null;
    await fillJobFiles(job, (queued && queued.batch) || batch);
    if (!editing() && savedLocally) await rerenderFromLocal(); // the card shows its lock / "Not synced" at once
    scheduleSyncRender();

    // 3. Send it.
    try {
      if (!navigator.onLine) {
        const offlineErr = new Error('Offline');
        offlineErr.isNetworkError = true;
        throw offlineErr;
      }
      const res = await API.saveNote(noteId, payload, jobReporter(noteId, state));
      if (res && res.yielded) {
        handoffJob = job;
        return;
      }
      const { note } = res;
      if (deletedNotes.has(noteId)) {
        API.deleteNote(noteId).catch(() => { queueOutbox(noteId, 'delete', null); });
        syncJobDrop(noteId);
        return;
      }
      setOnline(true);
      learnServerTitleSupport([note]);
      flushErrorSeen.delete(noteId);
      state.lastSyncedImagesJSON = mediaKey(snapshot);
      if (Number.isFinite(note.rev)) state.lastServerRev = note.rev;
      if (Number.isFinite(note.updatedAt)) state.lastServerUpdatedAt = note.updatedAt;
      if (editing()) {
        editingBaseRev = Number.isFinite(note.rev) ? note.rev : editingBaseRev;
        editingBaseUpdatedAt = Number.isFinite(note.updatedAt) ? note.updatedAt : editingBaseUpdatedAt;
        noteExistsOnServer = true;
        setExistingNoteButtons(true);
        document.getElementById('editor-heading').textContent = 'Edit note';
        lastAutosavedJSON = snapshotKey(snapshot);
      }
      await applySavedNote(noteId, note, payload, snapshot.title, queuedAt);
      if (state.queued && !deletedNotes.has(noteId)) {
        handoffJob = job;
      } else {
        syncJobEnd(noteId, 'ok');
        flushOutbox(); // a working connection is the moment to drain anything else that's queued
      }
    } catch (e) {
      if (e.isNetworkError) {
        setOnline(false);
        if (savedLocally) {
          syncJobEnd(noteId, 'offline');
          syncBarSuccess('Saved on this device \u2014 will sync later');
        } else {
          toast('Offline and device storage is full \u2014 this edit was not saved.');
          syncJobEnd(noteId, 'error', 'Not saved (offline and local storage failed) \u2014 tap to retry', () => runSync(noteId, snapshot));
        }
      } else if (e.conflict) {
        toast('This note was edited on another device. Reopen to see the latest, or tap Retry to overwrite.');
        syncJobEnd(noteId, 'error', 'Conflict: edited on another device \u2014 tap Retry to overwrite', () => runSync(noteId, { ...snapshot, forceOverwrite: true }));
      } else {
        toast(e.message || 'Couldn\u2019t finish saving.');
        syncJobEnd(
          noteId,
          'error',
          savedLocally ? 'Couldn\u2019t finish saving \u2014 kept on this device, tap to retry' : 'Couldn\u2019t save \u2014 tap to retry',
          savedLocally ? () => flushOutbox({ manual: true }) : () => runSync(noteId, snapshot)
        );
      }
    }
  } finally {
    if (window.KSMedia && releaseBases.length) {
      for (const base of releaseBases) KSMedia.release(base);
    }
    state.inFlight = false;
    state.inFlightKey = '';
    maybeContinueQueued(noteId, state, handoffJob);
  }
}

function maybeContinueQueued(noteId, state, inheritedJob) {
  if (state.queued && !deletedNotes.has(noteId)) {
    const next = { ...state.queued };
    if (Number.isFinite(state.lastServerRev)) {
      next.baseRev = Number.isFinite(next.baseRev) ? Math.max(next.baseRev, state.lastServerRev) : state.lastServerRev;
    }
    if (Number.isFinite(state.lastServerUpdatedAt)) {
      next.baseUpdatedAt = Number.isFinite(next.baseUpdatedAt) ? Math.max(next.baseUpdatedAt, state.lastServerUpdatedAt) : state.lastServerUpdatedAt;
    }
    state.queued = null;
    state.inFlight = true;
    state.inFlightKey = snapshotKey(next);
    syncRunOne(noteId, next, state, inheritedJob || SyncJobs.get(noteId));
  } else if (inheritedJob && SyncJobs.has(noteId)) {
    // Queued edit was cancelled/deleted before handoff — close out the job cleanly so sync stops.
    syncJobDrop(noteId);
  }
}

/* ---------------------------------------------------------------------
 * Autosave scheduling — local cache is aggressive (~1s) since it's free
 * and instant; the server sync is debounced so ordinary typing doesn't
 * hit the bucket on every keystroke, with a periodic safety net so a long
 * unbroken typing session still gets flushed to the server periodically
 * rather than waiting indefinitely for a pause.
 * ------------------------------------------------------------------- */

function onEditorContentChanged() {
  if (!editorShowing(editingNoteId)) return;
  scheduleSizeMeter();

  if (!localDraftThrottle) {
    localDraftThrottle = setTimeout(() => {
      localDraftThrottle = null;
      // Never write a locked note's text to the device in plain form. Its
      // encrypted copy reaches the outbox/server seconds later anyway.
      if (editorShowing(editingNoteId) && noteHasContent() && !lockIsActive()) saveDraftNow(editingNoteId);
    }, 1000);
  }

  // Every save re-sends the whole note, so a heavy note waits a little
  // longer between autosaves.
  const delay = Math.min(10000, 2000 + Math.floor(lastNoteBytes / MB) * 1000);
  clearTimeout(serverSyncDebounce);
  serverSyncDebounce = setTimeout(triggerAutosave, delay);

  if (!serverSyncSafetyInterval) {
    serverSyncSafetyInterval = setInterval(triggerAutosave, 15000);
  }
}

function triggerAutosave() {
  if (!editorShowing(editingNoteId) || (!noteHasContent() && !noteExistsOnServer)) return;
  if (sizeProblem(noteSizeBreakdown())) return;
  const snapshot = captureSnapshot();
  const key = snapshotKey(snapshot);
  if (key === lastAutosavedJSON) return; // nothing's changed since the last successful save
  runSync(editingNoteId, snapshot);
}

function stopAutosaveTimers() {
  clearTimeout(localDraftThrottle); localDraftThrottle = null;
  clearTimeout(serverSyncDebounce); serverSyncDebounce = null;
  clearInterval(serverSyncSafetyInterval); serverSyncSafetyInterval = null;
}

/* ---------------------------------------------------------------------
 * Closing the editor — Save and the ✕/Escape close path do the same
 * thing: hand off to the background and close immediately, so the app
 * never sits there with a spinner while a photo uploads. There's no
 * separate "discard changes?" prompt anymore, because with autosave
 * running there's essentially never anything un-cached to lose — closing
 * just triggers one final sync of whatever's changed in the last moment.
 * ------------------------------------------------------------------- */

function closeEditorAndSync(isExplicitSave) {
  const noteId = editingNoteId;
  if (!noteId || !editorShowing(noteId)) return;
  const problem = sizeProblem(noteSizeBreakdown());
  const overLimit = !!problem;

  if (overLimit && isExplicitSave) {
    toast(problem + ' Fix that, then save.');
    return;
  }

  stopAutosaveTimers();
  setDrawMode(false);

  // A brand-new, still-empty note is simply dropped. A note that already
  // exists is different: emptying it is a real edit and must be saved, not
  // silently thrown away (it used to pop back with its old text).
  if (!noteHasContent() && !noteExistsOnServer) {
    clearLocalDraft(noteId);
    hide('overlay-editor');
    currentUnlockCreds = null;
    return;
  }

  if (overLimit) {
    if (lockIsActive()) {
      // Never write a locked note's plaintext to IndexedDB drafts; keep editor open so user can trim it.
      toast(problem + ' Trim the note before closing so your locked text stays encrypted.');
      return;
    }
    saveDraftNow(noteId);
    hide('overlay-editor');
    currentUnlockCreds = null;
    toast('Kept on this device only \u2014 ' + problem.charAt(0).toLowerCase() + problem.slice(1) + ' Fix that to sync it.');
    return;
  }

  const snapshot = captureSnapshot();
  const key = snapshotKey(snapshot);
  hide('overlay-editor'); // instant — the real work continues below, in the background
  currentUnlockCreds = null;

  if (key === lastAutosavedJSON) {
    const st = syncStateByNote.get(noteId);
    if (!st || !st.queued) clearLocalDraft(noteId);
    return; // autosave already has this exact version covered
  }
  runSync(noteId, snapshot);
}

function saveNote() { closeEditorAndSync(true); }
function attemptCloseEditor() { closeEditorAndSync(false); }

function confirmDelete(id, fromEditor) {
  openConfirm('Delete this note?', 'This can\u2019t be undone.', async () => {
    // Cancel anything still waiting to autosave this note \u2014 otherwise a save
    // queued a moment ago lands after the delete and brings the note back.
    if (fromEditor && editingNoteId === id) {
      stopAutosaveTimers();
      setDrawMode(false);
      editingNoteId = null;
      lastAutosavedJSON = null;
    }
    deletedNotes.add(id);
    const doomed = syncStateByNote.get(id);
    if (doomed) doomed.queued = null;
    // Local-first: it disappears from the cache and grid right away, and the
    // server delete is queued in the outbox so it still happens if there's
    // no connection right now (or the request fails).
    await removeCachedNote(id);
    await clearLocalDraft(id);
    unrevealCard(id);
    if (fromEditor) hide('overlay-editor');
    await queueOutbox(id, 'delete', null);
    await rerenderFromLocal();

    if (!navigator.onLine) {
      setOnline(false);
      toast('Deleted — will sync once you\u2019re back online.');
      return;
    }
    try {
      try {
        await API.deleteNote(id);
      } catch (delErr) {
        if (delErr.status !== 404) throw delErr; // already gone server-side = success
      }
      if (window.KSFiles && typeof KSFiles.deleteForNote === 'function') {
        KSFiles.deleteForNote(id).catch(() => {});
      }
      setOnline(true);
      await clearOutbox(id);
      toast('Deleted');
    } catch (e) {
      if (e.isNetworkError) {
        setOnline(false);
        toast('Deleted — will sync once you\u2019re back online.');
      } else {
        toast('Deleted here, but the server said: ' + e.message);
      }
    }
  });
}

/* ---------------------------------------------------------------------
 * Lock chooser
 * ------------------------------------------------------------------- */

function resetLockChooser() {
  document.getElementById('choice-quick').classList.remove('selected');
  document.getElementById('choice-time').classList.remove('selected');
  document.getElementById('quick-lock-fields').style.display = 'none';
  document.getElementById('time-lock-fields').style.display = 'none';
  ['quick-password', 'quick-password-confirm', 'time-password', 'time-password-confirm', 'time-unlock-at']
    .forEach((id) => { document.getElementById(id).value = ''; });
  document.getElementById('quick-lock-error').classList.add('visually-hidden');
  document.getElementById('time-lock-error').classList.add('visually-hidden');
  document.getElementById('time-unlock-at').min = localDatetimeInputMin();
  document.getElementById('btn-confirm-quick-lock').textContent = 'Set quick lock';
  document.getElementById('btn-confirm-time-lock').textContent = 'Set time lock';
  document.getElementById('choice-quick').setAttribute('aria-pressed', 'false');
  document.getElementById('choice-time').setAttribute('aria-pressed', 'false');
  const status = document.getElementById('time-lock-status');
  status.textContent = '';
  status.hidden = true;
}

// <input type="datetime-local"> wants local "YYYY-MM-DDTHH:mm", not a timestamp.
function toLocalDatetimeInput(ts) {
  const d = new Date(ts);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function updateTimeLockHint() {
  const status = document.getElementById('time-lock-status');
  const input = document.getElementById('time-unlock-at');
  if (!status || !input) return;
  const val = input.value;
  const ts = val ? new Date(val).getTime() : NaN;
  const offsetMs = (window.KSB2 && KSB2.clock && KSB2.clock.known()) ? KSB2.clock.offset() : 0;
  const parts = [];
  if (Number.isFinite(ts)) {
    parts.push(ts > lockNow() ? `Will unlock ${fmtDateTime(ts)}.` : `Selected time (${fmtDateTime(ts)}) is in the past.`);
  }
  if (Math.abs(offsetMs) > 60000) {
    const mins = Math.round(Math.abs(offsetMs) / 60000);
    parts.push(`Note: this device\u2019s clock is ~${mins} min ${offsetMs > 0 ? 'behind' : 'ahead of'} Backblaze\u2019s clock; time locks use Backblaze\u2019s clock.`);
  }
  if (parts.length) {
    status.textContent = parts.join(' ');
    status.hidden = false;
  } else {
    status.textContent = '';
    status.hidden = true;
  }
}

// Reopening the dialog on a note that already has a lock shows that lock
// (kind, password, date) instead of a blank form.
function prefillLockChooser() {
  const lock = pendingLock;
  if (!lock || lock.type === 'none') return;
  const kind = lock.type; // 'quick' | 'time'
  // A lock set moments ago holds its password; one from unlocking an existing
  // note has it in the unlock session instead.
  const pw = lock.password || (currentUnlockCreds && currentUnlockCreds.password) || '';
  document.getElementById('choice-' + kind).click(); // selects it and reveals its fields
  document.getElementById(kind + '-password').value = pw;
  document.getElementById(kind + '-password-confirm').value = pw;
  if (kind === 'time' && lock.unlockAt) {
    // Show the date that is actually set \u2014 including one that has already
    // passed (the usual case when reopening a note after its time lock ended;
    // it used to come up blank, and "Update" then demanded a new date).
    document.getElementById('time-unlock-at').value = toLocalDatetimeInput(lock.unlockAt);
    const status = document.getElementById('time-lock-status');
    status.textContent = lock.unlockAt > lockNow()
      ? `Currently set to unlock ${fmtDateTime(lock.unlockAt)}.`
      : `This lock\u2019s date (${fmtDateTime(lock.unlockAt)}) has passed, so the note opens with just your password. Pick a new future date to seal it again, or keep it as it is.`;
    status.hidden = false;
  }
  document.getElementById('btn-confirm-' + kind + '-lock').textContent = 'Update ' + kind + ' lock';
}

function openLockChooser() {
  resetLockChooser();
  prefillLockChooser();
  show('overlay-lock-chooser');
}

/* ---------------------------------------------------------------------
 * Unlock flow
 * ------------------------------------------------------------------- */

let openSeq = 0;

function openUnlockFlow(meta) {
  const mySeq = ++openSeq;
  document.getElementById('unlock-heading').textContent =
    meta.lockType === 'quick' ? 'Quick-locked note' : 'Time-locked note';
  const body = document.getElementById('unlock-body');

  if (meta.lockType === 'quick') {
    body.innerHTML = `
      <div class="field">
        <label for="unlock-password">Password</label>
        <input type="password" id="unlock-password" autocomplete="current-password">
      </div>
      <p class="field error" id="unlock-error" style="display:none;"></p>
      <div class="btn-row">
        <button class="btn btn-primary" id="btn-do-unlock">Open</button>
        <button class="btn btn-ghost" data-close="overlay-unlock">Cancel</button>
      </div>`;
    show('overlay-unlock');
    document.getElementById('unlock-password').focus();
    document.getElementById('btn-do-unlock').addEventListener('click', async (ev) => {
      const btn = ev.currentTarget;
      if (btn.disabled) return;
      const pw = document.getElementById('unlock-password').value;
      const err = document.getElementById('unlock-error');
      err.style.display = 'none';
      setBusy(btn, true, 'Opening\u2026');
      try {
        const record = await fetchNoteContent(meta);
        const content = await inflateForOpen(meta, await decryptNote(pw, record));
        if (mySeq !== openSeq) return;
        currentUnlockCreds = { password: pw };
        hide('overlay-unlock');
        openEditorWithContent(meta, content);
      } catch (e) {
        if (mySeq !== openSeq) return;
        err.textContent = unlockErrorText(e, 'Wrong password.');
        err.style.display = '';
      } finally {
        setBusy(btn, false);
      }
    });
    return;
  }

  // time lock
  const remaining = fmtCountdown(meta.unlockAt);

  if (!remaining) {
    body.innerHTML = `
      <p class="hint" style="margin-bottom:14px;">This note's lock period has ended — enter your password to open it.</p>
      <div class="field">
        <label for="unlock-password">Password</label>
        <input type="password" id="unlock-password" autocomplete="current-password">
      </div>
      <p class="field error" id="unlock-error" style="display:none;"></p>
      <div class="btn-row">
        <button class="btn btn-primary" id="btn-do-unlock">Open</button>
        <button class="btn btn-ghost" data-close="overlay-unlock">Cancel</button>
      </div>`;
    show('overlay-unlock');
    document.getElementById('unlock-password').focus();
    document.getElementById('btn-do-unlock').addEventListener('click', async (ev) => {
      const btn = ev.currentTarget;
      if (btn.disabled) return;
      const pw = document.getElementById('unlock-password').value;
      const err = document.getElementById('unlock-error');
      err.style.display = 'none';
      setBusy(btn, true, 'Opening\u2026');
      try {
        const [password2, record] = await Promise.all([fetchVaultPassword2(meta), fetchNoteContent(meta)]);
        const content = await inflateForOpen(meta, await decryptNote(combine(pw, password2), record));
        if (mySeq !== openSeq) return;
        currentUnlockCreds = { password: pw, password2 };
        hide('overlay-unlock');
        openEditorWithContent(meta, content);
      } catch (e) {
        if (mySeq !== openSeq) return;
        err.textContent = unlockErrorText(e, 'Wrong password.');
        err.style.display = '';
      } finally {
        setBusy(btn, false);
      }
    });
    return;
  }

  body.innerHTML = `
    <div class="countdown-box"><strong>${remaining} left</strong>Sealed until ${fmtDateTime(meta.unlockAt)}.</div>
    <button class="divider-link" id="btn-show-early-fields">I have both passwords</button>
    <div id="early-fields" style="display:none;">
      <div class="field">
        <label for="unlock-password">Password 1</label>
        <input type="password" id="unlock-password" autocomplete="current-password">
      </div>
      <div class="field">
        <label for="unlock-password2">Password 2</label>
        <input type="password" id="unlock-password2" autocomplete="off">
      </div>
      <p class="field error" id="unlock-error" style="display:none;"></p>
      <button class="btn btn-primary" id="btn-do-unlock">Open early</button>
    </div>
    <div class="btn-row" style="margin-top: 10px;">
      <button class="btn btn-ghost" data-close="overlay-unlock">Close</button>
    </div>`;
  show('overlay-unlock');

  document.getElementById('btn-show-early-fields').addEventListener('click', (e) => {
    document.getElementById('early-fields').style.display = '';
    e.target.style.display = 'none';
    document.getElementById('unlock-password').focus();
  });

  document.getElementById('btn-do-unlock').addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    if (btn.disabled) return;
    const pw = document.getElementById('unlock-password').value;
    const pw2 = document.getElementById('unlock-password2').value;
    const err = document.getElementById('unlock-error');
    err.style.display = 'none';
    setBusy(btn, true, 'Opening\u2026');
    try {
      const record = await fetchNoteContent(meta);
      const content = await inflateForOpen(meta, await decryptNote(combine(pw, pw2), record));
      if (mySeq !== openSeq) return;
      currentUnlockCreds = { password: pw, password2: pw2 };
      hide('overlay-unlock');
      openEditorWithContent(meta, content);
    } catch (e) {
      if (mySeq !== openSeq) return;
      err.textContent = unlockErrorText(e, 'Couldn\u2019t unlock \u2014 check both passwords.');
      err.style.display = '';
    } finally {
      setBusy(btn, false);
    }
  });
}

// A wrong password is a failed decrypt. Anything else (server down, bad
// token, clock skew) used to be reported as \"Wrong password.\" too.
function unlockErrorText(e, wrongPasswordText) {
  if (e && e.isDecryptError) return wrongPasswordText;
  if (e && e.notCached) return e.message;
  if (e && e.status === 403) return 'This note is still sealed \u2014 check this device\u2019s date and time.';
  if (e && e.status === 401) return e.message || 'Backblaze rejected your key \u2014 check Settings.';
  if (e && (e.status || e.isNetworkError)) return e.message;
  if (e && e.message) return e.message;
  return wrongPasswordText;
}

// Key derivation takes a moment on a phone; show it, and ignore a second tap.
function setBusy(btn, busy, label) {
  if (busy) { btn.dataset.label = btn.textContent; btn.textContent = label; } else if (btn.dataset.label) { btn.textContent = btn.dataset.label; }
  btn.disabled = busy;
}

function notCachedError() {
  const err = new Error('Not available offline yet — open it once while connected.');
  err.notCached = true;
  return err;
}

// Reads a note's stored content: live from the server when reachable (which
// also refreshes the local copy), otherwise from the local cache. This is
// what lets any note — locked (still encrypted) or not — open with no
// connection at all.
// True while this note has a save/delete the server hasn't acknowledged. The
// local copy is then the newest version, and the server's must not replace it.
async function hasPendingChange(id) {
  return !!(await getOutboxItem(id));
}

// Opens from this device's copy whenever that copy is known to be current —
// it matches the version the note list reports, or it holds an edit the
// server hasn't received yet. Re-downloading the whole note (photos, audio
// and all) on every tap, even though an identical copy was already sitting in
// IndexedDB, was the slow part of opening a note. The list is refreshed on
// launch, after saves and whenever the app comes back to the foreground, so a
// note edited elsewhere still shows up as out-of-date here and is fetched.
async function fetchNoteContent(meta) {
  const [light, pending] = await Promise.all([getCachedMeta(meta.id), hasPendingChange(meta.id)]);
  const cacheIsCurrent = !!(light && light.hasContent && light.contentUpdatedAt === meta.updatedAt);
  if (cacheIsCurrent || pending) {
    const cached = await getCachedContent(meta.id);
    if (cached) return cached;
  }
  if (navigator.onLine && !pending) {
    try {
      const { content } = await API.getNote(meta.id);
      setOnline(true);
      cacheNote(meta, content); // not awaited — writing it to disk shouldn't hold up opening the note
      return content;
    } catch (e) {
      if (!e.isNetworkError) throw e;
      setOnline(false);
    }
  }
  const cached = await getCachedContent(meta.id);
  if (!cached) throw notCachedError();
  return cached;
}

// Brings a note's photos and audio back from Backblaze (media.js) once its content is readable.
// A note that keeps its media inline passes straight through. Throws, rather than opening
// a note with something missing, if a file can't be fetched \u2014 saving that would lose it.
function inflateForOpen(meta, content) {
  if (!window.KSMedia) return content;
  if (KSMedia.inflateLazy) return KSMedia.inflateLazy(meta.id, content);
  return KSMedia.inflate(meta.id, content, { onDownload: () => toast('Loading photos and audio\u2026') });
}

// Same idea for the released second password of a time-locked note.
async function fetchVaultPassword2(meta) {
  if (meta.unlockAt && lockNow() < meta.unlockAt) {
    const err = new Error('Still locked');
    err.status = 403;
    throw err;
  }
  const light = await getCachedMeta(meta.id);
  if (light && light.vault && light.vaultUpdatedAt === meta.updatedAt && (!meta.unlockAt || lockNow() >= meta.unlockAt)) return light.vault;
  if (navigator.onLine) {
    try {
      const { password2 } = await API.getVault(meta.id);
      setOnline(true);
      cacheVault(meta.id, password2, meta.updatedAt);
      return password2;
    } catch (e) {
      if (!e.isNetworkError) throw e;
      setOnline(false);
    }
  }
  if (!light || !light.vault) {
    const err = new Error('Needs a connection — the second password is fetched once the unlock date has passed.');
    err.notCached = true;
    throw err;
  }
  return light.vault;
}

async function handleOpenCard(id) {
  const meta = notesCache.find((m) => m.id === id);
  if (!meta) return;
  if (meta.lockType === 'none') {
    const mySeq = ++openSeq;
    try {
      const st = syncStateByNote.get(id);
      let content;
      if (st && st.queued && (!st.queued.lock || st.queued.lock.type === 'none')) {
        const q = st.queued;
        content = {
          title: q.title || '',
          body: q.body || '',
          html: q.html || '',
          images: q.images || [],
          imageIds: q.imageIds,
          audio: q.audio || {},
          videos: q.videos || {},
          drawing: q.drawing || null,
          _lazyManifest: q._lazyManifest,
          _lazyMediaKey: q._lazyMediaKey,
        };
      } else {
        content = await inflateForOpen(meta, await fetchNoteContent(meta));
      }
      if (mySeq !== openSeq) return;
      currentUnlockCreds = null;
      openEditorWithContent(meta, content);
    } catch (e) {
      if (mySeq === openSeq) toast('Could not open note: ' + e.message);
    }
    return;
  }
  // Locked card: the first tap only reveals its download/delete buttons;
  // a tap once they're showing goes on to the unlock prompt as usual.
  if (!revealedLockedCards.has(id)) {
    revealLockedCard(id);
    return;
  }
  unrevealCard(id);
  currentUnlockCreds = null;
  openUnlockFlow(meta);
}

async function downloadNote(id) {
  try {
    let bundle = null;
    if (navigator.onLine && !(await hasPendingChange(id))) {
      try {
        bundle = await API.exportNote(id);
        setOnline(true);
        await cacheNote(bundle.meta, bundle.content);
        if (bundle.password2 && (!bundle.meta.unlockAt || lockNow() >= bundle.meta.unlockAt)) await cacheVault(id, bundle.password2, bundle.meta.updatedAt);
      } catch (e) {
        if (!e.isNetworkError) throw e;
        setOnline(false);
      }
    }
    if (!bundle) {
      // Offline: build the same export from the local copy.
      const cached = await getCachedNote(id);
      if (!cached || !cached.content) throw notCachedError();
      bundle = { meta: cached.meta, content: cached.content, password2: cached.vault || null };
    }
    // Photos and audio kept in Backblaze are added to the file, so it is still a complete copy.
    if (window.KSMedia && bundle.meta && bundle.meta.mediaSize > 0) {
      bundle = await KSMedia.attachToBundle(id, bundle, { onDownload: () => toast('Gathering photos and audio\u2026') });
    }
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `keepsake-note-${id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    toast('Downloaded');
  } catch (e) {
    toast('Could not download: ' + e.message);
  }
}

/* ---------------------------------------------------------------------
 * Confirm modal
 * ------------------------------------------------------------------- */

function openConfirm(title, message, onYes, yesLabel = 'Delete', calm = false, onCancel = null) {
  const prevCancel = confirmCancelHandler;
  confirmCancelHandler = null;
  if (prevCancel && !document.getElementById('overlay-confirm').classList.contains('hidden')) {
    try { prevCancel(); } catch (e) { /* ignore prior cancel handler errors */ }
  }
  confirmCancelHandler = typeof onCancel === 'function' ? onCancel : null;
  document.getElementById('confirm-title').textContent = title;
  document.getElementById('confirm-message').textContent = message;
  const yesBtn = document.getElementById('btn-confirm-yes');
  const freshYes = yesBtn.cloneNode(true);
  freshYes.textContent = yesLabel;
  // Only things that throw something away get the red button; "Restore" is not one of them.
  freshYes.className = 'btn ' + (calm ? 'btn-primary' : 'btn-danger');
  yesBtn.parentNode.replaceChild(freshYes, yesBtn);
  let confirmFired = false;
  freshYes.addEventListener('click', async () => {
    if (confirmFired) return;
    confirmFired = true;
    freshYes.disabled = true;
    confirmCancelHandler = null;
    hide('overlay-confirm');
    try {
      await onYes();
    } catch (e) {
      toast((e && e.message) ? e.message : 'Action failed');
    }
  });
  show('overlay-confirm');
}

// For the buttons that can't be taken back (or that cut someone off): the first card asks, and a second card
// asks again, naming what is about to happen, before anything is done. Cancelling either one stops it.
function openConfirmTwice(title, message, title2, message2, onYes, yesLabel = 'Delete', yesLabel2 = 'Yes, do it', calm = false) {
  openConfirm(title, message, () => {
    openConfirm(title2, message2, onYes, yesLabel2, calm);
  }, yesLabel, calm);
}

// Offline data on this device: forget the saved text of every note (the list stays), except notes with
// an edit still waiting to upload. Used by "Delete offline data" (offline.js).
async function clearCachedNoteContents() {
  const db = await openKeepsakeDB();
  await idbRun(db, [OUTBOX_STORE, NOTE_CACHE_STORE, NOTE_CONTENT_STORE], 'readwrite', (tx) => {
    const outReq = tx.objectStore(OUTBOX_STORE).getAllKeys();
    outReq.onsuccess = () => {
      const keep = new Set(outReq.result || []);
      const cacheStore = tx.objectStore(NOTE_CACHE_STORE);
      const contentStore = tx.objectStore(NOTE_CONTENT_STORE);
      const allReq = cacheStore.getAll();
      allReq.onsuccess = () => {
        for (const c of allReq.result || []) {
          if (keep.has(c.id)) continue;
          contentStore.delete(c.id);
          cacheStore.put({ ...c, hasContent: false, contentUpdatedAt: undefined, bytes: undefined, vault: undefined, vaultUpdatedAt: undefined });
        }
      };
    };
  });
}

/* ---------------------------------------------------------------------
 * Settings
 * ------------------------------------------------------------------- */

// Mirrors sw.js's SHELL_FILES — kept as a separate list because sw.js runs
// in its own worker scope and can't be imported from here. Keep the two in
// sync if the shell's file list ever changes.
const FORCE_REFRESH_SHELL_FILES = [
  './',
  './index.html',
  './version.js',
  './app.js',
  './b2.js',
  './media.js',
  './video.js',
  './player.js',
  './devices.js',
  './offline.js',
  './amr.js',
  './amr-worker.js',
  './files.js',
  './deploy.js',
  './manifest.json',
  './icon-192.png',
  './icon-512.png',
  './icon-512-maskable.png',
  './font-inter-400.woff2',
  './font-inter-500.woff2',
  './font-inter-600.woff2',
  './font-inter-700.woff2',
  './font-serif-400.woff2',
  './font-serif-700.woff2',
];

function openSettings() {
  const c = KSB2.config;
  document.getElementById('settings-b2-endpoint').value = c.endpoint();
  document.getElementById('settings-b2-bucket').value = c.bucket();
  document.getElementById('settings-b2-keyid').value = c.keyId();
  // The saved key is shown again (masked, with the eye icon to reveal it).
    const appKeyEl = document.getElementById('settings-b2-appkey');
    appKeyEl.value = '';
    appKeyEl.placeholder = c.appKey() ? 'Saved (leave blank to keep)' : 'Application key';
  setB2Status('', '');
  fillClockLine();
  document.getElementById('settings-version').textContent = (window.KEEPSAKE_VERSION || '1.20.9') + (window.KEEPSAKE_BUILD ? ' · ' + window.KEEPSAKE_BUILD : '');
  fillQualitySettings();
  show('overlay-settings');
  renderStorageSection();
  if (window.KSDevices) KSDevices.renderSettings();
  if (window.KSOffline) KSOffline.renderSettings();
}

// How far this phone's clock is from Backblaze's (used for time-locked notes).
function fillClockLine() {
  const el = document.getElementById('settings-clock');
  if (!el) return;
  if (!KSB2.clock.known()) { el.textContent = 'Time-locked notes use Backblaze\u2019s clock, once it has been reached.'; return; }
  const off = Math.round(KSB2.clock.offset() / 1000);
  el.textContent = Math.abs(off) <= 2
    ? 'This phone\u2019s clock matches Backblaze\u2019s. Time-locked notes use Backblaze\u2019s clock either way.'
    : `This phone\u2019s clock is ${Math.abs(off)} s ${off > 0 ? 'behind' : 'ahead of'} Backblaze\u2019s. Time-locked notes use Backblaze\u2019s clock.`;
}

// The line under the Backblaze fields: what the last "Save and test" found.
function setB2Status(text, kind) {
  const el = document.getElementById('settings-b2-status');
  if (!el) return;
  el.textContent = text;
  el.dataset.kind = kind || '';
  el.hidden = !text;
}

// Clears the installed service worker + its cached app shell, then reloads.
// Needed because sw.js only re-fetches the shell when the browser notices
// sw.js itself changed byte-for-byte — a deploy that only touches
// index.html/app.js can otherwise leave people stuck on an old cached shell
// indefinitely. This button is the manual escape hatch for that.
async function clearShellAndReload(btnEl) {
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = 'Refreshing\u2026'; }
  try {
    if ('serviceWorker' in navigator) {
      const reg = await navigator.serviceWorker.getRegistration('./');
      if (reg && reg.waiting) {
        try { reg.waiting.postMessage({ type: 'SKIP_WAITING' }); } catch (_) {}
      }
      if (reg) await reg.unregister();
    }
    if (window.caches) {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k.startsWith('keepsake-shell-')).map((k) => caches.delete(k)));
    }
    await Promise.all(FORCE_REFRESH_SHELL_FILES.map((f) =>
      fetch(f, { cache: 'reload' }).catch(() => {})
    ));
  } catch (e) { /* best-effort — fall through to reload */ }
  const url = new URL(location.href);
  url.searchParams.set('_r', String(Date.now()));
  location.replace(url.toString());
}

async function forceRefresh() {
  return clearShellAndReload(document.getElementById('btn-force-refresh'));
}

async function saveSettings() {
  const vals = {
    endpoint: document.getElementById('settings-b2-endpoint').value,
    bucket: document.getElementById('settings-b2-bucket').value,
    keyId: document.getElementById('settings-b2-keyid').value,
    appKey: document.getElementById('settings-b2-appkey').value.trim() || KSB2.config.appKey(), // blank = keep the saved key
  };
  if (!vals.endpoint.trim() || !vals.bucket.trim() || !vals.keyId.trim() || !vals.appKey.trim()) {
    setB2Status('All four fields are needed.', 'bad');
    return;
  }
  const btn = document.getElementById('btn-save-settings');
  setBusy(btn, true, 'Testing\u2026');
  setB2Status('', '');
  let result;
  try { result = await KSB2.testConnection(vals); } finally { setBusy(btn, false); }
  if (!result.ok) {
    // Do not overwrite working credentials when the connection test fails.
    if (window.KSDevices) KSDevices.failedAttempt(result.kind);
    setB2Status(result.message, 'bad');
    return;
  }
  KSB2.config.set(vals);
  setB2Status('Connected to your bucket.', 'ok');
  // Register this login (devices.js). A blocked device is refused here and sees its own notice.
  const dev = window.KSDevices ? await KSDevices.afterConnect() : { allowed: true };
  hide('overlay-settings');
  if (!dev.allowed) return;
  refreshNotes();
}

/* ---------------------------------------------------------------------
 * Wiring
 * ------------------------------------------------------------------- */

function wireStaticEvents() {
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-close]');
    if (btn) hide(btn.dataset.close);
  });
  document.addEventListener('click', (e) => {
    const ov = e.target;
    if (ov && ov.classList && (ov.classList.contains('overlay') || ov.id === 'overlay-lightbox') && !ov.classList.contains('hidden') && !overlayIsProtected(ov.id)) {
      if (ov.id === 'overlay-lightbox') closeLightbox();
      else hide(ov.id);
    }
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      hideRevealedCards();
      if (dialogStack.length) {
        const topId = dialogStack[dialogStack.length - 1];
        if (topId === 'overlay-video') { if (window.KSPlayer && KSPlayer.isOpen()) KSPlayer.close(); else hide(topId); return; }
        if (topId === 'overlay-lightbox') { closeLightbox(); return; }
        if (topId === 'overlay-editor') {
          if (Ink.mode) { setDrawMode(false); return; }
          attemptCloseEditor();
          return;
        }
        if (!overlayIsProtected(topId)) hide(topId);
        return;
      }
      if (!document.getElementById('overlay-video').classList.contains('hidden')) {
        if (window.KSPlayer && KSPlayer.isOpen()) KSPlayer.close();
        return;
      }
      if (!document.getElementById('overlay-lightbox').classList.contains('hidden')) {
        closeLightbox();
        return;
      }
      if (!document.getElementById('overlay-editor').classList.contains('hidden')) {
        if (Ink.mode) { setDrawMode(false); return; }
        attemptCloseEditor();
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && !e.altKey) {
      const edOpen = editingNoteId && !document.getElementById('overlay-editor').classList.contains('hidden');
      if (!edOpen) return;
      if (dialogStack.length && dialogStack[dialogStack.length - 1] !== 'overlay-editor') return;
      const k = e.key.toLowerCase();
      if (k === 's' && !e.shiftKey) {
        e.preventDefault();
        saveNote();
        return;
      }
      if (Ink.mode) {
        if (k === 'z' && !e.shiftKey) { e.preventDefault(); inkUndo(); }
        else if (k === 'y' || (k === 'z' && e.shiftKey)) { e.preventDefault(); inkRedo(); }
      }
    }
  });

  document.addEventListener('click', (e) => {
    // Any tap outside the card whose buttons are showing tucks them away;
    // a tap on that card (or its buttons) just restarts the countdown.
    // (Only real taps count: the hidden link the download starts by
    // clicking is a script-made click and must not dismiss the card.)
    if (e.isTrusted) {
      const revealedCard = e.target.closest('.card.revealed');
      if (revealedCard) {
        const openEl = revealedCard.querySelector('.card-open');
        if (openEl) keepRevealed(openEl.dataset.id);
      } else {
        hideRevealedCards();
      }
    }
    const el = e.target.closest('[data-action]');
    if (!el) return;
    const { action, id } = el.dataset;
    if (action === 'open') handleOpenCard(id);
    if (action === 'download') downloadNote(id);
    if (action === 'delete') confirmDelete(id, false);
  });

  // Enter in a dialog field presses that dialog's primary button (there are no
  // <form>s here, so it did nothing before \u2014 on a phone keyboard too).
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.isComposing || !e.target.matches || !e.target.matches('.modal input')) return;
    const scope = e.target.closest('#early-fields, #quick-lock-fields, #time-lock-fields, #unlock-body, .modal-body');
    const primary = scope && scope.querySelector('.btn-primary:not(:disabled)');
    if (primary) { e.preventDefault(); primary.click(); }
  });

  document.addEventListener('keydown', (e) => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.classList.contains('card-open')) {
      e.preventDefault();
      handleOpenCard(e.target.dataset.id);
    }
  });

  const tabNotes = document.getElementById('tab-notes');
  const tabLocked = document.getElementById('tab-locked');
  tabNotes.addEventListener('click', () => switchView('notes'));
  tabLocked.addEventListener('click', () => switchView('locked'));
  const tabbar = tabNotes.parentElement;
  if (tabbar) {
    tabbar.addEventListener('keydown', (e) => {
      const tabs = [tabNotes, tabLocked].filter((t) => t && !t.hidden);
      if (tabs.length < 2) return;
      const idx = tabs.indexOf(document.activeElement);
      if (idx < 0) return;
      let next = null;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = tabs[(idx + 1) % tabs.length];
      else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = tabs[(idx - 1 + tabs.length) % tabs.length];
      else if (e.key === 'Home') next = tabs[0];
      else if (e.key === 'End') next = tabs[tabs.length - 1];
      if (next) {
        e.preventDefault();
        switchView(next.id === 'tab-locked' ? 'locked' : 'notes');
        next.focus();
      }
    });
  }

  document.getElementById('btn-settings').addEventListener('click', openSettings);
  document.getElementById('btn-save-settings').addEventListener('click', saveSettings);
  document.getElementById('btn-force-refresh').addEventListener('click', forceRefresh);
  document.getElementById('btn-close-editor').addEventListener('click', attemptCloseEditor);

  document.getElementById('btn-new-note').addEventListener('click', () => {
    openSeq++;
    currentUnlockCreds = null;
    openEditorWithContent(null, { title: '', body: '', images: [] });
  });

  document.getElementById('btn-save-note').addEventListener('click', saveNote);
  document.getElementById('btn-delete-note').addEventListener('click', () => {
    if (editingNoteId) confirmDelete(editingNoteId, true);
  });

  document.getElementById('editor-title').addEventListener('input', onEditorContentChanged);
  document.getElementById('btn-download-note').addEventListener('click', () => {
    if (editingNoteId) downloadNote(editingNoteId);
  });

  document.getElementById('btn-attach-image').addEventListener('click', () => {
    document.getElementById('input-image').click();
  });
  document.getElementById('input-image').addEventListener('change', async (e) => {
    const rawFiles = Array.from(e.target.files || []);
    e.target.value = ''; // reset immediately so a browser quirk can never fire the same batch twice
    if (!rawFiles.length) return;

    // Deduplicate identical File entries within the same picker selection first.
    const seenFileKeys = new Set();
    const files = [];
    let skippedDupes = 0;
    for (const f of rawFiles) {
      const fk = `${f.name}|${f.size}|${f.lastModified}`;
      if (seenFileKeys.has(fk)) { skippedDupes++; continue; }
      seenFileKeys.add(fk);
      files.push(f);
    }

    const targetNoteId = editingNoteId; // capture before async quality dialog
    const mode = await askMediaQuality('photo', files);
    if (!mode || editingNoteId !== targetNoteId) return;

    const attachBtn = document.getElementById('btn-attach-image');
    attachBtn.disabled = true;
    let failed = 0;
    let dropped = 0;
    let refused = 0;
    const results = [];
    try {
      const batch = beginPhotoBatch(); // anchored in today's top section
      // Create inline photo placeholders immediately so every photo shows live progress right inside the note
      const bodyElForPh = document.getElementById('editor-body');
      if (!batch.wrap || !batch.wrap.isConnected) {
        const wrap = document.createElement('div');
        if (batch.anchor && batch.anchor.parentNode === bodyElForPh) bodyElForPh.insertBefore(wrap, batch.anchor.nextSibling);
        else bodyElForPh.appendChild(wrap);
        batch.wrap = wrap;
      }
      const photoPlaceholders = files.map((f, idx) => ksCreateUploadPlaceholder({
        noteId: targetNoteId,
        kind: 'photo',
        name: f.name,
        status: idx === 0 ? (mode === 'original' ? 'Adding…' : 'Compressing…') : 'Waiting…',
        parentWrap: batch.wrap,
      }));

      // Collect exact content hashes of photos already in this note so re-picking the same photo is skipped.
      const existingHashes = await existingNotePhotoHashes(targetNoteId);

      for (let i = 0; i < files.length; i++) {
        const verb = mode === 'original' ? 'Adding' : 'Compressing';
        const ph = photoPlaceholders[i];
        if (ph) ph.update(`${verb}…`);
        const what = `${verb} photo ${i + 1} of ${files.length} \u00b7 ${files[i].name} (${formatBytes(files[i].size)})`;
        syncBarSet(`${what} \u00b7 ${Math.round(i / files.length * 100)}%`, i / files.length);
        try {
          const dataUrl = await fileToStoredDataURL(files[i], mode);
          if (!editorShowing(targetNoteId)) { if (ph) ph.remove(); dropped++; continue; }
          if (!canFitMedia(dataUrl.length + 4).ok) { if (ph) ph.remove(); refused++; continue; }
          const hash = await dataUrlSha256(dataUrl);
          if (hash && existingHashes.has(hash)) { if (ph) ph.remove(); skippedDupes++; continue; }
          if (hash) existingHashes.add(hash);
          results.push(`${formatBytes(files[i].size)} \u2192 ${formatBytes(estimateImageBytes(dataUrl))}`);
          addPhotoToBatch(batch, dataUrl, ph ? ph.el : null); if (ph) ph.remove();
          updateSizeMeter();
          onEditorContentChanged();
        } catch (err) {
          if (ph) ph.fail('Failed');
          failed++;
        }
        syncBarSet(`${what} \u00b7 ${Math.round((i + 1) / files.length * 100)}%`, (i + 1) / files.length);
      }

      if (mode === 'compressed' && results.length) syncBarSuccess(results.length === 1 ? `Compressed: ${results[0]}` : `Compressed ${results.length} photos`);
      else syncBarHideSoon(700);
    } finally {
      attachBtn.disabled = false;
    }
    if (skippedDupes) {
      toast(skippedDupes === 1 ? 'Skipped 1 duplicate photo already in this note' : `Skipped ${skippedDupes} duplicate photos already in this note`);
    }
    if (dropped) {
      toast(dropped === 1 ? 'A photo wasn\u2019t added \u2014 you left that note first' : `${dropped} photos weren\u2019t added \u2014 you left that note first`);
    }
    if (failed) {
      toast(failed === 1 ? 'Couldn\u2019t read one of those photos' : `Couldn\u2019t read ${failed} of those photos`);
    }
    if (refused) {
      toast(refused === 1 ? `A photo wasn\u2019t added \u2014 it would push this note over ${limitWord()}` : `${refused} photos weren\u2019t added \u2014 they would push this note over ${limitWord()}`);
    } else {
      warnIfHeavy();
    }
  });

  document.getElementById('btn-open-lock-chooser').addEventListener('click', openLockChooser);

  document.getElementById('choice-quick').addEventListener('click', () => {
    document.getElementById('choice-quick').classList.add('selected');
    document.getElementById('choice-time').classList.remove('selected');
    document.getElementById('choice-quick').setAttribute('aria-pressed', 'true');
    document.getElementById('choice-time').setAttribute('aria-pressed', 'false');
    document.getElementById('quick-lock-fields').style.display = '';
    document.getElementById('time-lock-fields').style.display = 'none';
  });
  document.getElementById('choice-time').addEventListener('click', () => {
    document.getElementById('choice-time').classList.add('selected');
    document.getElementById('choice-quick').classList.remove('selected');
    document.getElementById('choice-time').setAttribute('aria-pressed', 'true');
    document.getElementById('choice-quick').setAttribute('aria-pressed', 'false');
    document.getElementById('time-lock-fields').style.display = '';
    document.getElementById('quick-lock-fields').style.display = 'none';
    updateTimeLockHint();
  });
  document.getElementById('time-unlock-at').addEventListener('input', updateTimeLockHint);

  document.getElementById('btn-confirm-quick-lock').addEventListener('click', () => {
    const pw = document.getElementById('quick-password').value;
    const confirmPw = document.getElementById('quick-password-confirm').value;
    const err = document.getElementById('quick-lock-error');
    if (!pw || pw.length < 8) { err.textContent = 'Choose a password (8+ characters).'; err.classList.remove('visually-hidden'); return; }
    if (pw !== confirmPw) { err.textContent = 'Passwords don\u2019t match.'; err.classList.remove('visually-hidden'); return; }
    err.classList.add('visually-hidden'); err.textContent = '';
    pendingLock = { type: 'quick', password: pw, existing: false };
    if (editingNoteId) clearLocalDraft(editingNoteId);
    hide('overlay-lock-chooser');
    renderLockSummary();
    onEditorContentChanged();
  });

  document.getElementById('btn-confirm-time-lock').addEventListener('click', () => {
    const pw = document.getElementById('time-password').value;
    const confirmPw = document.getElementById('time-password-confirm').value;
    const unlockVal = document.getElementById('time-unlock-at').value;
    const err = document.getElementById('time-lock-error');
    if (!pw || pw.length < 8) { err.textContent = 'Choose a password (8+ characters).'; err.classList.remove('visually-hidden'); return; }
    if (pw !== confirmPw) { err.textContent = 'Passwords don\u2019t match.'; err.classList.remove('visually-hidden'); return; }
    if (!unlockVal) { err.textContent = 'Pick a date and time.'; err.classList.remove('visually-hidden'); return; }
    const unlockAt = new Date(unlockVal).getTime();
    // Leaving an existing lock's date untouched is fine even if it has passed
    // (the note just stays \"ready to open\"); any *changed* date must be in the future.
    const keepsDate = !!(pendingLock && pendingLock.type === 'time' && pendingLock.unlockAt
      && Math.floor(pendingLock.unlockAt / 60000) === Math.floor(unlockAt / 60000));
    if (!Number.isFinite(unlockAt) || (unlockAt <= lockNow() && !keepsDate)) { err.textContent = 'Pick a valid time in the future.'; err.classList.remove('visually-hidden'); return; }
    pendingLock = {
      type: 'time',
      password: pw,
      password2: keepsDate ? ((pendingLock && pendingLock.password2) || (currentUnlockCreds && currentUnlockCreds.password2) || undefined) : generateSecondPassword(),
      unlockAt: keepsDate ? pendingLock.unlockAt : unlockAt,
      existing: false,
    };
    if (editingNoteId) clearLocalDraft(editingNoteId);
    hide('overlay-lock-chooser');
    renderLockSummary();
    onEditorContentChanged();
  });

  document.getElementById('btn-remove-lock').addEventListener('click', () => {
    const doRemove = () => { pendingLock = null; currentUnlockCreds = null; renderLockSummary(); onEditorContentChanged(); };
    // One stray tap used to strip the lock and autosave the note unencrypted
    // two seconds later. If the server already holds an encrypted copy, ask first.
    if (pendingLock && (pendingLock.existing || noteExistsOnServer)) {
      openConfirm('Remove this lock?', 'The note will be saved without a password, and its text, photos, audio, video and drawing will no longer be encrypted.', doRemove, 'Remove lock');
    } else {
      doRemove();
    }
  });
}

/* ---------------------------------------------------------------------
 * Init
 * ------------------------------------------------------------------- */

/* ---------------------------------------------------------------------
 * Rich text — bold / italic / underline, headings, lists
 *
 * The note body is a contenteditable element. What's *stored* is sanitized
 * HTML (only the handful of tags below, no attributes at all) in
 * `content.html`, plus a plain-text copy in `content.body` that previews
 * and older copies of the app keep using. Notes written before formatting
 * existed only have `body`; they're turned into paragraphs on open.
 * ------------------------------------------------------------------- */

const RICH_ALLOWED_TAGS = new Set([
  'P', 'DIV', 'BR', 'STRONG', 'B', 'EM', 'I', 'U',
  'H1', 'H2', 'H3', 'UL', 'OL', 'LI', 'BLOCKQUOTE',
]);
// Dropped along with everything inside them. Any other unknown tag
// (span, font, a, …) is unwrapped: its text stays, the tag goes.
const RICH_DROP_TAGS = new Set([
  'SCRIPT', 'STYLE', 'IFRAME', 'OBJECT', 'EMBED', 'LINK', 'META', 'TEMPLATE', 'NOSCRIPT',
  'SVG', 'MATH', 'FORM', 'INPUT', 'TEXTAREA', 'SELECT', 'BUTTON', 'IMG', 'VIDEO', 'AUDIO', 'CANVAS',
]);
const RICH_BLOCK_TAGS = new Set(['P', 'DIV', 'H1', 'H2', 'H3', 'LI', 'BLOCKQUOTE']);

function sanitizeHTML(html) {
  // DOMParser documents are inert: nothing in them runs or loads.
  const doc = new DOMParser().parseFromString('<!doctype html><body>' + String(html || ''), 'text/html');
  const walk = (node) => {
    let out = '';
    node.childNodes.forEach((child) => {
      if (child.nodeType === 3) { out += escapeHTML(child.nodeValue); return; }
      if (child.nodeType !== 1) return;
      const tag = child.tagName.toUpperCase();
      if (tag === 'KS-AUDIO') { // an inline audio clip: only its id survives (see ks-audio in the editor)
        const clipId = child.getAttribute('data-id') || '';
        if (AUDIO_ID_RE.test(clipId)) out += '<ks-audio data-id="' + clipId + '"></ks-audio>';
        return;
      }
      if (tag === 'KS-VIDEO') { // a video card in the text: only its id survives
        const videoId = child.getAttribute('data-id') || '';
        const videoRe = (window.KSVideo && KSVideo.VIDEO_ID_RE) || /^v[a-z0-9]{6,31}$/;
        if (videoRe.test(videoId)) out += '<ks-video data-id="' + videoId + '"></ks-video>';
        return;
      }
      if (tag === 'KS-PHOTO') { // a photo in the text: only its id survives
        const photoId = child.getAttribute('data-id') || '';
        if (PHOTO_ID_RE.test(photoId)) out += '<ks-photo data-id="' + photoId + '"></ks-photo>';
        return;
      }
      if (tag === 'KS-UPLOAD-PH') return; // transient inline upload placeholder — never saved
      if (tag === 'KS-DATE') { // immutable date section divider inside a note
        const dk = child.getAttribute('data-date') || '';
        if (/^\d{4}-\d{2}-\d{2}$/.test(dk)) out += '<ks-date data-date="' + dk + '"></ks-date>';
        return;
      }
      if (tag === 'KS-FILE') { // inline file or folder attachment card inside a note
        const fid = child.getAttribute('data-id') || '';
        if (/^[a-f0-9]{16,32}$/.test(fid)) {
          const ftype = child.getAttribute('data-type') === 'folder' ? 'folder' : 'file';
          const fname = escapeHTML(child.getAttribute('data-name') || '');
          const fsize = Math.max(0, Number(child.getAttribute('data-size') || 0) || 0);
          const fcount = Math.max(0, Number(child.getAttribute('data-count') || 0) || 0);
          const fmime = escapeHTML(child.getAttribute('data-mime') || '');
          out += '<ks-file data-id="' + fid + '" data-type="' + ftype + '" data-name="' + fname + '" data-size="' + fsize + '" data-count="' + fcount + '" data-mime="' + fmime + '"></ks-file>';
        }
        return;
      }
      if (RICH_DROP_TAGS.has(tag)) return;
      if (tag === 'BR') { out += '<br>'; return; }
      const inner = walk(child);
      if (RICH_ALLOWED_TAGS.has(tag)) {
        const t = tag.toLowerCase();
        out += '<' + t + '>' + inner + '</' + t + '>';
      } else {
        out += inner;
      }
    });
    return out;
  };
  return walk(doc.body);
}

function textToHTML(text) {
  const t = String(text || '');
  if (!t) return '';
  return t.split('\n').map((line) => (line ? '<div>' + escapeHTML(line) + '</div>' : '<div><br></div>')).join('');
}

function htmlToText(html) {
  const doc = new DOMParser().parseFromString('<!doctype html><body>' + String(html || ''), 'text/html');
  const lines = [];
  let cur = '';
  const flush = () => { if (cur) { lines.push(cur); cur = ''; } };
  const walk = (node) => {
    node.childNodes.forEach((child) => {
      if (child.nodeType === 3) { cur += child.nodeValue; return; }
      if (child.nodeType !== 1) return;
      const tag = child.tagName.toUpperCase();
      if (tag === 'KS-UPLOAD-PH') return;
      if (tag === 'KS-PHOTO') return; // photos have no text form
      if (tag === 'KS-DATE') {
        flush();
        lines.push(ksFormatDateHeader(child.getAttribute('data-date') || ''));
        return;
      }
      if (tag === 'KS-FILE') {
        flush();
        const isFld = child.getAttribute('data-type') === 'folder';
        lines.push((isFld ? '\u{1F4C1} ' : '\u{1F4CE} ') + (child.getAttribute('data-name') || (isFld ? 'Folder' : 'File')));
        return;
      }
      if (tag === 'KS-VIDEO') { // a marker in previews and plain-text readers
        const clip = editorVideos[child.getAttribute('data-id')];
        if (cur && !/\s$/.test(cur)) cur += ' ';
        cur += '\u{1F3AC} ' + (clip && clip.dur > 0 ? mmss(clip.dur) : 'video');
        return;
      }
      if (tag === 'KS-AUDIO') { // shows in previews and plain-text readers as a marker
        const clip = editorAudio[child.getAttribute('data-id')];
        if (cur && !/\s$/.test(cur)) cur += ' ';
        cur += '\u{1F399} ' + (clip && clip.dur > 0 ? mmss(clip.dur) : 'audio');
        return;
      }
      if (tag === 'BR') {
        // A <br> that just holds an otherwise-empty block open (<div><br></div>) is a blank line.
        lines.push(cur); cur = ''; return;
      }
      if (RICH_BLOCK_TAGS.has(tag)) {
        flush();
        if (tag === 'LI') cur = '\u2022 ';
        walk(child);
        flush();
      } else {
        walk(child);
      }
    });
  };
  walk(doc.body);
  flush();
  return lines.join('\n').replace(/\u00a0/g, ' ').replace(/\n+$/, '');
}

let savedBodyRange = null;

function selectionInBody() {
  const body = document.getElementById('editor-body');
  const sel = window.getSelection();
  return !!(sel && sel.rangeCount && body.contains(sel.anchorNode));
}

function currentBlockTag() {
  const body = document.getElementById('editor-body');
  const sel = window.getSelection();
  let node = sel && sel.anchorNode;
  while (node && node !== body) {
    if (node.nodeType === 1 && RICH_BLOCK_TAGS.has(node.tagName.toUpperCase())) {
      const tag = node.tagName.toLowerCase();
      if (tag !== 'li') return tag;
    }
    node = node.parentNode;
  }
  return 'div';
}

function updateFormatState() {
  if (!selectionInBody()) return;
  const block = currentBlockTag();
  const state = {
    bold: document.queryCommandState('bold'),
    italic: document.queryCommandState('italic'),
    underline: document.queryCommandState('underline'),
    h1: block === 'h1',
    h2: block === 'h2',
    ul: document.queryCommandState('insertUnorderedList'),
    ol: document.queryCommandState('insertOrderedList'),
  };
  document.querySelectorAll('[data-fmt]').forEach((btn) => {
    btn.setAttribute('aria-pressed', String(!!state[btn.dataset.fmt]));
  });
}

function runFormat(cmd) {
  const body = document.getElementById('editor-body');
  if (!selectionInBody()) {
    body.focus();
    if (savedBodyRange) {
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(savedBodyRange);
    }
  }
  if (cmd === 'bold' || cmd === 'italic' || cmd === 'underline') {
    document.execCommand(cmd);
  } else if (cmd === 'h1' || cmd === 'h2') {
    // Tapping the active heading again turns it back into a normal paragraph.
    document.execCommand('formatBlock', false, currentBlockTag() === cmd ? '<div>' : '<' + cmd + '>');
  } else if (cmd === 'ul') {
    document.execCommand('insertUnorderedList');
  } else if (cmd === 'ol') {
    document.execCommand('insertOrderedList');
  }
  updateFormatState();
  onEditorContentChanged();
}

/* ---------------------------------------------------------------------
 * Size meter — how big this note is against the limits, with warnings.
 * Each level has its own icon shape and a word, so it never relies on colour.
 * ------------------------------------------------------------------- */

const ZONE_ICON = {
  ok: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.7 2.7L16 9.5"/></svg>',
  heavy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.4v.1"/></svg>',
  danger: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2z"/><path d="M12 8v5M12 16.4v.1"/></svg>',
  over: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/></svg>',
};
const ZONE_WORD = { ok: 'Comfortable', heavy: 'Getting heavy', danger: 'Close to the limit', over: 'Over the limit' };

let lastNoteBytes = 0;
let sizeMeterTimer = null;
let lastWarnedZone = 'ok';

function mb1(bytes) { return (bytes / MB).toFixed(1); }

// Why a note can't be saved right now, or '' if it can.
function sizeProblem(b) {
  if (b.content > NOTE_TEXT_LIMIT) return 'The written part of this note (text and drawing) is over 25 MB.';
  if (b.total > NOTE_TOTAL_LIMIT) return 'This note is over the ' + NOTE_LIMIT_LABEL + ' limit \u2014 remove a photo or an audio clip.';
  return '';
}

function scheduleSizeMeter() {
  clearTimeout(sizeMeterTimer);
  sizeMeterTimer = setTimeout(updateSizeMeter, 300);
}

function updateSizeMeter() {
  clearTimeout(sizeMeterTimer);
  const btn = document.getElementById('btn-size');
  if (!btn) return;
  const b = noteSizeBreakdown();
  lastNoteBytes = b.content;
  const zone = noteSizeZone(b.total, b.content);
  btn.dataset.zone = zone;
  document.getElementById('size-icon').innerHTML = ZONE_ICON[zone];
  const extraLabel = b.fileBytes > 0 ? ` (+${formatBytes(b.fileBytes)})` : '';
  document.getElementById('size-text').textContent = `${formatBytes(b.total)} / ${NOTE_LIMIT_LABEL}${extraLabel}`;
  document.getElementById('size-fill').style.transform = `scaleX(${Math.min(1, b.total / NOTE_TOTAL_LIMIT).toFixed(4)})`;
  btn.setAttribute('aria-label', `Note size: ${formatBytes(b.total)} of ${NOTE_LIMIT_LABEL}. ${ZONE_WORD[zone]}. Open details.`);
  const dupToolbarBtn = document.getElementById('btn-find-dupes');
  if (dupToolbarBtn) dupToolbarBtn.style.display = b.photoCount >= 2 ? '' : 'none';
  if (!document.getElementById('overlay-size').classList.contains('hidden')) renderSizeDialog(b);
}
window.updateSizeMeter = updateSizeMeter;

// A toast only when a note first crosses into a worse level — not on every keystroke.
function warnIfHeavy() {
  const b = noteSizeBreakdown();
  const zone = noteSizeZone(b.total, b.content);
  const order = ['ok', 'heavy', 'danger', 'over'];
  if (order.indexOf(zone) > order.indexOf(lastWarnedZone)) {
    if (zone === 'heavy') toast('This note is getting heavy \u2014 see the size indicator at the top.');
    if (zone === 'danger') toast('This note is close to the ' + NOTE_LIMIT_LABEL + ' limit \u2014 consider moving some photos or audio to another note.');
    if (zone === 'over') toast(sizeProblem(b) + ' It can\u2019t be saved until you fix that.');
  }
  lastWarnedZone = zone;
}

function renderSizeDialog(b) {
  b = b || noteSizeBreakdown();
  const zone = noteSizeZone(b.total, b.content);
  document.getElementById('size-status').innerHTML =
    `<span class="size-badge" data-zone="${zone}">${ZONE_ICON[zone]}<span>${ZONE_WORD[zone]}</span></span>` +
    `<span class="size-figure">${formatBytes(b.total)} of ${NOTE_LIMIT_LABEL}</span>`;
  const meter = document.getElementById('size-dialog-meter');
  meter.dataset.zone = zone;
  meter.setAttribute('aria-valuenow', String(Math.round(b.total / MB * 10) / 10));
  document.getElementById('size-dialog-fill').style.transform = `scaleX(${Math.min(1, b.total / NOTE_TOTAL_LIMIT).toFixed(4)})`;

  const rows = [['Text', b.text]];
  if (b.photoCount) rows.push([`Photos (${b.photoCount})`, b.photos]);
  if (b.clips) rows.push([`Audio (${b.clips} clip${b.clips === 1 ? '' : 's'})`, b.audio]);
  if (b.drawing) rows.push(['Drawing', b.drawing]);
  if (b.locked) rows.push(['Lock encryption', b.lockExtra]);
  const sizeDupBtn = document.getElementById('btn-size-find-dupes');
  if (sizeDupBtn) sizeDupBtn.hidden = b.photoCount < 2;
  document.getElementById('size-rows').innerHTML = rows.map(([label, bytes]) =>
    `<li><span class="size-row-label">${escapeHTML(label)}</span>` +
    `<span class="size-row-bar" aria-hidden="true"><span style="transform:scaleX(${Math.min(1, bytes / Math.max(1, b.total)).toFixed(3)})"></span></span>` +
    `<span class="size-row-value">${formatBytes(bytes)}</span></li>`).join('') +
    (b.videoCount
      ? `<li class="size-row-video"><span class="size-row-label">${escapeHTML(`Videos (${b.videoCount}) \u2014 not counted above`)}</span>` +
        `<span class="size-row-bar" aria-hidden="true"></span><span class="size-row-value">${formatBytes(b.videoBytes)}</span></li>`
      : '') +
    (b.fileCount
      ? `<li class="size-row-video"><span class="size-row-label">${escapeHTML(`Files & folders (${b.fileItemTotal || b.fileCount} item${(b.fileItemTotal || b.fileCount) === 1 ? '' : 's'}) \u2014 not counted above`)}</span>` +
        `<span class="size-row-bar" aria-hidden="true"></span><span class="size-row-value">${formatBytes(b.fileBytes)}</span></li>`
      : '');

  const advice = {
    ok: 'Plenty of room.',
    heavy: 'This note is getting heavy. Opening it for the first time on another device, or on mobile data, will take a while. Moving some photos or recordings into another note keeps each one quick.',
    danger: 'This note is close to the ' + NOTE_LIMIT_LABEL + ' limit. Remove or split some photos or audio before adding more.',
    over: (sizeProblem(b) || 'This note is over its size limit.') + ' It can\u2019t be saved until you fix that \u2014 or add photos and audio again as Compressed.',
  };
  let text = advice[zone];
  text += ' Photos and audio are kept as separate files in your bucket, but they count toward the note\u2019s size here.';
  if (b.locked) text += ' Locked notes are about a third bigger than their contents, because encrypted data is stored as text.';
  if (b.videoCount) text += ' Videos are stored in 4 MB parts and aren\u2019t held in memory, so they are not counted toward the ' + NOTE_LIMIT_LABEL + ' (they do count toward your account storage).';
  if (b.fileCount) text += ' Attached files and folders are stored separately in Backblaze B2 (up to 2 GB per file) and don\u2019t count toward the ' + NOTE_LIMIT_LABEL + ' note cap (they do count toward your bucket storage).';
  document.getElementById('size-advice').textContent = text;
  document.getElementById('size-advice-icon').innerHTML = ZONE_ICON[zone];
  document.getElementById('size-advice-box').dataset.zone = zone;
}

/* ---------------------------------------------------------------------
 * Storage — every note against the account's total allowance.
 * ------------------------------------------------------------------- */

function storageUsage() {
  const limit = Config.storageLimitMB() * 1024 * 1024;
  let used = 0;
  let unknown = 0;
  let media = 0;
  const fileStats = (window.KSFiles && typeof KSFiles.noteStorageStats === 'function')
    ? KSFiles.noteStorageStats()
    : { byNoteId: new Map(), totalBytes: 0, totalCount: 0, previewBytes: 0, previewCount: 0, lockedUnknown: 0 };
  let accountedFileBytes = 0;
  const sized = [];
  for (const m of notesCache) {
    media += m._media || 0;
    const fs = fileStats.byNoteId.get(m.id);
    const fileBytes = fs ? fs.bytes : 0;
    const fileCount = fs ? fs.count : 0;
    const previewBytes = fs ? (fs.previewBytes || 0) : 0;
    const previewCount = fs ? (fs.previewCount || 0) : 0;
    accountedFileBytes += fileBytes;
    const text = typeof m._bytes === 'number' ? m._bytes : null;
    if (text !== null) used += text; else unknown++;
    // A note's size is its written part PLUS inline media PLUS attached folders/files PLUS 360p previews.
    if (text !== null || m._media > 0 || fileBytes > 0 || previewBytes > 0) {
      sized.push({
        title: m.title || m._lockedTitle || 'Untitled',
        bytes: (text || 0) + (m._media || 0) + fileBytes + previewBytes,
        text: text || 0,
        media: m._media || 0,
        files: fileBytes,
        fileCount,
        previewBytes,
        previewCount,
        counts: m.counts || null,
        locked: m.lockType !== 'none',
      });
    }
  }
  const extraFilesBytes = Math.max(0, fileStats.totalBytes - accountedFileBytes);
  sized.sort((x, y) => y.bytes - x.bytes);
  used += media + fileStats.totalBytes + (fileStats.previewBytes || 0);
  const ratio = limit ? used / limit : 0;
  const zone = ratio > 1 ? 'over' : ratio >= STORAGE_DANGER_RATIO ? 'danger' : ratio >= STORAGE_WARN_RATIO ? 'heavy' : 'ok';
  return {
    used, limit, ratio, zone, unknown, media,
    files: fileStats.totalBytes,
    fileCount: fileStats.totalCount,
    previewBytes: fileStats.previewBytes || 0,
    previewCount: fileStats.previewCount || 0,
    lockedFilesUnknown: fileStats.lockedUnknown,
    extraFilesBytes,
    count: notesCache.length,
    top: sized.slice(0, 5),
  };
}

// "48 photos · 2 videos" from the counts a note's metadata carries (notes saved before the counts
// existed have none, and just show their size).
function countsLabel(c) {
  if (!c) return '';
  const part = (n, one, many) => (n > 0 ? `${n} ${n === 1 ? one : many}` : '');
  return [part(c.photos, 'photo', 'photos'), part(c.clips, 'clip', 'clips'), part(c.videos, 'video', 'videos')].filter(Boolean).join(' \u00b7 ');
}

function renderStorageSection() {
  const card = document.getElementById('storage-card');
  if (!card || document.getElementById('overlay-settings').classList.contains('hidden')) return;
  const u = storageUsage();
  const pct = Math.round(u.ratio * 100);
  card.dataset.zone = u.zone;
  const badgeWord = { ok: 'Plenty of room', heavy: 'Filling up', danger: 'Almost full', over: 'Over the limit' }[u.zone];
  document.getElementById('storage-badge').dataset.zone = u.zone;
  document.getElementById('storage-badge').innerHTML = `${ZONE_ICON[u.zone]}<span>${badgeWord}</span>`;
  document.getElementById('storage-figures').textContent = `${formatBytes(u.used)} of ${Config.storageLimitMB().toLocaleString()} MB (${pct}%)`;
  const meter = document.getElementById('storage-meter');
  meter.dataset.zone = u.zone;
  meter.setAttribute('aria-valuenow', String(Math.min(100, pct)));
  document.getElementById('storage-fill').style.transform = `scaleX(${Math.min(1, u.ratio).toFixed(4)})`;
  const msg = {
    ok: '',
    heavy: 'You\u2019ve used over 70% of your storage. Consider downloading and deleting notes you no longer need.',
    danger: 'You\u2019ve used over 90% of your storage. Once it\u2019s full, saving will fail. Free up space by deleting or downloading big notes.',
    over: 'Storage is over the limit you set. Saving may fail until you free up space.',
  }[u.zone];
  let extra = `${u.count} note${u.count === 1 ? '' : 's'}`;
  if (u.unknown) extra += ` \u00b7 ${u.unknown} not measured yet (counted once they\u2019ve synced to this device)`;
  if (u.lockedFilesUnknown > 0) extra += ` \u00b7 ${u.lockedFilesUnknown} encrypted folder/file item${u.lockedFilesUnknown === 1 ? '' : 's'} counted once unlocked`;
  document.getElementById('storage-message').textContent = (msg ? msg + ' ' : '') + extra + '.';
  document.getElementById('storage-top').innerHTML = u.top.length
    ? u.top.map((t) => {
      const what = countsLabel(t.counts);
      const filesPart = t.files > 0 ? `${t.fileCount} file${t.fileCount === 1 ? '' : 's'} (${formatBytes(t.files)})` : '';
      const prevPart = t.previewCount > 0 ? `${t.previewCount} × 360p (${formatBytes(t.previewBytes)})` : '';
      const detail = [what, filesPart, prevPart, (t.media > 0 || t.files > 0) && t.text > 0 ? `${formatBytes(t.text)} text` : ''].filter(Boolean).join(' \u00b7 ');
      return `<li><span class="storage-top-main"><span class="storage-top-title">${escapeHTML(t.title)}</span>` +
        (detail ? `<span class="storage-top-detail">${escapeHTML(detail)}</span>` : '') +
        `</span><span class="storage-top-size">${formatBytes(t.bytes)}</span></li>`;
    }).join('')
    : '';
  document.getElementById('storage-top-label').hidden = !u.top.length;
  const mediaLine = document.getElementById('storage-media');
  if (mediaLine) {
    mediaLine.hidden = !(u.media > 0 || u.files > 0 || u.previewBytes > 0 || (window.KSMedia && KSMedia.available()));
    const parts = [];
    if (u.media > 0 || u.files === 0) parts.push(`inline media takes ${formatBytes(u.media)}`);
    if (u.files > 0) parts.push(`attached folders/files take ${formatBytes(u.files)}`);
    if (u.previewCount > 0) parts.push(`360p video streams take ${formatBytes(u.previewBytes)} (${u.previewCount} video${u.previewCount === 1 ? '' : 's'})`);
    mediaLine.textContent = `Of that, ${parts.join(', ')}.`;
  }
}

function updateStoragePill() {
  const pill = document.getElementById('storage-pill');
  if (!pill) return;
  const u = storageUsage();
  if (u.ratio < STORAGE_WARN_RATIO) { pill.hidden = true; return; }
  pill.hidden = false;
  pill.dataset.zone = u.zone;
  document.getElementById('storage-pill-icon').innerHTML = ZONE_ICON[u.zone];
  document.getElementById('storage-pill-text').textContent = `Storage ${Math.round(u.ratio * 100)}%`;
  pill.setAttribute('aria-label', `Storage ${Math.round(u.ratio * 100)} percent full. Open settings for details.`);
}

function fillQualitySettings() {
  const photo = document.getElementById('settings-photo-quality');
  const audio = document.getElementById('settings-audio-quality');
  photo.value = Config.photoQuality();
  audio.value = Config.audioQuality();
  document.getElementById('settings-photo-hint').textContent = PHOTO_QUALITY[photo.value].hint;
  document.getElementById('settings-audio-hint').textContent = AUDIO_QUALITY[audio.value].hint;
  document.getElementById('settings-storage-limit').value = Config.storageLimitMB();
  const vsel = document.getElementById('settings-video-quality');
  if (vsel && window.KSVideo) {
    vsel.value = Config.videoQuality();
    document.getElementById('settings-video-hint').textContent = KSVideo.PRESETS[vsel.value].hint + (KSVideo.canCompress() ? '' : ' (This browser can\u2019t compress video, so videos are always kept as they are.)');
  }
}

/* ---------------------------------------------------------------------
 * Audio clips — recorded in the app or attached from a file, placed in the
 * text wherever the caret was (between sentences, or between two words).
 * Each clip lives in content.audio[id]; the text holds <ks-audio data-id>
 * where it belongs. Everything is encrypted along with the note if it's locked.
 * ------------------------------------------------------------------- */

const AUDIO_ID_RE = /^[a-z0-9]{6,32}$/;
const AUDIO_EXT = {
  'audio/webm': 'webm', 'video/webm': 'webm', 'audio/ogg': 'ogg', 'audio/opus': 'opus', 'audio/mp4': 'm4a',
  'audio/x-m4a': 'm4a', 'audio/m4a': 'm4a', 'audio/aac': 'aac', 'audio/mpeg': 'mp3', 'audio/mp3': 'mp3',
  'audio/wav': 'wav', 'audio/x-wav': 'wav', 'audio/wave': 'wav', 'audio/flac': 'flac', 'audio/x-flac': 'flac',
  'audio/amr-wb': 'awb', 'audio/amr': 'amr', 'audio/3gpp': '3gp', 'audio/3gpp2': '3g2',
};
const EXT_MIME = {
  mp3: 'audio/mpeg', m4a: 'audio/mp4', aac: 'audio/aac', wav: 'audio/wav', ogg: 'audio/ogg', oga: 'audio/ogg',
  opus: 'audio/ogg', flac: 'audio/flac', webm: 'audio/webm', weba: 'audio/webm',
  awb: 'audio/amr-wb', amr: 'audio/amr', '3gp': 'audio/3gpp', '3gpp': 'audio/3gpp',
};

function newAudioId() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return 'a' + Array.from(bytes, (x) => x.toString(16).padStart(2, '0')).join('');
}

function mmss(sec) {
  sec = Math.max(0, Math.round(Number(sec) || 0));
  return Math.floor(sec / 60) + ':' + String(sec % 60).padStart(2, '0');
}

function fmtDur(sec) { return Number(sec) > 0 ? mmss(sec) : '\u2013:\u2013\u2013'; }

function audioMime(dataUrl) {
  if (isLazyPhotoRef(dataUrl)) {
    const refName = window.KSMedia && typeof KSMedia.refName === 'function' ? KSMedia.refName(dataUrl) : null;
    const em = refName && editorMediaManifest ? editorMediaManifest[refName] : null;
    return (em && typeof em.t === 'string') ? em.t.toLowerCase() : '';
  }
  const m = /^data:([^;,]+)/.exec(dataUrl || '');
  return m ? m[1].toLowerCase() : '';
}

function audioExtFor(clip) {
  const byMime = AUDIO_EXT[audioMime(clip.data)];
  if (byMime) return byMime;
  const m = /\.([a-z0-9]{2,5})$/i.exec(clip.name || '');
  return m ? m[1].toLowerCase() : 'audio';
}

// Accepts both inline data:audio/... URLs and lazy ks-media:<name> references.
function sanitizeAudioMap(map) {
  const out = {};
  if (!map || typeof map !== 'object') return out;
  for (const id of Object.keys(map)) {
    const a = map[id];
    if (!AUDIO_ID_RE.test(id) || !a || typeof a.data !== 'string') continue;
    if (!/^data:audio\//.test(a.data) && !isLazyPhotoRef(a.data)) continue;
    out[id] = {
      data: a.data,
      dur: Math.min(Math.max(Number(a.dur) || 0, 0), 86400),
      name: typeof a.name === 'string' ? a.name.slice(0, 120) : '',
    };
  }
  return out;
}

function clipIndex(id) {
  const ids = Array.from(document.querySelectorAll('#editor-body ks-audio')).map((el) => el.getAttribute('data-id'));
  const i = ids.indexOf(id);
  return i < 0 ? 1 : i + 1;
}

// ---- the chip in the text ----

function isLazyClipPending(id) {
  const clip = editorAudio[id];
  return !!(clip && isLazyPhotoRef(clip.data) && !audioUrls.has(id));
}

function audioChipHTML(id) {
  const clip = editorAudio[id];
  if (!clip) return '<span class="audio-chip is-missing" role="img" aria-label="Audio clip missing">Clip missing</span>';
  const loading = isLazyClipPending(id);
  const failed = loading && audioLoadFailed.has(id);
  const prio = loading && audioPrioritizedId === id;
  const t = fmtDur(clip.dur);
  const cls = ['audio-chip'];
  if (failed) cls.push('is-error');
  else if (loading) cls.push('is-loading');
  if (prio) cls.push('is-prioritized');
  const timeText = failed
    ? 'Tap to retry'
    : prio
      ? (clip.dur > 0 ? `${t} · Loading…` : 'Loading…')
      : loading
        ? (clip.dur > 0 ? `${t} · Loading…` : 'Loading…')
        : t;
  const label = failed
    ? 'Retry loading audio clip'
    : loading
      ? 'Prioritize loading audio clip'
      : (clip.dur > 0 ? `Play audio clip, ${t}` : 'Play audio clip');
  return `<span class="${cls.join(' ')}" data-id="${id}">` +
    `<button type="button" class="audio-play" aria-label="${label}" aria-pressed="false"></button>` +
    `<span class="audio-time" aria-hidden="true">${timeText}</span>` +
    `<button type="button" class="audio-more" aria-label="Clip options" aria-haspopup="dialog"></button></span>`;
}

function mp3NameFor(name) {
  const base = String(name || '').trim().replace(/\.[a-z0-9]{2,5}$/i, '');
  return base ? base + '.mp3' : '';
}

let editorActivityTimer = 0;
function editorActivitySet(label, fraction) {
  clearTimeout(editorActivityTimer);
  const bar = document.getElementById('editor-activity');
  if (!bar) return;
  bar.classList.remove('done');
  bar.classList.add('show');
  const lbl = document.getElementById('editor-activity-label');
  if (lbl) lbl.textContent = label || 'Working\u2026';
  const track = document.getElementById('editor-activity-track');
  const fill = document.getElementById('editor-activity-fill');
  if (track && fill) {
    if (typeof fraction === 'number' && isFinite(fraction)) {
      track.classList.remove('indeterminate');
      fill.style.width = `${Math.max(2, Math.min(100, Math.round(fraction * 100)))}%`;
    } else {
      track.classList.add('indeterminate');
      fill.style.width = '';
    }
  }
}

function editorActivityDone(label) {
  clearTimeout(editorActivityTimer);
  const bar = document.getElementById('editor-activity');
  if (!bar) return;
  bar.classList.add('show', 'done');
  const lbl = document.getElementById('editor-activity-label');
  if (lbl) lbl.textContent = label || 'Done';
  const track = document.getElementById('editor-activity-track');
  const fill = document.getElementById('editor-activity-fill');
  if (track) track.classList.remove('indeterminate');
  if (fill) fill.style.width = '100%';
  editorActivityTimer = setTimeout(() => { bar.classList.remove('show', 'done'); }, 2600);
}

function editorActivityHide(delayMs) {
  clearTimeout(editorActivityTimer);
  const bar = document.getElementById('editor-activity');
  if (!bar) return;
  if (delayMs > 0) {
    editorActivityTimer = setTimeout(() => { bar.classList.remove('show', 'done'); }, delayMs);
  } else {
    bar.classList.remove('show', 'done');
  }
}

const clipConvState = new Map(); // id -> { status, pct, stage, index, total }
let clipBatchState = null;       // { done, total, currentId }

function setClipConvState(id, patch) {
  const prev = clipConvState.get(id) || {};
  const next = { ...prev, ...patch };
  clipConvState.set(id, next);
  // Update the inline chip visual fill while converting
  document.querySelectorAll(`#editor-body .audio-chip[data-id="${CSS.escape(id)}"]`).forEach((chip) => {
    const active = next.status === 'converting';
    chip.classList.toggle('is-converting', active);
    chip.style.setProperty('--conv', active ? `${Math.max(0, Math.min(100, next.pct || 0))}%` : '0%');
  });
  if (clipDialogId === id) renderClipConvUI(id);
}

function renderClipConvUI(id) {
  const box = document.getElementById('clip-conv');
  if (!box) return;
  const st = clipConvState.get(id);
  const clip = editorAudio[id];
  const isAmr = !!(clip && window.KSAmr && KSAmr.isAmrClip(clip));
  if (!st && !isAmr) { box.hidden = true; return; }

  const lbl = document.getElementById('clip-conv-label');
  const pctEl = document.getElementById('clip-conv-pct');
  const track = document.getElementById('clip-conv-track');
  const fill = document.getElementById('clip-conv-fill');

  box.hidden = false;
  box.classList.toggle('is-done', !!(st && st.status === 'done'));

  if (st && st.status === 'done') {
    lbl.textContent = 'Converted to MP3 \u2713';
    pctEl.textContent = '100%';
    track.classList.remove('indeterminate');
    track.setAttribute('aria-valuenow', '100');
    fill.style.width = '100%';
    return;
  }

  if (st && st.status === 'converting') {
    const pct = Math.max(0, Math.min(100, Math.round(st.pct || 0)));
    const isDecoding = st.stage === 'decoding' && pct < 15;
    lbl.textContent = isDecoding ? 'Decoding AWB audio\u2026' : 'Converting to MP3\u2026';
    pctEl.textContent = isDecoding ? '\u2026' : `${pct}%`;
    track.classList.toggle('indeterminate', isDecoding);
    track.setAttribute('aria-valuenow', String(pct));
    fill.style.width = isDecoding ? '' : `${Math.max(4, pct)}%`;
    return;
  }

  if (st && st.status === 'error') {
    lbl.textContent = st.message || 'Couldn\u2019t convert to MP3 yet';
    pctEl.textContent = '';
    track.classList.remove('indeterminate');
    track.setAttribute('aria-valuenow', '0');
    fill.style.width = '0%';
    return;
  }

  // Queued / waiting in batch
  const batch = clipBatchState;
  if (batch && batch.total > 1) {
    const frac = Math.round((batch.done / batch.total) * 100);
    lbl.textContent = `Queued for MP3 conversion (${batch.done} of ${batch.total} done)`;
    pctEl.textContent = `${frac}%`;
    track.classList.remove('indeterminate');
    track.setAttribute('aria-valuenow', String(frac));
    fill.style.width = `${Math.max(4, frac)}%`;
  } else {
    lbl.textContent = 'Queued for MP3 conversion\u2026';
    pctEl.textContent = '';
    track.classList.add('indeterminate');
    track.setAttribute('aria-valuenow', '0');
    fill.style.width = '';
  }
}

let autoConvertToken = 0;
let audioLoadToken = 0;
const lazyAudioBlobs = new Map();     // clip id -> Blob (loaded from KSMedia.loadOne)
const audioLoadPending = new Map();   // clip id -> Promise<Blob>
const audioLoadFailed = new Set();    // clip ids that failed to load (tap to retry)
let audioLoadQueue = [];              // [{ id, noteId, token }]
let audioLoadActive = 0;
const AUDIO_LOAD_CONCURRENCY = 4;
let audioPrioritizedId = null;        // clip id user explicitly tapped while loading
let pendingAutoplayClipId = null;     // clip id to auto-play the moment it finishes loading

function refreshAudioChip(id) {
  document.querySelectorAll(`#editor-body ks-audio[data-id="${CSS.escape(id)}"]`).forEach((el) => {
    el.innerHTML = audioChipHTML(id);
  });
  renderVoiceViews();
}

function isAmrClipOrRef(clip) {
  if (!clip || !window.KSAmr) return false;
  if (isLazyPhotoRef(clip.data)) {
    const mime = audioMime(clip.data);
    return KSAmr.isAmrClip({ data: mime ? `data:${mime};base64,` : '', name: clip.name || '' });
  }
  return KSAmr.isAmrClip(clip);
}

function ensureAudioClipLoaded(id, opts) {
  const o = opts || {};
  const clip = editorAudio[id];
  if (!clip) return Promise.reject(new Error('missing'));
  if (!isLazyPhotoRef(clip.data)) return Promise.resolve(null);
  if (lazyAudioBlobs.has(id) && audioUrls.has(id)) return Promise.resolve(lazyAudioBlobs.get(id));
  if (audioLoadPending.has(id)) {
    if (o.priority) {
      audioPrioritizedId = id;
      refreshAudioChip(id);
    }
    return audioLoadPending.get(id);
  }

  const targetNoteId = editingNoteId;
  const myToken = audioLoadToken;
  const name = window.KSMedia && typeof KSMedia.refName === 'function' ? KSMedia.refName(clip.data) : null;
  const entryMeta = name && editorMediaManifest ? editorMediaManifest[name] : null;
  if (!entryMeta || !window.KSMedia || !KSMedia.loadOne) {
    audioLoadFailed.add(id);
    refreshAudioChip(id);
    return Promise.reject(new Error('Audio record missing'));
  }

  audioLoadFailed.delete(id);
  if (o.priority) audioPrioritizedId = id;
  refreshAudioChip(id);

  const p = (async () => {
    try {
      const loaded = await KSMedia.loadOne(targetNoteId, name, entryMeta, editorMediaKey);
      if (!editorShowing(targetNoteId) || audioLoadToken !== myToken || !editorAudio[id]) return null;
      const oldUrl = audioUrls.get(id);
      if (oldUrl) URL.revokeObjectURL(oldUrl);
      const url = URL.createObjectURL(loaded.blob);
      lazyAudioBlobs.set(id, loaded.blob);
      audioUrls.set(id, url);
      audioLoadFailed.delete(id);
      if (audioPrioritizedId === id) audioPrioritizedId = null;
      refreshAudioChip(id);

      // Update open Clip Options dialog if it's currently showing this clip
      if (clipDialogId === id) {
        const metaEl = document.getElementById('clip-meta');
        if (metaEl) {
          metaEl.textContent = [
            fmtDur(editorAudio[id].dur), formatBytes(loaded.size || estimateImageBytes(editorAudio[id].data)),
            audioExtFor(editorAudio[id]).toUpperCase(), editorAudio[id].name,
          ].filter(Boolean).join(' \u00b7 ');
        }
        const problem = document.getElementById('clip-error');
        if (problem) problem.hidden = true;
        renderClipConvUI(id);
        renderVoiceViews();
      }

      if (!(editorAudio[id].dur > 0)) {
        ensureClipDuration(id).then(() => { if (clipDialogId === id) renderVoiceViews(); });
      }

      // If user tapped Play on this clip while it was loading, start playing immediately!
      if (pendingAutoplayClipId === id) {
        pendingAutoplayClipId = null;
        toggleClipPlayback(id);
      }

      return loaded.blob;
    } catch (e) {
      if (editorShowing(targetNoteId) && audioLoadToken === myToken) {
        audioLoadFailed.add(id);
        if (audioPrioritizedId === id) audioPrioritizedId = null;
        if (pendingAutoplayClipId === id) {
          pendingAutoplayClipId = null;
          toast(e && e.notCached ? e.message : 'Couldn’t load audio clip — tap to retry');
        }
        refreshAudioChip(id);
      }
      throw e;
    } finally {
      audioLoadPending.delete(id);
    }
  })();

  audioLoadPending.set(id, p);
  return p;
}

function pumpAudioQueue() {
  while (audioLoadActive < AUDIO_LOAD_CONCURRENCY && audioLoadQueue.length) {
    const job = audioLoadQueue.shift();
    if (!job || job.token !== audioLoadToken || !editorShowing(job.noteId)) continue;
    if (!isLazyClipPending(job.id) || audioLoadPending.has(job.id)) continue;
    audioLoadActive++;
    ensureAudioClipLoaded(job.id).catch(() => {}).finally(() => {
      audioLoadActive = Math.max(0, audioLoadActive - 1);
      pumpAudioQueue();
    });
  }
}

function prioritizeAudioClip(id, opts) {
  const o = opts || {};
  if (!editorAudio[id]) return Promise.resolve(null);
  if (o.autoplay) pendingAutoplayClipId = id;
  // Remove from background queue so we launch it IMMEDIATELY in a priority lane
  audioLoadQueue = audioLoadQueue.filter((j) => j.id !== id);
  return ensureAudioClipLoaded(id, { priority: true });
}

function hydrateAudioChips(root) {
  clipConvState.clear();
  clipBatchState = null;
  audioLoadQueue = [];
  audioLoadFailed.clear();
  audioPrioritizedId = null;
  pendingAutoplayClipId = null;
  const myLoadToken = ++audioLoadToken;
  editorActivityHide(0);
  const amrIds = [];
  const lazyIds = [];
  root.querySelectorAll('ks-audio').forEach((el) => {
    const id = el.getAttribute('data-id');
    const clip = editorAudio[id];
    if (clip && isLazyPhotoRef(clip.data)) {
      lazyIds.push(id);
    } else if (clip && window.KSAmr && KSAmr.isAmrClip(clip)) {
      amrIds.push(id);
    }
    el.setAttribute('contenteditable', 'false');
    el.innerHTML = audioChipHTML(id);
  });
  if (lazyIds.length) {
    const targetNoteId = editingNoteId;
    for (const id of lazyIds) {
      audioLoadQueue.push({ id, noteId: targetNoteId, token: myLoadToken });
    }
    if (editorShowing(targetNoteId)) {
      pumpAudioQueue();
    } else {
      setTimeout(() => {
        if (audioLoadToken === myLoadToken && editorShowing(targetNoteId)) pumpAudioQueue();
      }, 0);
    }
  }
  if (amrIds.length && window.KSAmr) {
    const targetNoteId = editingNoteId;
    const myToken = ++autoConvertToken;
    clipBatchState = { done: 0, total: amrIds.length, currentId: null };
    for (let i = 0; i < amrIds.length; i++) {
      clipConvState.set(amrIds[i], { status: 'queued', pct: 0, index: i + 1, total: amrIds.length });
    }
    (async () => {
      // First fill in any missing durations quickly (1 clip per tick) so chips show real lengths right away.
      for (const id of amrIds) {
        await new Promise((r) => setTimeout(r, 0));
        if (!editorShowing(targetNoteId) || autoConvertToken !== myToken) return;
        const clip = editorAudio[id];
        if (!clip || clip.dur > 0) continue;
        try {
          const comma = clip.data.indexOf(',');
          if (comma > 0) {
            const d = KSAmr.probeDuration(b64ToBytes(clip.data.slice(comma + 1)));
            if (d > 0) {
              clip.dur = d;
              document.querySelectorAll(`#editor-body ks-audio[data-id="${CSS.escape(id)}"]`).forEach((el) => { el.innerHTML = audioChipHTML(id); });
            }
          }
        } catch (e) { /* leave unknown */ }
      }
      // Then automatically convert all existing .awb/.amr/.3gp clips to standard .mp3 and save them.
      let converted = 0;
      let failed = 0;
      for (let i = 0; i < amrIds.length; i++) {
        if (!editorShowing(targetNoteId) || autoConvertToken !== myToken) break;
        const id = amrIds[i];
        const clip = editorAudio[id];
        if (!clip || !KSAmr.isAmrClip(clip)) {
          if (clipBatchState) clipBatchState.done = i + 1;
          continue;
        }
        if (clipBatchState) { clipBatchState.done = i; clipBatchState.currentId = id; }
        if (clipDialogId && clipDialogId !== id) renderClipConvUI(clipDialogId);
        const label = `Converting clip ${i + 1} of ${amrIds.length} to MP3`;
        editorActivitySet(`${label} \u00b7 0%`, i / amrIds.length);
        syncBarSet(`${label} \u00b7 0%`, i / amrIds.length);
        try {
          await convertClipInPlaceToMp3(id, (pct, stage) => {
            if (editorShowing(targetNoteId) && autoConvertToken === myToken) {
              const txt = stage === 'decoding' && pct < 15 ? `${label} \u00b7 decoding\u2026` : `${label} \u00b7 ${pct}%`;
              editorActivitySet(txt, (i + pct / 100) / amrIds.length);
              syncBarSet(txt, (i + pct / 100) / amrIds.length);
            }
          });
          converted++;
          if (clipBatchState) clipBatchState.done = i + 1;
          if (clipDialogId && clipDialogId !== id) renderClipConvUI(clipDialogId);
        } catch (e) {
          failed++;
          if (e && e.decoderLoadFailed) {
            if (autoConvertToken === myToken) clipBatchState = null;
            editorActivityHide(300);
            syncBarHideSoon(300);
            toast('Connect once to convert AWB/AMR clips to MP3.');
            return;
          }
        }
      }
      if (!editorShowing(targetNoteId) || autoConvertToken !== myToken) return;
      clipBatchState = null;
      if (converted > 0) {
        const doneMsg = converted === 1 ? 'Converted 1 clip to MP3 \u2014 saving\u2026' : `Converted ${converted} clips to MP3 \u2014 saving\u2026`;
        editorActivityDone(doneMsg);
        syncBarSuccess(doneMsg);
        onEditorContentChanged();
      } else if (failed > 0) {
        editorActivityHide(300);
        syncBarHideSoon(300);
      }
    })();
  }
}

function insertAudioChip(id, replaceEl) {
  const body = document.getElementById('editor-body');
  const chip = document.createElement('ks-audio');
  chip.setAttribute('data-id', id);
  chip.setAttribute('contenteditable', 'false');
  chip.innerHTML = audioChipHTML(id);
  const space = document.createTextNode('\u00a0');
  if (replaceEl && replaceEl.parentNode) {
    replaceEl.parentNode.replaceChild(chip, replaceEl);
    chip.parentNode.insertBefore(space, chip.nextSibling);
  } else {
    // Always insert under today's top section by default
    const wrap = document.createElement('div');
    wrap.appendChild(chip);
    wrap.appendChild(space);
    ksInsertUnderTodaySection(wrap);
  }
  const sel = window.getSelection();
  const after = document.createRange();
  after.setStartAfter(space);
  after.collapse(true);
  if (sel) { sel.removeAllRanges(); sel.addRange(after); }
  savedBodyRange = after.cloneRange();
  if (chip.scrollIntoView) chip.scrollIntoView({ block: 'nearest' });
  body.dispatchEvent(new Event('input', { bubbles: true }));
}

function addAudioClip(clip, replaceEl) {
  const id = newAudioId();
  editorAudio[id] = { data: clip.data, dur: Math.max(0, Number(clip.dur) || 0), name: clip.name || '' };
  insertAudioChip(id, replaceEl);
  updateSizeMeter();
  warnIfHeavy();
  return id;
}

// Would this much more stored data still fit in the note?
// `storedLen` is the length of the base64 data: URL.
function canFitMedia(storedLen) {
  const b = noteSizeBreakdown();
  const add = Math.ceil(storedLen * 3 / 4);
  const itemOk = add <= MEDIA_ITEM_MAX_BYTES;
  const projected = b.total + add + 300;
  return {
    ok: itemOk && projected <= NOTE_TOTAL_LIMIT,
    projected,
    message: itemOk ? `That would make this note ${formatBytes(projected)} \u2014 over the ${NOTE_LIMIT_LABEL} limit.` : 'That file is over the 90 MB limit.',
  };
}

// ---- playback ----
//
// One shared "voice" plays everything: a clip's chip in the text, the clip dialog and the recorder's
// preview. It owns the timeline, so the bar never depends on what a browser reports about a file.
// (A recording made in the browser has no length stored in it - the browser says Infinity - which is
// why a player that trusted the file showed its bar stuck at the end.) The length comes from what was
// measured when the clip was recorded or attached, and from the file itself once the browser knows.
//
// It plays through an <audio> element first. If that is refused, errors, or never actually moves,
// it switches by itself to decoding the clip with Web Audio and playing that, from the same spot.

const audioUrls = new Map(); // clip id -> blob: URL (raw clip bytes, used for non-AMR playback & Download)
const decodedAmrUrls = new Map(); // clip id -> blob: URL (decoded 16-bit PCM WAV for native <audio> playback)
const decodedAmrPending = new Map(); // clip id -> Promise<{ url, duration }>
// 1-sample silent WAV used to unlock the <audio> element inside a tap while the AMR Web Worker decodes.
const SILENT_WAV_URL = 'data:audio/wav;base64,UklGRigAAABXQVZFZm10IBIAAAABAAEARKwAAIhYAQACABAAAABkYXRhAgAAAAEA';
const Voice = {
  el: null, key: null, src: null, loadedKey: null,
  mode: 'element', playing: false, ended: false, dur: 0,
  ctx: null, unlocked: false, buf: null, node: null, startedAt: 0, offset: 0,
  watchdog: 0, raf: 0, fallingBack: false,
};
const VOICE_FALLBACK_MAX_SECONDS = 15 * 60; // decoded audio is raw PCM in memory; keep it bounded
const VOICE_FALLBACK_MAX_BYTES = 80 * 1024 * 1024;
const MINI_PLAYERS = []; // { el, key(), known(), dragging }

function voiceAudioSession(type) { // Safari: play through the speaker, even after the mic was used, and with the silent switch on
  try { if (navigator.audioSession) navigator.audioSession.type = type; } catch (e) { /* not supported */ }
}

// Web Audio may only be started from a tap on some browsers (Safari), so it is readied inside the tap
// that starts playback - even though it is only used if the <audio> element doesn't work out.
function voiceUnlockContext() {
  const AC = window.AudioContext || window.webkitAudioContext;
  if (!AC) return;
  try {
    if (!Voice.ctx) Voice.ctx = new AC();
    if (Voice.ctx.state === 'suspended') Voice.ctx.resume().catch(() => {});
    if (!Voice.unlocked) {
      const s = Voice.ctx.createBufferSource();
      s.buffer = Voice.ctx.createBuffer(1, 1, 22050);
      s.connect(Voice.ctx.destination);
      s.start(0);
      Voice.unlocked = true;
    }
  } catch (e) { /* playback still has the <audio> element */ }
}

function voiceEnsureEl() {
  if (Voice.el) return Voice.el;
  const el = new Audio();
  el.preload = 'auto';
  const live = () => Voice.key && Voice.mode === 'element';
  el.addEventListener('play', () => { if (live()) { Voice.playing = true; voiceChanged(); } });
  el.addEventListener('pause', () => { if (live() && !Voice.fallingBack) { Voice.playing = false; voiceChanged(); } });
  el.addEventListener('ended', () => { if (live() && !Voice.unlocking) { Voice.playing = false; Voice.ended = true; voiceChanged(); } });
  el.addEventListener('durationchange', () => { if (live()) voiceChanged(); });
  el.addEventListener('error', () => { if (live() && el.getAttribute('src')) voiceFallback('error'); });
  Voice.el = el;
  return el;
}

// Turns a clip's data: URL into a playable blob: URL right away (no network or promise in between).
function audioUrlSync(id) {
  if (audioUrls.has(id)) return audioUrls.get(id);
  const clip = editorAudio[id];
  if (!clip) return null;
  if (typeof clip.data !== 'string' || isLazyPhotoRef(clip.data)) return null;
  const comma = clip.data.indexOf(',');
  if (comma < 0) return null;
  let type = clip.data.slice(5, comma).replace(/;base64$/i, '');
  if (!/^audio\//i.test(type)) type = 'audio/mpeg';
  const url = URL.createObjectURL(new Blob([b64ToBytes(clip.data.slice(comma + 1))], { type }));
  audioUrls.set(id, url);
  return url;
}

async function convertClipInPlaceToMp3(id, onProgress) {
  if (decodedAmrPending.has(id)) return decodedAmrPending.get(id);
  const clip = editorAudio[id];
  if (!clip) throw new Error('missing');
  if (!window.KSAmr || !isAmrClipOrRef(clip)) {
    return { url: audioUrlSync(id), duration: clip.dur || 0 };
  }
  const targetNoteId = editingNoteId;
  setClipConvState(id, { status: 'converting', pct: 0, stage: 'decoding' });
  const p = (async () => {
    const cur = editorAudio[id];
    if (!cur) throw new Error('missing');
    let bytes;
    if (isLazyPhotoRef(cur.data)) {
      const blobLoaded = lazyAudioBlobs.get(id) || await ensureAudioClipLoaded(id, { priority: true });
      if (!blobLoaded) throw new Error('missing');
      bytes = new Uint8Array(await blobLoaded.arrayBuffer());
    } else {
      const comma = cur.data.indexOf(',');
      bytes = b64ToBytes(cur.data.slice(comma + 1));
    }
    let blob, duration;
    try {
      ({ blob, duration } = await KSAmr.convertAmrToMp3(bytes, {
        onProgress: (pct, stage) => {
          setClipConvState(id, { status: 'converting', pct, stage });
          if (onProgress) onProgress(pct, stage);
        },
      }));
    } catch (err) {
      setClipConvState(id, {
        status: 'error',
        pct: 0,
        message: err && err.decoderLoadFailed ? 'Connect once to load the MP3 converter.' : 'Conversion failed — tap Play to retry.',
      });
      throw err;
    }
    const mp3DataUrl = await readFileAsDataURL(blob);
    const finalDur = duration > 0 ? duration : (cur.dur || 0);
    // Replace the clip in place with the universally playable MP3 and mark the note dirty so it saves.
    if (editorShowing(targetNoteId) && editorAudio[id]) {
      const url = URL.createObjectURL(blob);
      const oldRaw = audioUrls.get(id);
      if (oldRaw) URL.revokeObjectURL(oldRaw);
      audioUrls.set(id, url);
      const oldDec = decodedAmrUrls.get(id);
      if (oldDec) { URL.revokeObjectURL(oldDec); decodedAmrUrls.delete(id); }
      editorAudio[id] = {
        data: mp3DataUrl,
        dur: finalDur,
        name: mp3NameFor(cur.name),
      };
      document.querySelectorAll(`#editor-body ks-audio[data-id="${CSS.escape(id)}"]`).forEach((el) => { el.innerHTML = audioChipHTML(id); });
      if (clipDialogId === id) {
        document.getElementById('clip-meta').textContent = [
          fmtDur(finalDur), formatBytes(estimateImageBytes(mp3DataUrl)), 'MP3', editorAudio[id].name,
        ].filter(Boolean).join(' \u00b7 ');
      }
      setClipConvState(id, { status: 'done', pct: 100, stage: 'done' });
      updateSizeMeter();
      onEditorContentChanged();
    } else {
      URL.revokeObjectURL(url);
      return { url: null, duration: finalDur };
    }
    return { url, duration: finalDur };
  })().finally(() => { decodedAmrPending.delete(id); });
  decodedAmrPending.set(id, p);
  return p;
}

async function decodeAmrClipToUrl(id) {
  return convertClipInPlaceToMp3(id);
}

function voiceSourceForClip(id) {
  const clip = editorAudio[id];
  if (!clip) return null;
  const isAmr = isAmrClipOrRef(clip);
  return {
    clipId: id,
    url: isAmr ? (decodedAmrUrls.get(id) || null) : audioUrlSync(id),
    dur: clip.dur || 0,
    isAmr,
    bytes: async () => {
      if (isLazyPhotoRef(clip.data)) {
        const b = lazyAudioBlobs.get(id) || await ensureAudioClipLoaded(id, { priority: true });
        if (!b) throw new Error('Audio clip unavailable');
        return b.arrayBuffer();
      }
      return b64ToBytes(clip.data.slice(clip.data.indexOf(',') + 1)).buffer;
    },
  };
}

function voiceSourceForPreview() {
  if (!Rec.blob || !Rec.previewUrl) return null;
  return { url: Rec.previewUrl, dur: Rec.dur || 0, bytes: () => Rec.blob.arrayBuffer() };
}

function voiceDuration() {
  if (Voice.mode === 'webaudio' && Voice.buf) return Voice.buf.duration;
  const d = Voice.el && Voice.key ? Voice.el.duration : NaN;
  if (isFinite(d) && d > 0) return d;
  return Voice.dur || 0; // the browser doesn't know (Infinity/NaN): use the measured length
}

function voicePosition() {
  if (!Voice.key || (Voice.ended && !Voice.playing)) return 0; // a clip that has finished is back at the start
  let t = 0;
  if (Voice.mode === 'webaudio') t = Voice.playing && Voice.ctx ? Voice.offset + (Voice.ctx.currentTime - Voice.startedAt) : Voice.offset;
  else if (Voice.el) t = Voice.el.currentTime || 0;
  const d = voiceDuration();
  return Math.max(0, d ? Math.min(t, d) : t);
}

function voiceStopNode() {
  if (!Voice.node) return;
  const n = Voice.node;
  Voice.node = null;
  n.onended = null;
  try { n.stop(); } catch (e) { /* already stopped */ }
}

function voiceStop() {
  clearTimeout(Voice.watchdog);
  voiceStopNode();
  if (Voice.el) { Voice.el.pause(); Voice.el.removeAttribute('src'); Voice.el.load(); }
  Voice.key = null; Voice.src = null; Voice.loadedKey = null; Voice.buf = null;
  Voice.mode = 'element'; Voice.playing = false; Voice.ended = false; Voice.dur = 0; Voice.offset = 0;
  renderVoiceViews();
}

function voiceStopIf(key) { if (Voice.key === key) voiceStop(); }

function voicePause() {
  clearTimeout(Voice.watchdog);
  if (Voice.mode === 'webaudio') {
    Voice.offset = voicePosition();
    voiceStopNode();
    Voice.playing = false;
  } else if (Voice.el) Voice.el.pause();
  voiceChanged();
}

function voicePauseIf(key) { if (Voice.key === key && Voice.playing) voicePause(); }

function voiceLoad(key, getSource) {
  if (Voice.key === key) return true;
  voiceStop();
  let src = null;
  try { src = getSource(); } catch (e) { toast('Couldn\u2019t read this clip.'); return false; }
  if (!src || (!src.url && !src.isAmr)) return false;
  Voice.key = key; Voice.src = src; Voice.dur = src.dur || 0;
  return true;
}

// Called straight from the tap, with nothing awaited before it, so browsers count it as started by the tap.
function voiceToggle(key, getSource) {
  voiceUnlockContext();
  voiceAudioSession('playback');
  if (Voice.key === key && Voice.playing) { voicePause(); return; }
  if (!voiceLoad(key, getSource)) return;
  voicePlay();
}

function voicePlay() {
  if (Voice.mode === 'webaudio') { voicePlayBuffer(); return; }
  const el = voiceEnsureEl();
  if (Voice.src && Voice.src.isAmr && !Voice.src.url && window.KSAmr) {
    const key = Voice.key;
    const clipId = Voice.src.clipId;
    // Unlock the <audio> element inside the tap so playback can start automatically once the worker finishes.
    Voice.unlocking = true;
    el.muted = true;
    el.src = SILENT_WAV_URL;
    const p = el.play();
    if (p && p.catch) p.catch(() => {});
    Voice.playing = true;
    voiceChanged();
    editorActivitySet('Converting clip to MP3\u2026', null);
    convertClipInPlaceToMp3(clipId, (pct, stage) => {
      if (Voice.key === key) {
        const txt = stage === 'decoding' && pct < 15 ? 'Decoding AWB audio\u2026' : `Converting clip to MP3 \u00b7 ${pct}%`;
        editorActivitySet(txt, stage === 'decoding' && pct < 15 ? null : pct / 100);
      }
    }).then(({ url, duration }) => {
      editorActivityDone('Converted to MP3');
      if (Voice.key !== key) return;
      Voice.src.url = url;
      Voice.src.isAmr = false;
      if (duration > 0) Voice.dur = duration;
      Voice.unlocking = false;
      Voice.loadedKey = null;
      if (Voice.playing) voicePlay();
      else voiceChanged();
    }).catch((e) => {
      Voice.unlocking = false;
      try { el.muted = false; } catch (_) {}
      if (Voice.key !== key) return;
      Voice.playing = false;
      voiceChanged();
      editorActivityHide(300);
      toast(e && e.decoderLoadFailed
        ? 'Connect once to load the MP3 converter, then it will work offline.'
        : 'This browser can\u2019t play this clip. Open \u22ef and use Download to listen elsewhere.');
    });
    return;
  }
  if (Voice.loadedKey !== Voice.key) { el.src = Voice.src.url; Voice.loadedKey = Voice.key; el.load(); }
  if (Voice.ended) { try { el.currentTime = 0; } catch (e) { /* not seekable yet */ } Voice.ended = false; }
  el.muted = false;
  el.volume = 1;
  Voice.playing = true;
  const started = el.play();
  voiceWatch();
  if (started && started.catch) {
    started.catch((e) => {
      if (e && e.name === 'AbortError') return; // another clip was started over this one
      if (e && e.name === 'NotAllowedError') { Voice.playing = false; toast('Your browser blocked the sound \u2014 tap play again.'); voiceChanged(); return; }
      voiceFallback('rejected');
    });
  }
  voiceChanged();
}

// If the <audio> element says it is playing but the clock is not moving, it is not really playing.
function voiceWatch() {
  clearTimeout(Voice.watchdog);
  const key = Voice.key;
  const from = Voice.el ? Voice.el.currentTime : 0;
  Voice.watchdog = setTimeout(() => {
    if (Voice.key !== key || Voice.mode !== 'element' || !Voice.playing || !Voice.el) return;
    // We asked it to play (and it never reported a pause or the end), yet its clock has not moved.
    if (!Voice.el.ended && Voice.el.currentTime - from < 0.05) voiceFallback('stuck');
  }, 2200);
}

async function voiceFallback(reason) {
  if (Voice.mode === 'webaudio' || Voice.fallingBack || !Voice.key || !Voice.src) return;
  const key = Voice.key;
  const wasPlaying = Voice.playing;
  Voice.fallingBack = true;
  const from = Voice.el ? (Voice.el.currentTime || 0) : 0;
  try {
    if (Voice.el) Voice.el.pause();
    if (!Voice.ctx) throw new Error('no web audio');
    const bytes = await Voice.src.bytes();
    if (bytes.byteLength > VOICE_FALLBACK_MAX_BYTES) throw new Error('too big');
    // If an unrecognised container (e.g. .m4a/.3gp) actually holds AMR-WB/AMR-NB, decode to WAV via worker.
    if (window.KSAmr && Voice.src.clipId && !Voice.src.isAmr && KSAmr.isAmrBytes(bytes)) {
      Voice.src.isAmr = true;
      const { url, duration } = await decodeAmrClipToUrl(Voice.src.clipId);
      if (Voice.key !== key) return;
      Voice.src.url = url;
      if (duration > 0) Voice.dur = duration;
      Voice.loadedKey = null;
      if (wasPlaying) voicePlay(); else voiceChanged();
      return;
    }
    const buf = await Voice.ctx.decodeAudioData(bytes);
    if (Voice.key !== key) return; // the person has moved on
    if (buf.duration > VOICE_FALLBACK_MAX_SECONDS) throw new Error('too long');
    Voice.buf = buf; Voice.dur = buf.duration; Voice.mode = 'webaudio';
    Voice.offset = from >= buf.duration - 0.05 ? 0 : from;
    voiceLearnDuration(key, buf.duration);
    if (wasPlaying) voicePlayBuffer(); else voiceChanged();
  } catch (e) {
    if (Voice.key === key) {
      Voice.playing = false;
      voiceChanged();
      toast(e && e.decoderLoadFailed
        ? 'Connect once to load the AWB/AMR audio player, then it will work offline.'
        : 'This browser can\u2019t play this clip. Open \u22ef and use Download to listen elsewhere.');
    }
  } finally {
    Voice.fallingBack = false;
  }
}

function voicePlayBuffer() {
  const ctx = Voice.ctx;
  if (!ctx || !Voice.buf) return;
  try { if (ctx.state === 'suspended') ctx.resume(); } catch (e) { /* ignore */ }
  voiceStopNode();
  if (Voice.ended || Voice.offset >= Voice.buf.duration - 0.05) { Voice.offset = 0; Voice.ended = false; }
  const node = ctx.createBufferSource();
  node.buffer = Voice.buf;
  node.connect(ctx.destination);
  node.onended = () => {
    if (Voice.node !== node) return;
    Voice.node = null; Voice.playing = false; Voice.ended = true; Voice.offset = 0;
    voiceChanged();
  };
  Voice.startedAt = ctx.currentTime;
  node.start(0, Voice.offset);
  Voice.node = node;
  Voice.playing = true;
  voiceChanged();
}

// Moves playback to a fraction (0..1) of the clip, loading it first if need be.
function voiceSeek(key, getSource, frac) {
  if (!voiceLoad(key, getSource)) return;
  const d = voiceDuration();
  if (!d) return;
  const t = Math.max(0, Math.min(d - 0.05, frac * d));
  Voice.ended = false;
  if (Voice.mode === 'webaudio') {
    Voice.offset = t;
    if (Voice.playing) voicePlayBuffer(); else voiceChanged();
    return;
  }
  const el = voiceEnsureEl();
  if (Voice.loadedKey !== Voice.key) { el.src = Voice.src.url; Voice.loadedKey = Voice.key; el.load(); }
  clearTimeout(Voice.watchdog);
  if (el.readyState === 0) {
    el.addEventListener('loadedmetadata', () => { try { el.currentTime = t; } catch (e) {} voiceChanged(); }, { once: true });
  } else {
    try { el.currentTime = t; } catch (e) { /* not seekable yet */ }
  }
  if (Voice.playing) voiceWatch();
  voiceChanged();
}

// A clip that had no length on record (an older note) learns it the first time anything measures it.
function voiceLearnDuration(key, dur) {
  if (!key.startsWith('clip:') || !(dur > 0)) return;
  const id = key.slice(5);
  const clip = editorAudio[id];
  if (!clip || clip.dur > 0) return;
  clip.dur = dur;
  document.querySelectorAll(`#editor-body ks-audio[data-id="${CSS.escape(id)}"]`).forEach((el) => { el.innerHTML = audioChipHTML(id); });
  onEditorContentChanged();
}

async function ensureClipDuration(id) {
  const clip = editorAudio[id];
  if (!clip || clip.dur > 0) return;
  try {
    let d = 0;
    if (isAmrClipOrRef(clip)) {
      if (isLazyPhotoRef(clip.data)) {
        const b = lazyAudioBlobs.get(id);
        if (b) d = KSAmr.probeDuration(new Uint8Array(await b.arrayBuffer()));
      } else {
        const comma = clip.data.indexOf(',');
        if (comma > 0) d = KSAmr.probeDuration(b64ToBytes(clip.data.slice(comma + 1)));
      }
    }
    if (!(d > 0) && audioUrlSync(id)) d = await probeAudioDuration(audioUrlSync(id));
    if (d > 0) voiceLearnDuration('clip:' + id, d);
  } catch (e) { /* the length just stays unknown */ }
}

function voiceTicker() {
  if (Voice.raf) return;
  const tick = () => {
    Voice.raf = 0;
    renderVoiceViews();
    if (Voice.playing) Voice.raf = requestAnimationFrame(tick);
  };
  Voice.raf = requestAnimationFrame(tick);
}

function voiceChanged() {
  renderVoiceViews();
  if (Voice.playing) voiceTicker();
}

function renderVoiceViews() {
  const dur = voiceDuration();
  const pos = voicePosition();
  document.querySelectorAll('#editor-body .audio-chip[data-id]').forEach((chip) => {
    const mine = Voice.key === 'clip:' + chip.dataset.id;
    const playing = mine && Voice.playing;
    chip.classList.toggle('is-playing', playing);
    const btn = chip.querySelector('.audio-play');
    if (btn) btn.setAttribute('aria-pressed', String(playing));
    chip.style.setProperty('--p', mine && dur ? Math.min(1, pos / dur).toFixed(3) : '0');
  });
  for (const mp of MINI_PLAYERS) updateMiniPlayer(mp);
}

function updateMiniPlayer(mp) {
  const key = mp.key();
  const mine = !!key && Voice.key === key;
  const known = mp.known();
  const dur = mine ? voiceDuration() || known : known;
  const pos = mine ? voicePosition() : 0;
  const playing = mine && Voice.playing;
  const play = mp.el.querySelector('.mp-play');
  play.classList.toggle('is-playing', playing);
  play.setAttribute('aria-label', playing ? 'Pause' : 'Play');
  const seek = mp.el.querySelector('.mp-seek');
  const shown = mp.dragging ? Number(seek.value) / 1000 * dur : pos;
  if (!mp.dragging) seek.value = dur ? String(Math.round(Math.min(1, pos / dur) * 1000)) : '0';
  seek.style.setProperty('--p', dur ? Math.min(1, shown / dur).toFixed(3) : '0');
  seek.disabled = !dur;
  seek.setAttribute('aria-valuetext', `${mmss(shown)} of ${dur ? mmss(dur) : 'unknown length'}`);
  mp.el.querySelector('.mp-pos').textContent = mmss(shown);
  mp.el.querySelector('.mp-dur').textContent = dur ? mmss(dur) : '\u2013:\u2013\u2013';
}

function registerMiniPlayer(el, key, known, getSource) {
  const mp = { el, key, known, dragging: false };
  MINI_PLAYERS.push(mp);
  el.querySelector('.mp-play').addEventListener('click', () => { const k = key(); if (k) voiceToggle(k, getSource); });
  const seek = el.querySelector('.mp-seek');
  seek.addEventListener('input', () => { mp.dragging = true; updateMiniPlayer(mp); });
  seek.addEventListener('change', () => {
    const k = key();
    mp.dragging = false;
    if (k) voiceSeek(k, getSource, Number(seek.value) / 1000);
    updateMiniPlayer(mp);
  });
  const resetDrag = () => { if (mp.dragging) { mp.dragging = false; updateMiniPlayer(mp); } };
  seek.addEventListener('pointercancel', resetDrag);
  seek.addEventListener('blur', resetDrag);
  updateMiniPlayer(mp);
}

function clearAudioUrls() {
  audioLoadToken++;
  audioLoadQueue = [];
  audioLoadPending.clear();
  audioLoadFailed.clear();
  audioPrioritizedId = null;
  pendingAutoplayClipId = null;
  lazyAudioBlobs.clear();
  voiceStop();
  for (const url of audioUrls.values()) URL.revokeObjectURL(url);
  audioUrls.clear();
  for (const url of decodedAmrUrls.values()) URL.revokeObjectURL(url);
  decodedAmrUrls.clear();
  decodedAmrPending.clear();
}

function toggleClipPlayback(id) {
  if (!editorAudio[id]) return;
  if (isLazyClipPending(id)) {
    prioritizeAudioClip(id, { autoplay: true }).catch(() => {});
    return;
  }
  pendingAutoplayClipId = null;
  voiceToggle('clip:' + id, () => voiceSourceForClip(id));
  if (editorAudio[id] && !(editorAudio[id].dur > 0)) ensureClipDuration(id);
}

// ---- clip options dialog ----

let clipDialogId = null;

function openClipDialog(id) {
  const clip = editorAudio[id];
  if (!clip) return;
  voicePause();
  clipDialogId = id;
  document.getElementById('clip-heading').textContent = `Audio clip ${clipIndex(id)}`;
  const stillLoading = isLazyClipPending(id);
  document.getElementById('clip-meta').textContent = [
    fmtDur(clip.dur), formatBytes(estimateImageBytes(clip.data)), audioExtFor(clip).toUpperCase(), clip.name,
    stillLoading ? 'Loading\u2026' : '',
  ].filter(Boolean).join(' \u00b7 ');
  const problem = document.getElementById('clip-error');
  problem.hidden = true;
  if (stillLoading) {
    prioritizeAudioClip(id, { autoplay: false }).catch(() => {
      if (clipDialogId === id) problem.hidden = false;
    });
  } else if (!isAmrClipOrRef(clip)) {
    try { audioUrlSync(id); } catch (e) { problem.hidden = false; }
  }
  renderClipConvUI(id);
  renderVoiceViews();
  show('overlay-clip');
  if (!stillLoading && !(clip.dur > 0)) ensureClipDuration(id).then(() => { if (clipDialogId === id) renderVoiceViews(); });
}

function pauseClipPreview() {
  if (clipDialogId) voicePauseIf('clip:' + clipDialogId);
}

function clipFileName(id) {
  const clip = editorAudio[id];
  const ext = audioExtFor(clip);
  const cleanName = (clip.name || '').replace(/\.[a-z0-9]{2,5}$/i, '').replace(/[^\p{L}\p{N}\- ]+/gu, '').trim();
  const title = (document.getElementById('editor-title').value || 'note').replace(/[^\p{L}\p{N}\- ]+/gu, '').trim().slice(0, 40) || 'note';
  return `${cleanName || `${title} - clip ${clipIndex(id)}`}.${ext}`.replace(/\s+/g, '-');
}

async function downloadClip(id) {
  const targetNoteId = editingNoteId;
  try {
    if (isLazyClipPending(id)) await prioritizeAudioClip(id, { autoplay: false });
    if (!editorShowing(targetNoteId)) return;
    const url = audioUrlSync(id);
    if (!url) throw new Error('missing');
    const a = document.createElement('a');
    a.href = url;
    a.download = clipFileName(id);
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast('Downloaded');
  } catch (e) {
    toast('Couldn\u2019t download this clip');
  }
}

function deleteClip(id) {
  document.querySelectorAll(`#editor-body ks-audio[data-id="${CSS.escape(id)}"]`).forEach((el) => el.remove());
  voiceStopIf('clip:' + id);
  lazyAudioBlobs.delete(id);
  audioLoadFailed.delete(id);
  clipConvState.delete(id);
  if (audioPrioritizedId === id) audioPrioritizedId = null;
  if (pendingAutoplayClipId === id) pendingAutoplayClipId = null;
  const oldUrl = audioUrls.get(id);
  if (oldUrl) { URL.revokeObjectURL(oldUrl); audioUrls.delete(id); }
  const oldWavUrl = decodedAmrUrls.get(id);
  if (oldWavUrl) { URL.revokeObjectURL(oldWavUrl); decodedAmrUrls.delete(id); }
  delete editorAudio[id];
  hide('overlay-clip');
  updateSizeMeter();
  onEditorContentChanged();
}


/* ---------------------------------------------------------------------
 * Compress saved media \u2014 any time after a photo or clip went into a note, open the note and
 * compress it from the photo viewer or the clip's own dialog. The compressed copy replaces the
 * original once the note saves (the original file is then removed from the bucket), so it asks
 * first and says how much smaller it will be. Strength comes from Settings -> Compressed quality.
 * ------------------------------------------------------------------- */

let compressingSaved = false;

async function compressSavedPhoto() {
  if (compressingSaved) { toast('Another compression is still running'); return; }
  const idx = lightboxIndex;
  const photoId = lightboxIds[idx];
  const src = editorPhotos[photoId];
  if (!src) return;
  const targetNoteId = editingNoteId;
  const before = estimateImageBytes(src);
  const q = PHOTO_QUALITY[Config.photoQuality()];
  const label = `Compressing photo ${idx + 1} \u00b7 ${formatBytes(before)}`;
  compressingSaved = true;
  closeLightbox();
  syncBarSet(`${label} \u00b7 0%`, null);
  try {
    const blob = isLazyPhotoRef(src) ? (await resolveLazyBlob(src, targetNoteId)).blob : await (await fetch(src)).blob();
    const out = await fileToCompressedDataURL(blob, q.maxDim, q.quality);
    const after = estimateImageBytes(out);
    syncBarSet(`${label} \u00b7 100%`, 1);
    if (!editorShowing(targetNoteId)) { syncBarHideSoon(300); return; }
    if (after >= before * 0.95) {
      syncBarHideSoon(300);
      toast('Compressing wouldn\u2019t make this photo meaningfully smaller \u2014 left as it is');
      return;
    }
    syncBarHideSoon(300);
    openConfirm('Replace with the compressed copy?',
      `${formatBytes(before)} \u2192 ${formatBytes(after)} (${q.label}: ${q.hint}) The original is removed from this note, and the app can\u2019t get it back afterwards. Its file is cleared out of your bucket the next time this note is saved after an hour.`,
      () => {
        if (!editorShowing(targetNoteId) || editorPhotos[photoId] !== src) return;
        editorPhotos[photoId] = out;
        document.querySelectorAll(`#editor-body ks-photo[data-id="${CSS.escape(photoId)}"]`).forEach((el) => hydratePhotos(el.parentNode));
        updateSizeMeter();
        onEditorContentChanged();
        syncBarSuccess(`Compressed: ${formatBytes(before)} \u2192 ${formatBytes(after)}`);
      }, 'Replace');
  } catch (e) {
    syncBarHideSoon(300);
    toast('Couldn\u2019t compress that photo');
  } finally {
    compressingSaved = false;
  }
}

async function compressSavedClip(id) {
  if (compressingSaved) { toast('Another compression is still running'); return; }
  const clip = editorAudio[id];
  if (!clip) return;
  const targetNoteId = editingNoteId;
  const before = estimateImageBytes(clip.data);
  const bps = AUDIO_QUALITY[Config.audioQuality()].bps;
  const q = AUDIO_QUALITY[Config.audioQuality()];
  const label = `Compressing audio clip ${clipIndex(id)} \u00b7 ${formatBytes(before)}`;
  compressingSaved = true;
  hide('overlay-clip');
  syncBarSet(`${label} \u00b7 0%`, 0);
  try {
    const blob = isLazyPhotoRef(clip.data)
      ? (lazyAudioBlobs.get(id) || await prioritizeAudioClip(id, { autoplay: false }))
      : await (await fetch(clip.data)).blob();
    if (!blob) throw new Error('missing');
    const out = await compressAudioFile(blob, bps,
      (f) => syncBarSet(`${label} \u00b7 ${Math.round(f * 100)}%`, f),
      () => !editorShowing(targetNoteId) || !editorAudio[id]);
    if (!out || !editorShowing(targetNoteId)) { syncBarHideSoon(300); return; }
    if (out.size >= before * 0.95) {
      syncBarHideSoon(300);
      toast('Compressing wouldn\u2019t make this clip meaningfully smaller \u2014 left as it is');
      return;
    }
    syncBarHideSoon(300);
    const data = await readFileAsDataURL(out);
    const after = estimateImageBytes(data);
    openConfirm('Replace with the compressed copy?',
      `${formatBytes(before)} \u2192 ${formatBytes(after)} (${q.label}, ${q.bps / 1000} kbps). The original is removed from this note, and the app can\u2019t get it back afterwards. Its file is cleared out of your bucket the next time this note is saved after an hour.`,
      () => {
        const cur = editorAudio[id];
        if (!editorShowing(targetNoteId) || !cur || cur.data !== clip.data) return;
        cur.data = data;
        if (cur.name) cur.name = cur.name.replace(/\.[^.]+$/, '') + (/mp4|aac/.test(out.type) ? '.m4a' : '.webm');
        voiceStopIf('clip:' + id);
        const old = audioUrls.get(id);
        if (old) { URL.revokeObjectURL(old); audioUrls.delete(id); }
        lazyAudioBlobs.delete(id);
        const oldDec = decodedAmrUrls.get(id);
        if (oldDec) { URL.revokeObjectURL(oldDec); decodedAmrUrls.delete(id); }
        const bodyEl = document.getElementById('editor-body');
        if (bodyEl) hydrateAudioChips(bodyEl);
        updateSizeMeter();
        onEditorContentChanged();
        syncBarSuccess(`Compressed: ${formatBytes(before)} \u2192 ${formatBytes(after)}`);
      }, 'Replace');
  } catch (e) {
    syncBarHideSoon(300);
    toast('Couldn\u2019t compress that clip');
  } finally {
    compressingSaved = false;
  }
}

/* ---------------------------------------------------------------------
 * Original or Compressed \u2014 asked every time photos or audio are about to be added, so nothing
 * is ever shrunk without the person choosing it. Resolves 'original', 'compressed', or null
 * if they cancel.
 * ------------------------------------------------------------------- */

function askMediaQuality(kind, files) {
  return new Promise((resolve) => {
    const list = files || [];
    const count = list.length;
    const total = list.reduce((n, f) => n + (f.size || 0), 0);
    const compAudio = AUDIO_QUALITY[Config.audioQuality()];
    let title; let summary; let origHint; let compHint;
    let video = null; // for videos: what each choice comes to, so the choice is an informed one
    if (kind === 'photo') {
      title = count === 1 ? 'Add this photo' : `Add ${count} photos`;
      summary = `${formatBytes(total)} as taken.`;
      origHint = 'Exactly as taken \u2014 no resizing, no re-compression. Keeps location data.';
      compHint = PHOTO_QUALITY[Config.photoQuality()].hint + ' Set the strength in Settings.';
    } else if (kind === 'audio') {
      title = count === 1 ? 'Add this audio file' : `Add ${count} audio files`;
      summary = `${formatBytes(total)} as it is.`;
      origHint = 'Kept byte for byte, exactly as the file is.';
      compHint = `Re-encoded at ${compAudio.label.toLowerCase()} quality (${compAudio.bps / 1000} kbps). It runs in real time \u2014 as long as the audio plays \u2014 and needs this screen open. Kept as it is if that wouldn\u2019t make it smaller.`;
    } else if (kind === 'video') {
      const preset = KSVideo.PRESETS[Config.videoQuality()];
      const canComp = KSVideo.canCompress();
      const ests = list.map((f) => KSVideo.estimate(f.info, f.size, preset));
      const shrinking = ests.filter((e) => e.shrinks);
      const estTotal = ests.reduce((n, e) => n + e.bytes, 0);
      const secs = shrinking.reduce((n, e) => n + e.seconds, 0);
      video = { canComp, ests, estTotal, anyShrinks: shrinking.length > 0, total };
      title = count === 1 ? 'Add this video' : `Add ${count} videos`;
      summary = `${formatBytes(total)} as ${count === 1 ? 'it is' : 'they are'}. Videos upload in small parts, so a long upload can pick up where it stopped.`;
      origHint = 'Kept exactly as the file is \u2014 best quality, largest size.';
      if (!canComp) compHint = 'This browser can\u2019t re-encode video, so videos can only be kept as they are.';
      else if (!video.anyShrinks) compHint = 'These are already small, so compressing wouldn\u2019t shrink them \u2014 they would be kept as they are.';
      else compHint = `${preset.label} strength: ${preset.hint} It plays the video through once, so it takes about ${mmss(secs)} and needs this screen open (the app keeps the screen awake). Set the strength in Settings.`;
    } else {
      title = 'Record audio';
      summary = 'Choose before you start \u2014 a recording can\u2019t be changed afterwards.';
      origHint = `Highest quality the browser offers, with noise suppression, echo cancellation and auto-gain turned off. ${AUDIO_QUALITY.max.hint}`;
      compHint = `${compAudio.label} quality with the usual noise suppression on. ${compAudio.hint}`;
    }
    document.getElementById('quality-title').textContent = title;
    document.getElementById('quality-summary').textContent = summary;
    // Every file with its own size, so the choice is an informed one.
    const filesEl = document.getElementById('quality-files');
    filesEl.textContent = '';
    filesEl.classList.toggle('has-thumbs', !!video);
    list.slice(0, 8).forEach((f, i) => {
      const li = document.createElement('li');
      const nm = document.createElement('span');
      nm.className = 'qf-name';
      nm.textContent = f.name || 'file';
      const sz = document.createElement('span');
      sz.className = 'qf-size';
      sz.textContent = formatBytes(f.size || 0);
      if (video) {
        const th = document.createElement('span');
        th.className = 'qf-thumb';
        if (f.info && f.info.poster) { const im = document.createElement('img'); im.alt = ''; im.src = f.info.poster; th.appendChild(im); } else th.innerHTML = VIDEO_FILM_ICON;
        const main = document.createElement('span');
        main.className = 'qf-main';
        const meta = document.createElement('span');
        meta.className = 'qf-meta';
        const e = video.ests[i];
        meta.textContent = !f.info || !f.info.ok ? 'Can\u2019t be previewed here \u2014 kept as it is'
          : [fmtDur(f.info.dur), `${f.info.w}\u00d7${f.info.h}`, e.shrinks && video.canComp ? `\u2248 ${formatBytes(e.bytes)} if compressed` : 'already small'].join(' \u00b7 ');
        main.append(nm, meta);
        li.append(th, main, sz);
      } else li.append(nm, sz);
      filesEl.appendChild(li);
    });
    if (list.length > 8) {
      const li = document.createElement('li');
      li.className = 'qf-more';
      li.textContent = `+ ${list.length - 8} more`;
      filesEl.appendChild(li);
    }
    filesEl.hidden = !list.length;

    // Fresh buttons each time, so an old choice's listener can't fire again.
    const fresh = (id) => { const old = document.getElementById(id); const btn = old.cloneNode(true); old.parentNode.replaceChild(btn, old); return btn; };
    const optOriginal = fresh('btn-quality-original');
    const optCompressed = fresh('btn-quality-compressed');
    const okBtn = fresh('btn-quality-ok');
    const cancelBtn = fresh('btn-quality-cancel');
    const finalEl = document.getElementById('quality-final');
    finalEl.hidden = !video;
    optOriginal.querySelector('.q-title').textContent = 'Original';
    optOriginal.querySelector('.q-hint').textContent = origHint;
    optCompressed.querySelector('.q-title').textContent = 'Compressed';
    optCompressed.querySelector('.q-hint').textContent = compHint;

    // Tapping an option only selects it; nothing happens until OK. Original is pre-selected because
    // it never changes your file.
    let choice = 'original';
    const options = [[optOriginal, 'original'], [optCompressed, 'compressed']];
    const compDisabled = !!(video && (!video.canComp || !video.anyShrinks));
    optCompressed.disabled = compDisabled;
    optCompressed.setAttribute('aria-disabled', String(compDisabled));
    const select = (value, moveFocus) => {
      if (value === 'compressed' && compDisabled) return;
      choice = value;
      if (video) {
        finalEl.innerHTML = '';
        const lead = document.createElement('span'); lead.textContent = 'Final size';
        const num = document.createElement('strong');
        if (value === 'original') num.textContent = formatBytes(video.total);
        else num.textContent = `\u2248 ${formatBytes(video.estTotal)}`;
        const note = document.createElement('span');
        note.className = 'qf-saves';
        note.textContent = value === 'original' ? 'no change' : `saves about ${formatBytes(Math.max(0, video.total - video.estTotal))} \u00b7 the exact size is shown when it\u2019s done`;
        finalEl.append(lead, num, note);
      }
      for (const [btn, v] of options) {
        btn.setAttribute('aria-checked', String(v === value));
        btn.tabIndex = v === value ? 0 : -1;
        if (v === value && moveFocus) btn.focus();
      }
    };
    const finish = (value) => {
      document.removeEventListener('keydown', onKey, true);
      hide('overlay-quality');
      resolve(value);
    };
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(null); return; }
      // Radio-group keys: arrows move the selection between the two options.
      if (['ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight'].includes(e.key) && options.some(([btn]) => btn === document.activeElement)) {
        e.preventDefault();
        if (!compDisabled) select(choice === 'original' ? 'compressed' : 'original', true);
      }
    };
    for (const [btn, v] of options) btn.addEventListener('click', () => select(v, false));
    okBtn.addEventListener('click', () => finish(choice));
    cancelBtn.addEventListener('click', () => finish(null));
    document.addEventListener('keydown', onKey, true);
    select('original', false);
    show('overlay-quality');
    optOriginal.focus();
  });
}

// ---- attaching audio files ----

function probeAudioDuration(url) {
  return new Promise((resolve) => {
    const a = new Audio();
    a.preload = 'metadata';
    let done = false;
    let timer = null;
    const finish = (d) => {
      if (done) return;
      done = true;
      if (timer) { clearTimeout(timer); timer = null; }
      a.onloadedmetadata = a.ontimeupdate = a.onerror = null;
      a.removeAttribute('src');
      resolve(isFinite(d) && d > 0 ? d : 0);
    };
    a.onloadedmetadata = () => {
      if (isFinite(a.duration)) { finish(a.duration); return; }
      a.currentTime = 1e101; // some webm files report Infinity until you seek to the end
      a.ontimeupdate = () => { a.ontimeupdate = null; finish(a.duration); };
    };
    a.onerror = () => finish(0);
    timer = setTimeout(() => finish(0), 8000);
    a.src = url;
  });
}

// Re-encodes an audio file at a lower bitrate. A browser has no way to do that faster than the
// audio plays, so this plays the file silently into a recorder: it takes as long as the audio lasts.
// Resolves with a Blob, or null if `shouldStop()` turned true part-way.
async function compressAudioFile(file, bps, onProgress, shouldStop) {
  const AC = window.AudioContext || window.webkitAudioContext;
  if (!AC || !window.MediaRecorder) throw new Error('This browser can\u2019t compress audio.');
  const mime = pickRecorderMime();
  const url = URL.createObjectURL(file);
  const audio = new Audio();
  audio.preload = 'auto';
  audio.src = url;
  const ctx = new AC();
  const chunks = [];
  let rec = null;
  let timer = 0;
  let stopped = false;
  try {
    await ctx.resume();
    const source = ctx.createMediaElementSource(audio);
    const dest = ctx.createMediaStreamDestination();
    source.connect(dest); // deliberately not connected to the speakers
    rec = new MediaRecorder(dest.stream, { ...(mime ? { mimeType: mime } : {}), audioBitsPerSecond: bps });
    rec.ondataavailable = (ev) => { if (ev.data && ev.data.size) chunks.push(ev.data); };
    const finished = new Promise((resolve, reject) => {
      rec.onstop = resolve;
      rec.onerror = () => reject(new Error('Compression failed'));
      audio.onended = () => { if (rec.state !== 'inactive') rec.stop(); };
      audio.onerror = () => reject(new Error('Couldn\u2019t play that file to compress it'));
    });
    timer = setInterval(() => {
      if (shouldStop && shouldStop()) {
        stopped = true;
        audio.pause();
        if (rec.state !== 'inactive') rec.stop();
        return;
      }
      if (onProgress && isFinite(audio.duration) && audio.duration > 0) onProgress(Math.min(1, audio.currentTime / audio.duration));
    }, 400);
    rec.start(1000);
    await audio.play();
    await finished;
    if (stopped || !chunks.length) return null;
    return new Blob(chunks, { type: rec.mimeType || mime || 'audio/webm' });
  } finally {
    clearInterval(timer);
    if (rec && rec.state !== 'inactive') { try { rec.stop(); } catch (e) { /* already stopped */ } }
    try { audio.pause(); } catch (e) { /* nothing playing */ }
    audio.removeAttribute('src');
    try { ctx.close(); } catch (e) { /* already closed */ }
    URL.revokeObjectURL(url);
  }
}

async function attachAudioFiles(files) {
  const targetNoteId = editingNoteId;
  const mode = await askMediaQuality('audio', files);
  if (!mode || !editorShowing(targetNoteId)) return 0;
  let added = 0;
  let refused = 0;
  let unreadable = 0;
  let keptOriginal = 0;
  let showedSyncBar = false;
  const audioResults = [];
  for (let n = 0; n < files.length; n++) {
    const file = files[n];
    const ext = ((/\.([a-z0-9]+)$/i.exec(file.name) || [])[1] || '').toLowerCase();
    if (!/^audio\//.test(file.type) && !EXT_MIME[ext]) { unreadable++; continue; }
    if (mode !== 'compressed' && !canFitMedia(Math.ceil(file.size * 4 / 3) + 40).ok) { refused++; continue; }
    const audioPh = ksCreateUploadPlaceholder({ noteId: targetNoteId, kind: 'audio', name: file.name, status: 'Processing audio…', pct: 0.08 });
    try {
      let blob = file;
      let name = file.name;
      let dur = 0;
      const rawBuf = await file.arrayBuffer();
      const isAmr = !!(window.KSAmr && KSAmr.isAmrBytes(rawBuf));
      const alreadyMp3 = !isAmr && (ext === 'mp3' || /^audio\/(mpeg|mp3)$/i.test(file.type || ''));
      if (window.KSAmr && (!alreadyMp3 || mode === 'compressed')) {
        const base = `Converting audio ${n + 1} of ${files.length} to MP3 \u00b7 ${file.name}`;
        editorActivitySet(`${base} \u00b7 0%`, 0);
        syncBarSet(`${base} \u00b7 0%`, 0);
        showedSyncBar = true;
        try {
          const targetKbps = mode === 'compressed' ? 32 : undefined;
          const conv = await KSAmr.convertAnyToMp3(rawBuf, {
            kbps: targetKbps,
            onProgress: (pct, stage) => {
              const txt = stage === 'decoding' && pct < 15 ? `${base} \u00b7 decoding\u2026` : `${base} \u00b7 ${pct}%`;
              editorActivitySet(txt, pct / 100);
              syncBarSet(txt, pct / 100);
              audioPh.update(stage === 'decoding' && pct < 15 ? 'Decoding audio…' : `Converting to MP3 · ${pct}%`, pct / 100);
            },
          });
          if (!editorShowing(targetNoteId)) { audioPh.remove(); break; }
          if (conv && conv.blob && conv.blob.size > 0) {
            if (!alreadyMp3 || conv.blob.size < file.size) {
              blob = conv.blob;
              name = mp3NameFor(file.name) || 'clip.mp3';
              if (conv.duration > 0) dur = conv.duration;
              audioResults.push(`${formatBytes(file.size)} \u2192 ${formatBytes(blob.size)}`);
            } else {
              keptOriginal++;
            }
          }
        } catch (e) {
          if (isAmr) {
            toast(e && e.decoderLoadFailed
              ? 'Connect once to load the MP3 converter for AMR/AWB audio.'
              : 'Could not convert AMR clip to MP3 — attached original file.');
          }
          if (mode === 'compressed') keptOriginal++;
        }
      }
      let data = await readFileAsDataURL(blob);
      if (!/^data:audio\//.test(data)) {
        const mime = (blob.type && /^video\//i.test(blob.type)) ? blob.type.replace(/^video\//i, 'audio/') : (blob.type && /^audio\//i.test(blob.type) ? blob.type : (EXT_MIME[ext] || 'audio/mpeg'));
        data = data.replace(/^data:[^;,]*/, 'data:' + mime.split(';')[0]);
      }
      if (!editorShowing(targetNoteId)) { audioPh.remove(); break; }
      if (!(dur > 0) && isAmr && window.KSAmr) {
        try { dur = KSAmr.probeDuration(rawBuf); } catch (e) { dur = 0; }
      }
      if (!(dur > 0)) {
        const url = URL.createObjectURL(blob);
        dur = await probeAudioDuration(url);
        URL.revokeObjectURL(url);
      }
      if (!editorShowing(targetNoteId)) { audioPh.remove(); break; }
      if (!canFitMedia(data.length + 4).ok) { audioPh.remove(); refused++; continue; }
      addAudioClip({ data, dur, name }, audioPh.el); audioPh.remove();
      added++;
    } catch (e) { audioPh.fail('Could not read audio'); unreadable++; }
  }
  if (audioResults.length) {
    const doneMsg = audioResults.length === 1 ? `Converted to MP3: ${audioResults[0]}` : `Converted ${audioResults.length} audio files to MP3`;
    editorActivityDone(doneMsg);
    syncBarSuccess(doneMsg);
  } else {
    editorActivityHide(300);
    if (showedSyncBar || mode === 'compressed') syncBarHideSoon(300);
  }
  if (refused) toast(refused === 1 ? `A file wasn\u2019t added \u2014 it would push this note over ${limitWord()}` : `${refused} files weren\u2019t added \u2014 they would push this note over ${limitWord()}`);
  else if (unreadable) toast(unreadable === 1 ? 'Couldn\u2019t read that file as audio' : `Couldn\u2019t read ${unreadable} of those files as audio`);
  else if (keptOriginal) toast(keptOriginal === 1 ? 'Kept the original \u2014 compressing wouldn\u2019t have made it smaller' : `Kept ${keptOriginal} originals \u2014 compressing wouldn\u2019t have made them smaller`);
  return added;
}

// ---- recording ----

const Rec = {
  state: 'idle', stream: null, recorder: null, chunks: [], bytes: 0, t0: 0, stopAt: 0, tick: 0,
  ctx: null, analyser: null, buf: null, blob: null, dur: 0, previewUrl: null, discard: false,
  baseBytes: 0, autoStopped: false, bps: 0, mode: '',
};

function recorderSupported() {
  return !!(window.isSecureContext && navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder);
}

function setRecState(state) {
  Rec.state = state;
  document.querySelectorAll('#overlay-record .rec-panel').forEach((p) => { p.hidden = p.dataset.panel !== state; });
}

function showRecError(msg) { const el = document.getElementById('record-error'); el.textContent = msg; el.hidden = !msg; }

function micErrorText(e) {
  const n = e && e.name;
  if (n === 'NotAllowedError' || n === 'SecurityError') return 'Microphone access is blocked. Allow it in your browser\u2019s site settings and try again \u2014 or attach an audio file instead.';
  if (n === 'NotFoundError' || n === 'OverconstrainedError') return 'No microphone was found on this device.';
  if (n === 'NotReadableError') return 'The microphone is being used by another app.';
  return 'Couldn\u2019t start the microphone.';
}

function overlayIsProtected(id) { return id === 'ks-ov-lock' || (id === 'overlay-record' && Rec.state !== 'idle') || id === 'overlay-quality' || id === 'overlay-vprep'; }

function openRecorder() {
  recorderTeardown();
  setRecState('idle');
  document.getElementById('record-quality').textContent = 'You\u2019ll choose Original or Compressed when you start recording or attach a file.';
  showRecError('');
  const ok = recorderSupported();
  document.getElementById('btn-record-start').disabled = !ok;
  if (!ok) showRecError(window.isSecureContext
    ? 'Recording isn\u2019t supported in this browser. You can still attach an audio file.'
    : 'Recording needs a secure (https) connection. You can still attach an audio file.');
  show('overlay-record');
}

function pickRecorderMime() {
  const candidates = ['audio/webm;codecs=opus', 'audio/mp4', 'audio/webm', 'audio/ogg;codecs=opus'];
  return candidates.find((t) => MediaRecorder.isTypeSupported(t)) || '';
}

function stopMicAndMeter() {
  if (Rec.stream) { Rec.stream.getTracks().forEach((t) => { t.onended = null; t.stop(); }); Rec.stream = null; }
  if (Rec.ctx) { try { Rec.ctx.close(); } catch (e) { /* already closed */ } Rec.ctx = null; }
  Rec.analyser = null;
}

function recorderTeardown() {
  clearInterval(Rec.tick);
  if (Rec.recorder && Rec.recorder.state !== 'inactive') {
    Rec.discard = true;
    try { Rec.recorder.stop(); } catch (e) { /* already stopped */ }
  }
  Rec.recorder = null;
  stopMicAndMeter();
  voiceStopIf('preview');
  if (Rec.previewUrl) { URL.revokeObjectURL(Rec.previewUrl); Rec.previewUrl = null; }
  Rec.chunks = []; Rec.blob = null; Rec.bytes = 0; Rec.stopAt = 0; Rec.starting = false; Rec.autoStopped = false;
  Rec.state = 'idle';
  voiceAudioSession('playback');
}

function startMeter(stream) {
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    Rec.ctx = new AC();
    const src = Rec.ctx.createMediaStreamSource(stream);
    Rec.analyser = Rec.ctx.createAnalyser();
    Rec.analyser.fftSize = 512;
    src.connect(Rec.analyser);
    Rec.buf = new Uint8Array(Rec.analyser.fftSize);
    if (Rec.ctx.state === 'suspended') Rec.ctx.resume().catch(() => {}); // Safari starts it suspended
  } catch (e) { Rec.analyser = null; }
}

function readLevel() {
  if (!Rec.analyser) return 0;
  Rec.analyser.getByteTimeDomainData(Rec.buf);
  let sum = 0;
  for (let i = 0; i < Rec.buf.length; i++) { const d = (Rec.buf[i] - 128) / 128; sum += d * d; }
  return Math.min(1, Math.sqrt(sum / Rec.buf.length) * 3);
}

function updateRecUI() {
  if (Rec.state !== 'recording') return;
  const q = { bps: Rec.bps || AUDIO_QUALITY[Config.audioQuality()].bps };
  const elapsed = (performance.now() - Rec.t0) / 1000;
  document.getElementById('record-timer').textContent = mmss(elapsed);
  document.getElementById('record-level').style.setProperty('--level', readLevel().toFixed(2));
  const clipBytes = Math.round(Math.max(Rec.bytes, q.bps / 8 * elapsed));
  const projected = Rec.baseBytes + clipBytes;
  const zone = noteSizeZone(projected, 0);
  const box = document.getElementById('record-projection');
  box.dataset.zone = zone;
  box.innerHTML = `${ZONE_ICON[zone]}<span>This clip \u2248 ${formatBytes(clipBytes)} \u00b7 note would be ${formatBytes(projected)} / ${NOTE_LIMIT_LABEL}</span>`;
}

function guardRecordingSize() {
  if (Rec.baseBytes + Rec.bytes > NOTE_TOTAL_LIMIT - 256 * 1024 || Rec.bytes > MEDIA_ITEM_MAX_BYTES - 256 * 1024) {
    Rec.autoStopped = true;
    stopRecording();
  }
}

async function startRecording() {
  if (Rec.starting || Rec.state === 'recording') return;
  Rec.starting = true;
  Rec.stopAt = 0;
  const startBtn = document.getElementById('btn-record-start');
  if (startBtn) startBtn.disabled = true;
  try {
    showRecError('');
    if (!recorderSupported()) { showRecError('Recording isn\u2019t available here. You can still attach an audio file.'); return; }
    const mode = await askMediaQuality('record');
    if (!mode) return;
    voiceStop();
    voiceAudioSession('play-and-record');
    const constraints = mode === 'original'
      ? { echoCancellation: false, noiseSuppression: false, autoGainControl: false }
      : true;
    let stream;
    try { stream = await navigator.mediaDevices.getUserMedia({ audio: constraints }); }
    catch (e) { voiceAudioSession('playback'); showRecError(micErrorText(e)); return; }
    if (document.getElementById('overlay-record').classList.contains('hidden')) {
      stream.getTracks().forEach((t) => t.stop());
      voiceAudioSession('playback');
      return;
    }
  const mime = pickRecorderMime();
  const q = mode === 'original' ? AUDIO_QUALITY.max : AUDIO_QUALITY[Config.audioQuality()];
  Rec.bps = q.bps;
  Rec.mode = mode;
  let recorder;
  try { recorder = new MediaRecorder(stream, { ...(mime ? { mimeType: mime } : {}), audioBitsPerSecond: q.bps }); }
  catch (e) { try { recorder = new MediaRecorder(stream); } catch (e2) { stream.getTracks().forEach((t) => t.stop()); voiceAudioSession('playback'); showRecError('Couldn\u2019t start recording in this browser.'); return; } }
  Rec.stream = stream;
  Rec.recorder = recorder;
  Rec.chunks = [];
  Rec.bytes = 0;
  Rec.discard = false;
  Rec.autoStopped = false;
  Rec.baseBytes = noteSizeBreakdown().total;
  recorder.ondataavailable = (ev) => {
    if (!ev.data || !ev.data.size) return;
    Rec.chunks.push(ev.data);
    Rec.bytes += ev.data.size;
    guardRecordingSize();
  };
  recorder.onstop = finishRecording;
  recorder.onerror = () => { showRecError('The recording stopped unexpectedly.'); stopRecording(); };
  stream.getAudioTracks().forEach((t) => { t.onended = () => stopRecording(); });
  startMeter(stream);
  Rec.t0 = performance.now();
  recorder.start(1000);
  setRecState('recording');
  clearInterval(Rec.tick);
  Rec.tick = setInterval(updateRecUI, 150);
  updateRecUI();
  } finally {
    Rec.starting = false;
    if (startBtn) startBtn.disabled = false;
  }
}

function stopRecording() {
  if (Rec.state !== 'recording' || !Rec.recorder || Rec.recorder.state === 'inactive') return;
  Rec.stopAt = performance.now();
  try { Rec.recorder.stop(); } catch (e) { /* onstop still follows */ }
}

function finishRecording() {
  clearInterval(Rec.tick);
  stopMicAndMeter();
  if (Rec.discard) { Rec.discard = false; return; }
  const rawType = (Rec.recorder && Rec.recorder.mimeType) || 'audio/webm';
  const type = /^video\//i.test(rawType) ? rawType.replace(/^video\//i, 'audio/') : rawType;
  const blob = new Blob(Rec.chunks, { type });
  Rec.chunks = [];
  voiceAudioSession('playback'); // the mic is closed: play through the speaker again
  if (!blob.size) { showRecError('Nothing was recorded \u2014 check that your microphone is working.'); setRecState('idle'); return; }
  Rec.blob = blob;
  Rec.dur = ((Rec.stopAt || performance.now()) - Rec.t0) / 1000;
  if (Rec.previewUrl) URL.revokeObjectURL(Rec.previewUrl);
  Rec.previewUrl = URL.createObjectURL(blob);
  voiceStopIf('preview');
  renderVoiceViews();
  document.getElementById('record-result').textContent =
    `${mmss(Rec.dur)} \u00b7 ${formatBytes(blob.size)}${Rec.autoStopped ? ' \u00b7 stopped at the size limit' : ''}`;
  const fit = canFitMedia(Math.ceil(blob.size * 4 / 3) + 40);
  const zone = fit.ok ? noteSizeZone(fit.projected, 0) : 'over';
  const msg = fit.ok ? `Adding this makes the note ${formatBytes(fit.projected)} / ${NOTE_LIMIT_LABEL}.` : fit.message + ' Discard it, or record something shorter.';
  const box = document.getElementById('record-review-note');
  box.dataset.zone = zone;
  box.innerHTML = `${ZONE_ICON[zone]}<span>${escapeHTML(msg)}</span>`;
  if (fit.ok) warnIfSilent(blob);
  document.getElementById('btn-record-add').disabled = !fit.ok;
  showRecError('');
  setRecState('review');
}

// Looks at the finished recording itself: if it holds (almost) no sound, say so now rather than
// when it plays back silent. Skipped quietly where the browser can't decode it.
async function warnIfSilent(blob) {
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    const ctx = new AC();
    let peak = 0;
    try {
      const buf = await ctx.decodeAudioData(await blob.arrayBuffer());
      if (Rec.blob === blob && buf.duration > 0) { // the real length: the browser's own file says none
        Rec.dur = buf.duration;
        document.getElementById('record-result').textContent =
          `${mmss(Rec.dur)} \u00b7 ${formatBytes(blob.size)}${Rec.autoStopped ? ' \u00b7 stopped at the size limit' : ''}`;
        renderVoiceViews();
      }
      for (let c = 0; c < buf.numberOfChannels; c++) {
        const ch = buf.getChannelData(c);
        for (let i = 0; i < ch.length; i += 4) { const v = Math.abs(ch[i]); if (v > peak) peak = v; }
      }
    } finally { try { ctx.close(); } catch (e) { /* already closed */ } }
    if (Rec.blob !== blob || peak >= 0.01) return; // moved on, or there is sound
    const box = document.getElementById('record-review-note');
    box.dataset.zone = 'heavy';
    box.innerHTML = `${ZONE_ICON.heavy}<span>This recording is silent or almost silent \u2014 the microphone may be muted or blocked. Press play on the preview; if you hear nothing, record again (Compressed keeps auto-gain on).</span>`;
  } catch (e) { /* can't decode here \u2014 no warning */ }
}

async function addRecordingToNote() {
  if (!Rec.blob) return;
  const btn = document.getElementById('btn-record-add');
  setBusy(btn, true, 'Adding\u2026');
  const targetNoteId = editingNoteId;
  try {
    const data = await readFileAsDataURL(Rec.blob);
    if (!editorShowing(targetNoteId)) return;
    const fit = canFitMedia(data.length + 4);
    if (!fit.ok) { showRecError(fit.message); return; }
    addAudioClip({ data, dur: Rec.dur, name: '' });
    hide('overlay-record');
  } catch (e) {
    showRecError('Couldn\u2019t add the recording.');
  } finally {
    setBusy(btn, false);
  }
}

function requestCloseRecorder() {
  if (Rec.state === 'idle') { hide('overlay-record'); return; }
  openConfirm('Discard this recording?',
    Rec.state === 'recording' ? 'The audio recorded so far will be thrown away.' : 'This recording hasn\u2019t been added to the note yet.',
    () => hide('overlay-record'), 'Discard');
}

/* ---------------------------------------------------------------------
 * Wiring for everything above.
 * ------------------------------------------------------------------- */

function setupMedia() {
  document.querySelectorAll('[data-zone-icon]').forEach((el) => { el.innerHTML = ZONE_ICON[el.dataset.zoneIcon]; });
  const body = document.getElementById('editor-body');
  body.addEventListener('pointerdown', (e) => { if (e.target.closest('.audio-chip button')) e.preventDefault(); }); // keep the caret where it was
  body.addEventListener('pointerdown', (e) => { if (e.target.closest('.photo-tile, .video-card')) e.preventDefault(); });
  body.addEventListener('click', (e) => {
    const vcard = e.target.closest('.video-card[data-id]');
    if (vcard) { e.preventDefault(); openVideo(vcard.dataset.id); return; }
    const tile = e.target.closest('.photo-tile[data-id]');
    if (tile) {
      e.preventDefault();
      prioritizePhotoThumb(tile.dataset.id);
      openLightbox(tile.dataset.id);
      return;
    }
    const chip = e.target.closest('.audio-chip');
    if (!chip || !chip.dataset.id) return;
    e.preventDefault();
    if (e.target.closest('.audio-more')) openClipDialog(chip.dataset.id);
    else if (e.target.closest('.audio-play, .audio-time')) toggleClipPlayback(chip.dataset.id);
  });

  document.getElementById('btn-size').addEventListener('click', () => { renderSizeDialog(); show('overlay-size'); });
  document.getElementById('btn-add-video').addEventListener('click', () => document.getElementById('input-video').click());
  document.getElementById('input-video').addEventListener('change', async (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    if (files.length) await attachVideoFiles(files);
  });
  document.getElementById('btn-vparts-close').addEventListener('click', () => hide('overlay-vparts'));
  document.getElementById('btn-vparts-fix').addEventListener('click', fixVideoParts);
  document.getElementById('btn-vprep-cancel').addEventListener('click', () => { VPrep.cancelled = true; vprepSet('Stopping\u2026', 0, ''); });
  const videoSel = document.getElementById('settings-video-quality');
  videoSel.addEventListener('change', () => { Config.setVideoQuality(videoSel.value); fillQualitySettings(); });
  document.getElementById('btn-add-audio').addEventListener('click', openRecorder);
  document.getElementById('btn-record-start').addEventListener('click', startRecording);
  document.getElementById('btn-record-stop').addEventListener('click', stopRecording);
  document.getElementById('btn-record-cancel').addEventListener('click', requestCloseRecorder);
  document.getElementById('btn-record-close').addEventListener('click', requestCloseRecorder);
  document.getElementById('btn-record-again').addEventListener('click', () => { recorderTeardown(); openRecorder(); });
  document.getElementById('btn-record-discard').addEventListener('click', requestCloseRecorder);
  document.getElementById('btn-record-add').addEventListener('click', addRecordingToNote);
  document.getElementById('btn-record-attach').addEventListener('click', () => document.getElementById('input-audio').click());
  document.getElementById('input-audio').addEventListener('change', async (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    if (!files.length) return;
    const added = await attachAudioFiles(files);
    if (added && !document.getElementById('overlay-record').classList.contains('hidden')) hide('overlay-record');
  });

  registerMiniPlayer(document.getElementById('clip-player'),
    () => (clipDialogId && editorAudio[clipDialogId] ? 'clip:' + clipDialogId : null),
    () => (clipDialogId && editorAudio[clipDialogId] ? editorAudio[clipDialogId].dur || 0 : 0),
    () => {
      if (!clipDialogId) return null;
      if (isLazyClipPending(clipDialogId)) {
        prioritizeAudioClip(clipDialogId, { autoplay: true }).catch(() => {});
        return null;
      }
      return voiceSourceForClip(clipDialogId);
    });
  registerMiniPlayer(document.getElementById('record-player'),
    () => (Rec.blob ? 'preview' : null),
    () => (Rec.blob ? Rec.dur || 0 : 0),
    voiceSourceForPreview);
  document.getElementById('btn-clip-download').addEventListener('click', () => { if (clipDialogId) downloadClip(clipDialogId); });
  document.getElementById('btn-clip-compress').addEventListener('click', () => { if (clipDialogId) compressSavedClip(clipDialogId); });
  document.getElementById('btn-clip-delete').addEventListener('click', () => {
    const id = clipDialogId;
    if (!id) return;
    openConfirm('Delete this clip?', 'It will be removed from the note.', () => deleteClip(id), 'Delete clip');
  });

  document.getElementById('storage-pill').addEventListener('click', openSettings);
  const photoSel = document.getElementById('settings-photo-quality');
  const audioSel = document.getElementById('settings-audio-quality');
  photoSel.addEventListener('change', () => { Config.setPhotoQuality(photoSel.value); document.getElementById('settings-photo-hint').textContent = PHOTO_QUALITY[photoSel.value].hint; });
  audioSel.addEventListener('change', () => { Config.setAudioQuality(audioSel.value); document.getElementById('settings-audio-hint').textContent = AUDIO_QUALITY[audioSel.value].hint; });
  document.getElementById('settings-storage-limit').addEventListener('change', (e) => {
    const n = Number(e.target.value);
    if (n >= 50) Config.setStorageLimitMB(n);
    e.target.value = Config.storageLimitMB();
    renderStorageSection();
    updateStoragePill();
  });

  // Coming back to the app after a while: refresh the list so a note edited
  // on another device is noticed (opening notes now trusts this device's copy
  // whenever it matches the list).
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && Config.configured() && Date.now() - lastServerSyncAt > 60000) refreshNotes();
  });
}

function setupRichText() {
  const body = document.getElementById('editor-body');
  try {
    document.execCommand('defaultParagraphSeparator', false, 'div'); // <div> lines nest cleanly with lists/headings; <p> doesn't
    document.execCommand('styleWithCSS', false, false); // <b>/<i>/<u> tags, not inline styles
  } catch (e) { /* older engines — formatting still works, tags may differ and get sanitized */ }

  body.addEventListener('input', () => {
    // Browsers leave a lone <br>/empty block behind after deleting
    // everything, which would hide the placeholder — reset it.
    const h = body.innerHTML.trim();
    if (h === '<br>' || h === '<p><br></p>' || h === '<div><br></div>') body.innerHTML = '';
    onEditorContentChanged();
  });

  // Backspace/Delete/Cut/Selection edits must NEVER quietly delete a photo or video.
  // Photos and videos are only removed intentionally from their viewer.
  let lastMediaGuardToastAt = 0;
  function warnMediaProtected() {
    const now = Date.now();
    if (now - lastMediaGuardToastAt > 1800) {
      lastMediaGuardToastAt = now;
      toast('Open the photo or video to remove it');
    }
  }

  body.addEventListener('beforeinput', (e) => {
    const t = e.inputType || '';
    const isBack = t === 'deleteContentBackward' || t === 'deleteWordBackward' || t === 'deleteSoftLineBackward' || t === 'deleteHardLineBackward';
    const isFwd = t === 'deleteContentForward' || t === 'deleteWordForward' || t === 'deleteSoftLineForward' || t === 'deleteHardLineForward';
    const isAnyDelete = t.startsWith('delete') || t === 'insertReplacementText';
    if (selectionTouchesMedia() && (isAnyDelete || t.startsWith('insert'))) {
      e.preventDefault();
      warnMediaProtected();
      return;
    }
    if ((isBack && photoNextToCaret(true)) || (isFwd && photoNextToCaret(false))) {
      e.preventDefault();
      warnMediaProtected();
    }
  });

  body.addEventListener('keydown', (e) => {
    const isCut = (e.ctrlKey || e.metaKey) && (e.key === 'x' || e.key === 'X');
    if (isCut && selectionTouchesMedia()) {
      e.preventDefault();
      warnMediaProtected();
      return;
    }
    if (e.key === 'Backspace' && (selectionTouchesMedia() || photoNextToCaret(true))) {
      e.preventDefault();
      warnMediaProtected();
      return;
    }
    if (e.key === 'Delete' && (selectionTouchesMedia() || photoNextToCaret(false))) {
      e.preventDefault();
      warnMediaProtected();
    }
  });

  // Failsafe MutationObserver: if any browser contenteditable quirk (IME, mobile keyboard,
  // drag, Ctrl+A replace) ever removes a <ks-photo> or <ks-video> without going through
  // removePhoto()/removeVideo(), immediately restore it so media can never vanish by accident.
  if (typeof MutationObserver === 'function') {
    mediaGuardObserver = new MutationObserver((mutations) => {
      if (allowExplicitMediaRemoval) return;
      const overlay = document.getElementById('overlay-editor');
      if (!overlay || overlay.classList.contains('hidden')) return;
      let restored = false;
      for (const m of mutations) {
        if (m.type !== 'childList' || !m.removedNodes || !m.removedNodes.length) continue;
        for (const removed of m.removedNodes) {
          const mediaEls = [];
          if (isMediaNode(removed)) mediaEls.push(removed);
          else if (removed && removed.nodeType === 1 && removed.querySelectorAll) {
            removed.querySelectorAll('ks-photo, ks-video').forEach((n) => mediaEls.push(n));
          }
          for (const el of mediaEls) {
            const id = el.getAttribute('data-id');
            if (!id) continue;
            const tag = el.tagName.toLowerCase();
            const stillExists = (tag === 'ks-photo' && editorPhotos[id]) || (tag === 'ks-video' && editorVideos[id]);
            // Never re-insert if this data-id is already present anywhere in #editor-body!
            if (!stillExists || body.contains(el) || body.querySelector(`${tag}[data-id="${CSS.escape(id)}"]`)) continue;
            if (m.target && body.contains(m.target)) {
              m.target.insertBefore(el, m.nextSibling && m.target.contains(m.nextSibling) ? m.nextSibling : null);
            } else {
              const wrap = document.createElement('div');
              wrap.appendChild(el);
              body.appendChild(wrap);
            }
            restored = true;
          }
        }
      }
      if (restored) {
        labelPhotoTiles();
        warnMediaProtected();
      }
    });
    mediaGuardObserver.observe(body, { childList: true, subtree: true });
  }

  // Clicking empty padding below the photos inside .editor-sheet focuses #editor-body at the end
  // so you can always click and start typing text immediately.
  const sheet = document.getElementById('editor-sheet');
  if (sheet) {
    sheet.addEventListener('click', (e) => {
      if (Ink && Ink.mode) return;
      if (e.target !== sheet) return;
      ensureTrailingEditableLine(body);
      body.focus();
      const sel = window.getSelection();
      if (sel) {
        const range = document.createRange();
        const target = body.lastElementChild || body;
        range.selectNodeContents(target);
        range.collapse(false);
        sel.removeAllRanges();
        sel.addRange(range);
      }
    });
  }

  // Paste as plain text so formatting from other apps can't sneak in.
  body.addEventListener('paste', (e) => {
    if (selectionTouchesMedia()) { e.preventDefault(); warnMediaProtected(); return; }
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData('text/plain');
    if (text) document.execCommand('insertText', false, text);
  });
  body.addEventListener('drop', (e) => e.preventDefault());

  document.addEventListener('selectionchange', () => {
    const sel = window.getSelection();
    if (selectionInBody() && sel.rangeCount) savedBodyRange = sel.getRangeAt(0).cloneRange();
    updateFormatState();
  });

  document.querySelectorAll('[data-fmt]').forEach((btn) => {
    // Keep focus + selection in the note while a formatting button is tapped.
    btn.addEventListener('pointerdown', (e) => e.preventDefault());
    btn.addEventListener('click', () => runFormat(btn.dataset.fmt));
  });
}

/* ---------------------------------------------------------------------
 * Ink — draw directly over a note
 *
 * Two canvases sit on top of the note's title/body/photos (see
 * .editor-sheet in index.html): one for finished strokes, one for the
 * stroke being drawn right now. Strokes are stored as vectors, not a
 * bitmap, so they stay sharp, can be erased/undone, and stay small.
 * Every coordinate and width is a fraction of the sheet's *width*, so a
 * drawing scales with the note on a different screen. (The text still
 * reflows, so ink sits over the same words on the same width, and drifts
 * a little if the width changes a lot — the usual limit of ink over
 * reflowing text.)
 *
 * Saved in content.drawing = { v: 1, strokes: [{ t, c, w, p }] }
 *   t: 'p' pen | 'h' highlighter     c: '#rrggbb'
 *   w: line width     p: [x0, y0, x1, y1, …]
 * ------------------------------------------------------------------- */

const INK_PEN_PX = { s: 1.5, m: 3, l: 6 };   // at a ~360px-wide note
const INK_HIGHLIGHT_FACTOR = 5;
const INK_HIGHLIGHT_ALPHA = 0.35;
const INK_ERASER_PX = 12;
const INK_MAX_UNDO = 100;
const INK_MAX_CANVAS_PIXELS = 16e6;

const Ink = {
  strokes: [], undoStack: [], redoStack: [],
  mode: false, tool: 'pen', color: '#23241F', size: 'm',
  W: 0, H: 0, dpr: 1,
  canvas: null, live: null, ctx: null, lctx: null, sheet: null,
  current: null,        // stroke being drawn
  gestureBefore: null,  // eraser: strokes as they were when the gesture began
  erased: false,
  raf: 0,
};

const inkBBoxCache = new WeakMap();
const inkR4 = (v) => Math.round(v * 10000) / 10000;

function inkEstimateBytes() {
  let n = 0;
  for (const s of Ink.strokes) n += s.p.length * 7 + 40;
  return n;
}

// A copy of the array (stroke objects are never mutated once committed),
// so an in-flight save can't be changed by drawing that happens meanwhile.
function inkGetData() {
  return Ink.strokes.length ? { v: 1, strokes: Ink.strokes.slice() } : null;
}

function inkLoad(data) {
  const ok = (s) => s && (s.t === 'p' || s.t === 'h') && /^#[0-9a-f]{6}$/i.test(s.c)
    && typeof s.w === 'number' && s.w > 0 && s.w < 1
    && Array.isArray(s.p) && s.p.length >= 2 && s.p.length % 2 === 0 && s.p.every(Number.isFinite);
  Ink.strokes = data && Array.isArray(data.strokes) ? data.strokes.filter(ok) : [];
  Ink.undoStack = [];
  Ink.redoStack = [];
  Ink.current = null;
  if (Ink.raf) { cancelAnimationFrame(Ink.raf); Ink.raf = 0; }
  if (Ink.live) { const lctx = Ink.live.getContext('2d'); if (lctx) lctx.clearRect(0, 0, Ink.live.width, Ink.live.height); }
  inkRender();
  inkUpdateButtons();
}

function inkResize() {
  const { sheet, canvas, live } = Ink;
  if (!sheet) return;
  const W = sheet.clientWidth, H = sheet.clientHeight;
  if (!W || !H) return;
  let dpr = Math.min(window.devicePixelRatio || 1, 3);
  if (W * H * dpr * dpr > INK_MAX_CANVAS_PIXELS) dpr = Math.sqrt(INK_MAX_CANVAS_PIXELS / (W * H));
  if (W === Ink.W && H === Ink.H && dpr === Ink.dpr) return;
  Ink.W = W; Ink.H = H; Ink.dpr = dpr;
  for (const c of [canvas, live]) {
    c.width = Math.round(W * dpr);
    c.height = Math.round(H * dpr);
  }
  inkRender();
}

function inkPaint(ctx, s) {
  const W = Ink.W, p = s.p, n = p.length / 2;
  ctx.save();
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  ctx.strokeStyle = s.c;
  ctx.fillStyle = s.c;
  ctx.lineWidth = s.w * W;
  ctx.globalAlpha = s.t === 'h' ? INK_HIGHLIGHT_ALPHA : 1;
  ctx.beginPath();
  if (n === 1) {
    ctx.arc(p[0] * W, p[1] * W, ctx.lineWidth / 2, 0, Math.PI * 2);
    ctx.fill();
  } else {
    ctx.moveTo(p[0] * W, p[1] * W);
    // Quadratic curves through the midpoints smooth out pointer jitter.
    for (let i = 1; i < n - 1; i++) {
      ctx.quadraticCurveTo(
        p[2 * i] * W, p[2 * i + 1] * W,
        (p[2 * i] + p[2 * i + 2]) / 2 * W, (p[2 * i + 1] + p[2 * i + 3]) / 2 * W
      );
    }
    ctx.lineTo(p[2 * (n - 1)] * W, p[2 * (n - 1) + 1] * W);
    ctx.stroke();
  }
  ctx.restore();
}

function inkRender() {
  if (!Ink.ctx || !Ink.W) return;
  const { ctx, canvas, dpr } = Ink;
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  for (const s of Ink.strokes) inkPaint(ctx, s);
}

function inkDrawLive() {
  Ink.raf = 0;
  if (!Ink.lctx || !Ink.W) return;
  const { lctx, live, dpr } = Ink;
  lctx.setTransform(1, 0, 0, 1, 0, 0);
  lctx.clearRect(0, 0, live.width, live.height);
  if (!Ink.current) return;
  lctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  inkPaint(lctx, Ink.current);
}

function inkChanged() {
  inkUpdateButtons();
  onEditorContentChanged();
}

function inkPushUndo(before) {
  Ink.undoStack.push(before);
  if (Ink.undoStack.length > INK_MAX_UNDO) Ink.undoStack.shift();
  Ink.redoStack = [];
}

function inkCommit(stroke) {
  inkPushUndo(Ink.strokes.slice());
  Ink.strokes.push(stroke);
  const { ctx, dpr } = Ink;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  inkPaint(ctx, stroke);
  inkChanged();
}

function inkUndo() {
  if (!Ink.undoStack.length) return;
  Ink.redoStack.push(Ink.strokes);
  Ink.strokes = Ink.undoStack.pop();
  inkRender();
  inkChanged();
}

function inkRedo() {
  if (!Ink.redoStack.length) return;
  Ink.undoStack.push(Ink.strokes);
  Ink.strokes = Ink.redoStack.pop();
  inkRender();
  inkChanged();
}

function inkClear() {
  if (!Ink.strokes.length) return;
  inkPushUndo(Ink.strokes.slice());
  Ink.strokes = [];
  inkRender();
  inkChanged();
  toast('Drawing cleared — tap Undo to bring it back');
}

/* Eraser: removes whole strokes the pointer touches. */

function inkBBox(s) {
  let bb = inkBBoxCache.get(s);
  if (!bb) {
    bb = [Infinity, Infinity, -Infinity, -Infinity];
    for (let i = 0; i < s.p.length; i += 2) {
      bb[0] = Math.min(bb[0], s.p[i]);     bb[2] = Math.max(bb[2], s.p[i]);
      bb[1] = Math.min(bb[1], s.p[i + 1]); bb[3] = Math.max(bb[3], s.p[i + 1]);
    }
    inkBBoxCache.set(s, bb);
  }
  return bb;
}

function inkSegDist(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1, dy = y2 - y1;
  const len2 = dx * dx + dy * dy;
  let t = len2 ? ((px - x1) * dx + (py - y1) * dy) / len2 : 0;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function inkStrokeHit(s, pt, r) {
  const pad = r + s.w / 2;
  const bb = inkBBox(s);
  if (pt[0] < bb[0] - pad || pt[0] > bb[2] + pad || pt[1] < bb[1] - pad || pt[1] > bb[3] + pad) return false;
  const p = s.p, n = p.length / 2;
  if (n === 1) return Math.hypot(p[0] - pt[0], p[1] - pt[1]) <= pad;
  for (let i = 0; i < n - 1; i++) {
    if (inkSegDist(pt[0], pt[1], p[2 * i], p[2 * i + 1], p[2 * i + 2], p[2 * i + 3]) <= pad) return true;
  }
  return false;
}

function inkEraseAt(pt) {
  const r = INK_ERASER_PX / Ink.W;
  const keep = Ink.strokes.filter((s) => !inkStrokeHit(s, pt, r));
  if (keep.length !== Ink.strokes.length) {
    Ink.strokes = keep;
    Ink.erased = true;
    inkRender();
  }
}

/* Pointer input */

function inkPoint(e) {
  const r = Ink.live.getBoundingClientRect();
  const w = r.width || Ink.W;
  return [inkR4((e.clientX - r.left) / w), inkR4((e.clientY - r.top) / w)];
}

function inkEvents(e) {
  const list = e.getCoalescedEvents ? e.getCoalescedEvents() : [];
  return list.length ? list : [e];
}

function inkPointerDown(e) {
  if (!Ink.mode || Ink.tool === 'scroll' || !e.isPrimary) return;
  if (e.pointerType === 'mouse' && e.button !== 0) return;
  if (!Ink.W) inkResize();
  if (!Ink.W) return;
  e.preventDefault();
  try { Ink.live.setPointerCapture(e.pointerId); } catch (_) {}
  const pt = inkPoint(e);
  if (Ink.tool === 'eraser') {
    Ink.gestureBefore = Ink.strokes.slice();
    Ink.erased = false;
    inkEraseAt(pt);
    return;
  }
  const highlight = Ink.tool === 'highlighter';
  const px = INK_PEN_PX[Ink.size] * (highlight ? INK_HIGHLIGHT_FACTOR : 1);
  Ink.current = { t: highlight ? 'h' : 'p', c: Ink.color, w: inkR4(px / Ink.W), p: pt };
  if (!Ink.raf) Ink.raf = requestAnimationFrame(inkDrawLive);
}

function inkPointerMove(e) {
  if (!Ink.mode || !e.isPrimary) return;
  if (Ink.tool === 'eraser') {
    if (Ink.gestureBefore) for (const ev of inkEvents(e)) inkEraseAt(inkPoint(ev));
    return;
  }
  const cur = Ink.current;
  if (!cur) return;
  for (const ev of inkEvents(e)) {
    const pt = inkPoint(ev);
    const n = cur.p.length;
    // Skip points closer than ~1px to the last one — keeps saved data small.
    if (Math.hypot(pt[0] - cur.p[n - 2], pt[1] - cur.p[n - 1]) * Ink.W < 1) continue;
    cur.p.push(pt[0], pt[1]);
  }
  if (!Ink.raf) Ink.raf = requestAnimationFrame(inkDrawLive);
}

function inkPointerEnd(e) {
  if (!e.isPrimary) return;
  if (Ink.gestureBefore) {
    if (Ink.erased) { inkPushUndo(Ink.gestureBefore); inkChanged(); }
    Ink.gestureBefore = null;
    Ink.erased = false;
  }
  if (Ink.current) {
    const stroke = Ink.current;
    Ink.current = null;
    inkCommit(stroke);
    if (!Ink.raf) Ink.raf = requestAnimationFrame(inkDrawLive); // clears the live layer
  }
}

function inkPointerCancel(e) {
  if (!e.isPrimary) return;
  if (Ink.gestureBefore) {
    Ink.strokes = Ink.gestureBefore;
    Ink.gestureBefore = null;
    Ink.erased = false;
    inkRender();
  }
  if (Ink.current) {
    Ink.current = null;
    if (!Ink.raf) Ink.raf = requestAnimationFrame(inkDrawLive); // clears the live layer
  }
}

/* Toolbar + mode */

function inkUpdateButtons() {
  const undo = document.querySelector('[data-ink-action="undo"]');
  const redo = document.querySelector('[data-ink-action="redo"]');
  const clear = document.querySelector('[data-ink-action="clear"]');
  if (undo) undo.disabled = !Ink.undoStack.length;
  if (redo) redo.disabled = !Ink.redoStack.length;
  if (clear) clear.disabled = !Ink.strokes.length;
}

function inkSyncPressed() {
  document.querySelectorAll('[data-ink-tool]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.inkTool === Ink.tool)));
  document.querySelectorAll('[data-ink-color]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.inkColor === Ink.color)));
  document.querySelectorAll('[data-ink-size]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.inkSize === Ink.size)));
  Ink.live.classList.toggle('can-draw', Ink.tool !== 'scroll');
}

function setDrawMode(on) {
  if (!Ink.sheet) return;
  Ink.mode = on;
  Ink.sheet.classList.toggle('is-drawing', on);
  document.getElementById('draw-bar').hidden = !on;
  document.getElementById('format-bar').hidden = on;
  document.getElementById('btn-draw').setAttribute('aria-pressed', String(on));
  if (on && document.activeElement && document.activeElement.blur) document.activeElement.blur(); // drops the keyboard
  if (!on) { Ink.current = null; Ink.gestureBefore = null; }
  inkSyncPressed();
  inkUpdateButtons();
  requestAnimationFrame(inkResize);
}

function setupInk() {
  Ink.sheet = document.getElementById('editor-sheet');
  Ink.canvas = document.getElementById('ink-canvas');
  Ink.live = document.getElementById('ink-live');
  Ink.ctx = Ink.canvas.getContext('2d');
  Ink.lctx = Ink.live.getContext('2d');

  if (window.ResizeObserver) new ResizeObserver(inkResize).observe(Ink.sheet);
  window.addEventListener('resize', inkResize);

  Ink.live.addEventListener('pointerdown', inkPointerDown);
  Ink.live.addEventListener('pointermove', inkPointerMove);
  Ink.live.addEventListener('pointerup', inkPointerEnd);
  Ink.live.addEventListener('pointercancel', inkPointerCancel);

  document.getElementById('btn-draw').addEventListener('click', () => setDrawMode(!Ink.mode));

  document.querySelectorAll('[data-ink-tool]').forEach((b) => b.addEventListener('click', () => {
    Ink.tool = b.dataset.inkTool;
    // Highlighting in black is rarely what anyone wants — nudge to yellow
    // the first time the highlighter is picked while black is selected.
    if (Ink.tool === 'highlighter' && Ink.color === '#23241F') Ink.color = '#E5B417';
    inkSyncPressed();
  }));
  document.querySelectorAll('[data-ink-color]').forEach((b) => b.addEventListener('click', () => {
    Ink.color = b.dataset.inkColor;
    if (Ink.tool === 'eraser' || Ink.tool === 'scroll') Ink.tool = 'pen';
    inkSyncPressed();
  }));
  document.querySelectorAll('[data-ink-size]').forEach((b) => b.addEventListener('click', () => {
    Ink.size = b.dataset.inkSize;
    inkSyncPressed();
  }));
  document.querySelectorAll('[data-ink-action]').forEach((b) => b.addEventListener('click', () => {
    const a = b.dataset.inkAction;
    if (a === 'undo') inkUndo();
    else if (a === 'redo') inkRedo();
    else if (a === 'clear') inkClear();
  }));

  inkSyncPressed();
  inkUpdateButtons();
}

/* ---------------------------------------------------------------------
 * Draft recovery banner — surfaces a local draft that never made it to
 * the server (an abrupt close mid-typing, before the ~1s local cache even
 * had a version the last successful save doesn't already cover).
 * ------------------------------------------------------------------- */

async function checkForRecoverableDrafts() {
  const mySeq = ++draftCheckSeq;
  const banner = document.getElementById('draft-banner');
  const ids = await listLocalDraftIds();
  if (mySeq !== draftCheckSeq) return;
  if (!ids.length) {
    activeDraftBannerId = null;
    if (banner) banner.classList.add('hidden');
    return;
  }
  let id = null;
  let draft = null;
  for (const cand of ids) {
    const d = await loadLocalDraft(cand);
    if (mySeq !== draftCheckSeq) return;
    if (!d) { await clearLocalDraft(cand); continue; }
    // Never surface a draft written during this running session, or for a note
    // that is currently open, deleted, or actively saving/queued.
    if (d.sessionId && d.sessionId === CURRENT_SESSION_ID) continue;
    if (deletedNotes.has(cand)) { await clearLocalDraft(cand); continue; }
    const st = syncStateByNote.get(cand);
    if (editorShowing(cand) || (st && (st.inFlight || st.queued)) || SyncJobs.has(cand)) continue;
    // Drop stale drafts that are older than (or identical to) a completed local save.
    const cachedMeta = await getCachedMeta(cand);
    if (mySeq !== draftCheckSeq) return;
    if (cachedMeta && Number.isFinite(cachedMeta.lastLocalSaveAt) && Number.isFinite(d.savedAt) && d.savedAt <= cachedMeta.lastLocalSaveAt) {
      await clearLocalDraft(cand);
      continue;
    }
    if (cachedMeta && cachedMeta.hasContent) {
      const cachedContent = await getCachedContent(cand);
      if (mySeq !== draftCheckSeq) return;
      if (cachedContent && !cachedContent.encrypted && draftContentKey(d) === draftContentKey(cachedContent)) {
        await clearLocalDraft(cand);
        continue;
      }
    }
    id = cand;
    draft = d;
    break;
  }
  if (mySeq !== draftCheckSeq) return;
  if (!draft) {
    activeDraftBannerId = null;
    if (banner) banner.classList.add('hidden');
    return;
  }

  const cachedLockMeta = notesCache.find((m) => m.id === id) || null;
  if (cachedLockMeta && cachedLockMeta.lockType && cachedLockMeta.lockType !== 'none') {
    await clearLocalDraft(id).catch(() => {});
    activeDraftBannerId = null;
    if (banner) banner.classList.add('hidden');
    return;
  }
  activeDraftBannerId = id;
  const label = draft.title ? `"${draft.title}"` : 'a note';
  document.getElementById('draft-banner-text').textContent =
    `You have unsaved changes to ${label} from an earlier session.`;
  banner.classList.remove('hidden');

  document.getElementById('draft-banner-resume').onclick = async () => {
    openSeq++;
    activeDraftBannerId = null;
    banner.classList.add('hidden');
    const st = syncStateByNote.get(id);
    if (deletedNotes.has(id) || (st && (st.inFlight || st.queued)) || SyncJobs.has(id)) {
      toast('That note is already being saved.');
      return;
    }
    const freshDraft = await loadLocalDraft(id);
    if (!freshDraft) {
      checkForRecoverableDrafts().catch(() => {});
      return;
    }
    const cachedMeta = await getCachedMeta(id);
    if (cachedMeta && Number.isFinite(cachedMeta.lastLocalSaveAt) && Number.isFinite(freshDraft.savedAt) && freshDraft.savedAt <= cachedMeta.lastLocalSaveAt) {
      await clearLocalDraft(id);
      toast('Your newer saved version is already up to date.');
      checkForRecoverableDrafts().catch(() => {});
      return;
    }
    const meta = notesCache.find((m) => m.id === id) || null;
    if (meta && meta.lockType !== 'none') {
      // A locked note's password isn't known here, so opening the draft directly
      // left a note that could never be saved. Unlock it the normal way; once it
      // opens, the usual "Restore unsaved draft?" prompt offers these changes.
      currentUnlockCreds = null;
      openUnlockFlow(meta);
      return;
    }
    openEditorWithContent(meta, {
      title: freshDraft.title,
      body: freshDraft.body,
      html: freshDraft.html,
      images: freshDraft.images || [],
      imageIds: freshDraft.imageIds,
      drawing: freshDraft.drawing,
      audio: freshDraft.audio,
      videos: freshDraft.videos,
      _lazyManifest: freshDraft._lazyManifest,
    }, { fromDraft: true });
    Object.values(editorVideos).forEach((v) => { if (window.KSMedia && v && v.base) KSMedia.hold(v.base); });
    // If the note this draft belonged to no longer exists server-side,
    // openEditorWithContent treats it as a new note under a new id — so
    // this old entry is now orphaned and needs clearing explicitly, or
    // it would keep getting offered again on every future launch. (If the
    // note *does* still exist, openEditorWithContent reuses this exact id
    // and clears it the normal way once the restore is confirmed.)
    if (!meta) clearLocalDraft(id);
  };
  document.getElementById('draft-banner-dismiss').onclick = async () => {
    activeDraftBannerId = null;
    banner.classList.add('hidden');
    await clearLocalDraft(id);
    checkForRecoverableDrafts().catch(() => {});
  };
}

/* ---------------------------------------------------------------------
 * Init
 * ------------------------------------------------------------------- */

// The opening sequence. The notes saved on this device are drawn FIRST, before anything waits on the network or on
// the "is this device still allowed in" check (which can take seconds on a bad connection); the start-up panel
// (Boot) reports each step as it goes. A remembered block still stops everything (init), and what a master has
// switched off for this device is already known from the last visit, so the first draw respects it.
async function bootLoad() {
  Boot.begin('local');
  try {
    notesCache = await buildNotesCacheFromLocal();
    if (notesCache.length) {
      notesLoaded = true;
      renderNotes();
      renderLocked();
    } else {
      document.getElementById('grid-notes').innerHTML = skeletonHTML(6);
      document.getElementById('grid-locked').innerHTML = skeletonHTML(3);
      applyAccessUI();
    }
    Boot.done('local', notesCache.length ? plural(notesCache.length, 'note', 'notes') + ' shown from this device' : 'Nothing saved on this device yet');
  } catch (e) { Boot.fail('local', 'Could not read this device’s saved notes'); }

  Boot.begin('queue');
  try {
    await refreshOutboxCount();
    Boot.done('queue', outboxCount ? plural(outboxCount, 'edit', 'edits') + ' waiting' : 'Nothing waiting');
  } catch (e) { Boot.fail('queue', 'Could not read the waiting edits'); }
  showUnsyncedSummary().catch(() => {});   // data left waiting by an earlier session? say so straight away, with the counts

  // Who is this device, and what may it open? (devices.js) If that is already known from the last visit the rest
  // carries on at the same time; if not (first start, or first start after an update) it waits for the answer, so
  // nothing is fetched for a device that may not see it.
  Boot.begin('access');
  const knownAtStart = accessNow().known;
  const verdict = (window.KSDevices ? KSDevices.start() : Promise.resolve({ allowed: true })).then((r) => {
    const a = accessNow();
    if (!r.allowed) Boot.fail('access', 'This device is not allowed in');
    else Boot.done('access', window.KSDevices ? (a.master ? 'Master — opens everything' : (a.notes ? 'Notes' : 'No notes') + ' · ' + (a.locked ? 'locked notes' : 'no locked notes')) : 'No device checks in this build');
    return r;
  });
  if (!knownAtStart) {
    const r = await verdict;
    if (!r.allowed) { Boot.skipRest('This device is not allowed in'); return; }
  }

  await syncFromServer();
  const r = await verdict;
  if (!r.allowed) { Boot.skipRest('This device is not allowed in'); return; }
  if (!notesLoaded && !notesCache.length) {
    const offline = !navigator.onLine || !isOnline;
    const empty = emptyStateHTML(
      offline ? 'You’re offline' : 'Could not load notes',
      offline
        ? 'Your notes will appear here once you’ve connected at least once.'
        : (lastListErrorMessage || 'Check your connection and try again.')
    );
    document.getElementById('grid-notes').innerHTML = empty;
    document.getElementById('grid-locked').innerHTML = empty;
  }

  Boot.begin('drafts');
  try {
    await checkForRecoverableDrafts();
    const found = !document.getElementById('draft-banner').classList.contains('hidden');
    Boot.done('drafts', found ? 'Found unsaved changes — see the banner above' : 'None');
  } catch (e) { Boot.fail('drafts', 'Could not look for drafts'); }
  Boot.begin('tidy');
  try { await sweepVideoOrphans(); Boot.done('tidy', 'Done'); } catch (e) { Boot.fail('tidy', 'Could not tidy up'); }
}

function init() {
  // Clean up legacy Cloudflare migration keys if present (#38)
  try { localStorage.removeItem('ks_token'); localStorage.removeItem('ks_apiBase'); } catch (e) {}
  // Strip any ?_r= cache-buster left by Force refresh so the URL matches the SW offline cache
  try {
    const curUrl = new URL(location.href);
    if (curUrl.searchParams.has('_r')) {
      curUrl.searchParams.delete('_r');
      history.replaceState(null, '', curUrl.pathname + (curUrl.search || '') + (curUrl.hash || ''));
    }
  } catch (e) {}

  wireStaticEvents();
  setupKeyboardViewportFix();
  setupLightbox();
  setupRichText();
  setupMedia();
  setupInk();
  document.getElementById('version-badge').textContent = 'v' + (window.KEEPSAKE_VERSION || '1.20.10');
  if (window.KSVideo && typeof KSVideo.sweepOpfsTemps === 'function') KSVideo.sweepOpfsTemps().catch(() => {});

  // Connectivity: react the moment the browser notices, and keep retrying
  // on a timer since navigator.onLine can't see a connection that's up but
  // not actually reaching Backblaze.
  window.addEventListener('online', () => { if (window.KSDevices && KSDevices.locked()) return; setOnline(true); flushOutbox(); });
  window.addEventListener('offline', () => setOnline(false));
  setInterval(() => { if (navigator.onLine && outboxCount > flushBlockedIds.size && !(window.KSDevices && KSDevices.locked())) flushOutbox(); }, 30000);
  updateSyncStatusUI();

  // Leaving the app (switching away, closing the tab) with an edit not yet sent: for unlocked notes,
  // flush the local draft immediately before starting the background sync; locked notes skip plaintext
  // local drafts and go straight through encrypted outbox persistence in triggerAutosave().
  const editorOpen = () => editingNoteId && !document.getElementById('overlay-editor').classList.contains('hidden');
  const hasUnsavedEditorChanges = () => {
    if (!editorOpen()) return false;
    try {
      if (!noteHasContent() && !noteExistsOnServer) return false;
      return snapshotKey(captureSnapshot()) !== lastAutosavedJSON;
    } catch (e) { return false; }
  };
  let lastFlushAt = 0;
  const flushBeforeLeave = () => {
    const nowTs = Date.now();
    if (nowTs - lastFlushAt < 400) return;
    lastFlushAt = nowTs;
    if (editorOpen()) {
      if (noteHasContent() && !lockIsActive() && !isPersistedLocked(editingNoteId)) saveDraftNow(editingNoteId);
      triggerAutosave();
    }
    for (const [id, st] of syncStateByNote.entries()) {
      if (st && st.queued && (!st.queued.lock || st.queued.lock.type === 'none') && !isPersistedLocked(id)) {
        saveSnapshotAsDraft(id, st.queued);
      }
    }
    if (navigator.onLine && outboxCount > flushBlockedIds.size && !(window.KSDevices && KSDevices.locked())) {
      flushOutbox();
    }
  };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') flushBeforeLeave(); });
  window.addEventListener('pagehide', flushBeforeLeave);
  window.addEventListener('beforeunload', (e) => {
    if (SyncJobs.size > 0 || hasUnsavedEditorChanges()) {
      e.preventDefault();
      e.returnValue = '';
    }
  });

  // Android hardware / gesture Back button closes the top-most overlay instead of exiting the app.
  window.addEventListener('popstate', () => {
    if (ignorePopstateCount > 0) {
      ignorePopstateCount--;
      return;
    }
    overlayHistoryDepth = Math.max(0, overlayHistoryDepth - 1);
    if (!dialogStack.length) {
      if (window.KSPlayer && KSPlayer.isOpen()) KSPlayer.close();
      return;
    }
    const topId = dialogStack[dialogStack.length - 1];
    if (overlayIsProtected(topId)) {
      try {
        history.pushState({ ksOverlay: topId }, '');
        overlayHistoryDepth = 1;
      } catch (e) {}
      return;
    }
    if (topId === 'overlay-video') {
      if (window.KSPlayer && KSPlayer.isOpen()) KSPlayer.close();
      else hide(topId);
    } else if (topId === 'overlay-lightbox') {
      closeLightbox();
    } else if (topId === 'overlay-editor') {
      if (Ink.mode) setDrawMode(false);
      else attemptCloseEditor();
    } else {
      hide(topId);
    }
    if (dialogStack.length > 0 && overlayHistoryDepth === 0) {
      try {
        history.pushState({ ksOverlay: dialogStack[dialogStack.length - 1] }, '');
        overlayHistoryDepth = 1;
      } catch (e) {}
    }
  });

  Boot.init();
  if (window.KSDevices && KSDevices.locked()) {
    // This device was blocked or signed out by a master: devices.js shows the notice. Nothing is loaded.
    Boot.skipRest('This device is signed out');
  } else if (!Config.configured()) {
    Boot.skipRest('Backblaze is not set up yet');
    openSettings();
    toast('Add your Backblaze bucket details to get started');
  } else {
    bootLoad();
  }

  if ('serviceWorker' in navigator && !(window.KSNative && window.KSNative.isNative)) {
    navigator.serviceWorker.register('sw.js').catch(() => { /* offline shell is a nice-to-have */ });
  }
  window.isCurrentNoteLocked = () => lockIsActive();
  window.isNoteLockedById = (noteId) => {
    if (!noteId) return lockIsActive();
    if (noteId === editingNoteId && editorOpen()) return lockIsActive();
    return isPersistedLocked(noteId);
  };
  window.scheduleNoteSave = () => { if (editorOpen()) onEditorContentChanged(); };
  window.addEventListener('ks-device-locked', () => {
    try { voiceStop(); } catch (_) {}
    try { stopAutosaveTimers(); } catch (_) {}
    try { setDrawMode(false); } catch (_) {}
    try { hide('overlay-editor'); } catch (_) {}
    try {
      const b = document.getElementById('editor-body');
      const t = document.getElementById('editor-title');
      if (b) b.innerHTML = '';
      if (t) t.value = '';
    } catch (_) {}
    currentUnlockCreds = null;
    try { if (window.KSMedia && typeof KSMedia.clearSessionKeys === 'function') KSMedia.clearSessionKeys(); } catch (_) {}
  });
  if (window.KSFiles && typeof KSFiles.init === 'function') {
    KSFiles.init({
      getCurrentNoteId: () => editingNoteId,
      onCreatePlaceholder: (info) => ksCreateUploadPlaceholder(info),
      onInsertIntoNote: (rec, stats, replaceEl, targetNoteId) => {
        const nid = targetNoteId || editingNoteId;
        if (nid && nid === editingNoteId && editorShowing(nid)) {
          const body = document.getElementById('editor-body');
          const existing = body && body.querySelector(`ks-file[data-id="${CSS.escape(rec.id)}"]`);
          if (existing) {
            existing.setAttribute('data-type', rec.type || 'file');
            existing.setAttribute('data-name', rec.name || '');
            existing.setAttribute('data-size', String(rec.size || (stats && stats.bytes) || 0));
            existing.setAttribute('data-count', String((stats && stats.totalItems) || 0));
            existing.setAttribute('data-mime', rec.mime || '');
            if (replaceEl && replaceEl !== existing && replaceEl.parentNode) replaceEl.remove();
            KSFiles.hydrateInNote(body, editingNoteId);
            onEditorContentChanged();
            updateSizeMeter();
            return;
          }
          const card = document.createElement('ks-file');
          card.setAttribute('data-id', rec.id);
          card.setAttribute('data-type', rec.type || 'file');
          card.setAttribute('data-name', rec.name || '');
          card.setAttribute('data-size', String(rec.size || (stats && stats.bytes) || 0));
          card.setAttribute('data-count', String((stats && stats.totalItems) || 0));
          card.setAttribute('data-mime', rec.mime || '');
          ksInsertUnderTodaySection(card, replaceEl);
          KSFiles.hydrateInNote(body, editingNoteId);
          onEditorContentChanged();
          updateSizeMeter();
        } else if (nid) {
          ksAppendFileCardToClosedNote(nid, rec, stats);
        }
      },
      onDeleteFromNote: () => {
        onEditorContentChanged();
        updateSizeMeter();
      },
    });
  }
  setupVersionChecker();
  setupDuplicateFinder();
}

/* ---------------------------------------------------------------------
 * Duplicate photo prevention & existing-note duplicate finder
 *
 * Uses TWO signals:
 *   1. Exact SHA-256 hash of the photo bytes (catches 100% identical copies)
 *   2. 64-bit perceptual difference hash (dHash on a 9x8 grayscale grid,
 *      Hamming distance <= 4) to also catch re-compressed / near-identical
 *      copies (e.g. the same photo saved twice at 146 KB and 147 KB).
 * ------------------------------------------------------------------- */

async function sha256HexBytes(bytes) {
  if (!crypto || !crypto.subtle) return '';
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function dataUrlSha256(dataUrl) {
  try {
    const comma = String(dataUrl || '').indexOf(',');
    if (comma < 0) return '';
    const bin = atob(dataUrl.slice(comma + 1));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return await sha256HexBytes(bytes);
  } catch (e) { return ''; }
}

async function existingNotePhotoHashes(noteId) {
  const hashes = new Set();
  const ids = photoIdsInBody();
  // Fast lookup from IndexedDB plainSha metadata for lazy ks-media: photos
  const plainByName = new Map();
  if (window.KSMedia && KSMedia.store && KSMedia.store.infoForNote && noteId) {
    try {
      const infos = await KSMedia.store.infoForNote(noteId);
      for (const inf of infos) if (inf && inf.name && inf.plainSha) plainByName.set(inf.name, inf.plainSha);
    } catch (e) { /* best-effort */ }
  }
  for (const id of ids) {
    const src = editorPhotos[id];
    if (!src) continue;
    if (isLazyPhotoRef(src)) {
      const name = KSMedia.refName(src);
      const h = plainByName.get(name);
      if (h) hashes.add(h);
    } else if (/^data:image\//.test(src)) {
      const h = await dataUrlSha256(src);
      if (h) hashes.add(h);
    }
  }
  return hashes;
}

// Computes a 64-bit dHash (returned as two 32-bit unsigned ints [hi, lo]) from a Blob.
async function computeDHash(blob) {
  let bitmap;
  try { bitmap = await createImageBitmap(blob); } catch (e) { return null; }
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 9;
    canvas.height = 8;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(bitmap, 0, 0, 9, 8);
    const data = ctx.getImageData(0, 0, 9, 8).data;
    let hi = 0, lo = 0, bit = 0;
    for (let y = 0; y < 8; y++) {
      for (let x = 0; x < 8; x++) {
        const i1 = (y * 9 + x) * 4;
        const i2 = (y * 9 + x + 1) * 4;
        const g1 = data[i1] * 0.299 + data[i1 + 1] * 0.587 + data[i1 + 2] * 0.114;
        const g2 = data[i2] * 0.299 + data[i2 + 1] * 0.587 + data[i2 + 2] * 0.114;
        if (g1 > g2) {
          if (bit < 32) hi = (hi | (1 << bit)) >>> 0;
          else lo = (lo | (1 << (bit - 32))) >>> 0;
        }
        bit++;
      }
    }
    const ar = bitmap.height ? bitmap.width / bitmap.height : 1;
    const ones = popcount32(hi) + popcount32(lo);
    // Reject near-flat/blank hashes (all-0 or all-1) from visual fuzzy matching; they still match by exact SHA-256.
    const informative = ones >= 4 && ones <= 60;
    return { hi, lo, ar, informative };
  } finally {
    if (bitmap.close) bitmap.close();
  }
}

function popcount32(x) {
  x = x - ((x >>> 1) & 0x55555555);
  x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
  return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

function dHashDistance(a, b) {
  if (!a || !b || !a.informative || !b.informative) return 64;
  if (Math.abs(a.ar - b.ar) > 0.08) return 64;
  return popcount32((a.hi ^ b.hi) >>> 0) + popcount32((a.lo ^ b.lo) >>> 0);
}

let dupesScanToken = 0;
const dupesBlobUrls = [];
function clearDupesBlobUrls() {
  while (dupesBlobUrls.length) {
    try { URL.revokeObjectURL(dupesBlobUrls.pop()); } catch (_) {}
  }
}
let dupesScanNoteId = null;
let dupesSelectedIds = new Set();

function closeDuplicateFinder() {
  dupesScanToken++;
  hide('overlay-dupes');
}

function updateDupesRemoveButton() {
  const btn = document.getElementById('btn-dupes-remove');
  if (!btn) return;
  const n = dupesSelectedIds.size;
  if (n > 0) {
    let bytes = 0;
    for (const id of dupesSelectedIds) bytes += estimateImageBytes(editorPhotos[id]);
    btn.hidden = false;
    btn.disabled = false;
    btn.textContent = `Remove ${n} ${n === 1 ? 'photo' : 'photos'} (${formatBytes(bytes)})`;
  } else {
    btn.hidden = true;
  }
}

async function openDuplicateFinder() {
  const noteId = editingNoteId;
  const ids = photoIdsInBody();
  if (ids.length < 2) { toast('Need at least 2 photos to check for duplicates'); return; }

  hide('overlay-size');
  clearDupesBlobUrls();
  const myToken = ++dupesScanToken;
  dupesScanNoteId = noteId;
  dupesSelectedIds = new Set();

  const prog = document.getElementById('dupes-prog');
  const progLabel = document.getElementById('dupes-prog-label');
  const fill = document.getElementById('dupes-fill');
  const track = document.getElementById('dupes-track');
  const summary = document.getElementById('dupes-summary');
  const groupsEl = document.getElementById('dupes-groups');
  const removeBtn = document.getElementById('btn-dupes-remove');

  prog.hidden = false;
  fill.style.transform = 'scaleX(0)';
  track.setAttribute('aria-valuenow', '0');
  progLabel.textContent = `Scanning 0 of ${ids.length} photos\u2026`;
  summary.textContent = 'Checking for exact and visually identical duplicate photos in this note.';
  groupsEl.textContent = '';
  removeBtn.hidden = true;
  show('overlay-dupes');

  const records = [];
  for (let i = 0; i < ids.length; i++) {
    if (myToken !== dupesScanToken || editingNoteId !== noteId) return;
    const id = ids[i];
    const src = editorPhotos[id];
    const pct = Math.round(((i + 1) / ids.length) * 100);
    progLabel.textContent = `Scanning photo ${i + 1} of ${ids.length}\u2026 (${pct}%)`;
    fill.style.transform = `scaleX(${((i + 1) / ids.length).toFixed(3)})`;
    track.setAttribute('aria-valuenow', String(pct));

    try {
      let blob = null;
      let thumbUrl = thumbUrls.get(mediaSig(src)) || '';
      if (isLazyPhotoRef(src)) {
        const resolved = await resolveLazyBlob(src, noteId);
        blob = resolved.blob;
        if (!thumbUrl && blob) {
          thumbUrl = URL.createObjectURL(blob);
          dupesBlobUrls.push(thumbUrl);
        }
      } else {
        blob = await (await fetch(src)).blob();
        if (!thumbUrl) thumbUrl = src;
      }
      const ab = await blob.arrayBuffer();
      const sha = await sha256HexBytes(new Uint8Array(ab));
      const dhash = await computeDHash(blob);
      records.push({ id, index: i + 1, size: blob.size || estimateImageBytes(src), sha, dhash, thumbUrl, ref: isLazyPhotoRef(src) ? src : '' });
    } catch (e) { /* skip unreadable/offline photo */ }
  }

  if (myToken !== dupesScanToken || editingNoteId !== noteId) return;
  prog.hidden = true;

  // Union-Find grouping: exact match (same ref or same SHA-256) OR visual match (dHash Hamming distance <= 4)
  const parent = records.map((_, i) => i);
  const groupKind = new Map(); // root -> 'exact' | 'visual'
  const find = (x) => { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; };
  const unite = (a, b, kind) => {
    const ra = find(a), rb = find(b);
    if (ra === rb) {
      if (kind === 'visual' && groupKind.get(ra) !== 'exact') groupKind.set(ra, 'visual');
      return;
    }
    parent[rb] = ra;
    const ka = groupKind.get(ra), kb = groupKind.get(rb);
    groupKind.set(ra, (ka === 'visual' || kb === 'visual' || kind === 'visual') ? 'visual' : 'exact');
  };

  const bySha = new Map();
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    if (r.sha) {
      if (bySha.has(r.sha)) unite(bySha.get(r.sha), i, 'exact');
      else bySha.set(r.sha, i);
    }
    for (let j = 0; j < i; j++) {
      if (find(i) === find(j)) continue;
      if (r.ref && r.ref === records[j].ref) { unite(j, i, 'exact'); continue; }
      if (dHashDistance(r.dhash, records[j].dhash) <= 4) unite(j, i, 'visual');
    }
  }

  const buckets = new Map();
  for (let i = 0; i < records.length; i++) {
    const root = find(i);
    if (!buckets.has(root)) buckets.set(root, []);
    buckets.get(root).push(records[i]);
  }

  const dupeGroups = [];
  for (const [root, items] of buckets.entries()) {
    if (items.length > 1) dupeGroups.push({ kind: groupKind.get(root) || 'exact', items });
  }

  if (!dupeGroups.length) {
    summary.textContent = `Checked all ${records.length} photos — no duplicates found.`;
    updateDupesRemoveButton();
    return;
  }

  let totalExtra = 0;
  let totalFreed = 0;
  groupsEl.textContent = '';

  dupeGroups.forEach((g, gi) => {
    // Keep the largest (highest quality) copy by default; pre-select the extra copies for removal.
    let keepIdx = 0;
    for (let k = 1; k < g.items.length; k++) {
      if (g.items[k].size > g.items[keepIdx].size) keepIdx = k;
    }

    const card = document.createElement('div');
    card.className = 'dupes-group';
    const head = document.createElement('div');
    head.className = 'dupes-group-head';
    const title = document.createElement('span');
    title.className = 'dupes-group-title';
    title.textContent = `Group ${gi + 1} · ${g.items.length} copies`;
    const badge = document.createElement('span');
    badge.className = 'dupes-badge';
    badge.dataset.kind = g.kind;
    badge.textContent = g.kind === 'exact' ? 'Exact duplicate' : 'Visual match';
    head.append(title, badge);
    card.appendChild(head);

    const grid = document.createElement('div');
    grid.className = 'dupes-items';

    g.items.forEach((item, idx) => {
      const checked = idx !== keepIdx;
      if (checked) { dupesSelectedIds.add(item.id); totalExtra++; totalFreed += item.size; }

      const label = document.createElement('label');
      label.className = 'dupes-item' + (checked ? ' is-selected' : '');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = checked;
      cb.setAttribute('aria-label', `Remove photo #${item.index} (${formatBytes(item.size)})`);

      const img = document.createElement('img');
      img.alt = `Photo #${item.index}`;
      img.src = item.thumbUrl;

      const meta = document.createElement('div');
      meta.className = 'dupes-item-meta';
      const pos = document.createElement('span');
      pos.textContent = `#${item.index} · ${formatBytes(item.size)}`;
      const tag = document.createElement('span');
      tag.className = 'dupes-item-tag';
      tag.textContent = checked ? 'Remove' : 'Keep';
      meta.append(pos, tag);

      cb.addEventListener('change', () => {
        if (cb.checked) dupesSelectedIds.add(item.id);
        else dupesSelectedIds.delete(item.id);
        label.classList.toggle('is-selected', cb.checked);
        tag.textContent = cb.checked ? 'Remove' : 'Keep';
        updateDupesRemoveButton();
      });

      label.append(cb, img, meta);
      grid.appendChild(label);
    });

    card.appendChild(grid);
    groupsEl.appendChild(card);
  });

  summary.textContent = `Found ${totalExtra} duplicate ${totalExtra === 1 ? 'photo' : 'photos'} across ${dupeGroups.length} ${dupeGroups.length === 1 ? 'group' : 'groups'} (${formatBytes(totalFreed)} can be freed). Review and tap Remove below.`;
  updateDupesRemoveButton();
}

function setupDuplicateFinder() {
  const tbBtn = document.getElementById('btn-find-dupes');
  const szBtn = document.getElementById('btn-size-find-dupes');
  const closeBtn = document.getElementById('btn-dupes-close');
  const cancelBtn = document.getElementById('btn-dupes-cancel');
  const removeBtn = document.getElementById('btn-dupes-remove');

  if (tbBtn) tbBtn.addEventListener('click', openDuplicateFinder);
  if (szBtn) szBtn.addEventListener('click', openDuplicateFinder);
  if (closeBtn) closeBtn.addEventListener('click', closeDuplicateFinder);
  if (cancelBtn) cancelBtn.addEventListener('click', closeDuplicateFinder);
  if (removeBtn) {
    removeBtn.addEventListener('click', () => {
      const toRemove = Array.from(dupesSelectedIds);
      if (!toRemove.length) return;
      openConfirm(
        `Remove ${toRemove.length} duplicate ${toRemove.length === 1 ? 'photo' : 'photos'}?`,
        'The kept copies stay in your note. This can\u2019t be undone once the note is saved.',
        () => {
          for (const id of toRemove) removePhoto(id);
          closeDuplicateFinder();
          toast(`Removed ${toRemove.length} duplicate ${toRemove.length === 1 ? 'photo' : 'photos'}`);
        },
        'Remove duplicates'
      );
    });
  }
}

/* ---------------------------------------------------------------------
 * Automatic version checker — polls version.js every few minutes while
 * online and shows a non-intrusive popup when a newer version is live.
 * ------------------------------------------------------------------- */

const VERSION_CHECK_INTERVAL_MS = 3 * 60 * 1000; // every 3 minutes
const VERSION_CHECK_INITIAL_MS = 15 * 1000;      // 15s after startup
let lastVersionCheckAt = 0;
let dismissedUpdateVersion = '';
let detectedUpdateVersion = '';

function compareSemver(a, b) {
  const pa = String(a || '').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da !== db) return da > db ? 1 : -1;
  }
  return 0;
}

function showUpdatePopup(nextVersion) {
  if (!nextVersion || nextVersion === dismissedUpdateVersion) return;
  detectedUpdateVersion = nextVersion;
  const pop = document.getElementById('update-popup');
  const ver = document.getElementById('update-popup-ver');
  const msg = document.getElementById('update-popup-msg');
  if (!pop || !ver || !msg) return;
  const cur = window.KEEPSAKE_VERSION || '';
  ver.textContent = cur ? `v${cur} \u2192 v${nextVersion}` : `v${nextVersion}`;
  msg.textContent = SyncJobs.size > 0
    ? 'A newer version of Keepsake is ready. Your upload progress is saved — refresh now or once the upload finishes.'
    : 'A newer version of Keepsake is ready. Refresh to switch to the latest version.';
  pop.classList.toggle('is-in-modal', dialogStack.length > 0);
  pop.classList.remove('hidden');
}

async function checkForAppUpdate(force) {
  if (!navigator.onLine) return null;
  if (!force && document.visibilityState === 'hidden') return null;
  const now = Date.now();
  if (!force && now - lastVersionCheckAt < 90 * 1000) return null;
  lastVersionCheckAt = now;
  try {
    const res = await fetch('./version.js?_vcheck=' + now, { cache: 'no-store' });
    if (!res.ok) return null;
    const text = await res.text();
    const m = /KEEPSAKE_VERSION\s*=\s*["']([^"']+)["']/.exec(text);
    if (!m || !m[1]) return null;
    const remoteVer = m[1].trim();
    const localVer = String(window.KEEPSAKE_VERSION || '').trim();
    const bm = /KEEPSAKE_BUILD\s*=\s*["']([^"']+)["']/.exec(text);
    const remoteBuild = bm && bm[1] ? bm[1].trim() : '';
    const localBuild = String(window.KEEPSAKE_BUILD || '').trim();
    const newerSemver = localVer && compareSemver(remoteVer, localVer) > 0;
    const parseBuildRank = (b) => {
      if (/^\d+$/.test(b)) return Number(b);
      const t = Date.parse(b.replace(' ', 'T') + (/[zZ]|[+-]\d\d:?\d\d$/.test(b) ? '' : 'Z'));
      return Number.isFinite(t) ? t : null;
    };
    const rRank = remoteBuild ? parseBuildRank(remoteBuild) : null;
    const lRank = localBuild ? parseBuildRank(localBuild) : null;
    const newerBuild = !newerSemver && remoteBuild && localBuild && (
      (rRank !== null && lRank !== null) ? (rRank > lRank) : (remoteBuild > localBuild)
    );
    if (newerSemver || newerBuild) {
      if ('serviceWorker' in navigator) {
        navigator.serviceWorker.getRegistration('./').then((r) => { if (r) r.update().catch(() => {}); }).catch(() => {});
      }
      const label = newerSemver ? remoteVer : `${remoteVer} (${remoteBuild})`;
      showUpdatePopup(label);
      return label;
    }
  } catch (e) { /* offline or transient error — ignore quietly */ }
  return null;
}

async function applyAppUpdate() {
  return clearShellAndReload(document.getElementById('btn-update-now'));
}

function setupVersionChecker() {
  const laterBtn = document.getElementById('btn-update-later');
  const nowBtn = document.getElementById('btn-update-now');
  if (laterBtn) {
    laterBtn.addEventListener('click', () => {
      dismissedUpdateVersion = detectedUpdateVersion;
      const pop = document.getElementById('update-popup');
      if (pop) pop.classList.add('hidden');
    });
  }
  if (nowBtn) {
    nowBtn.addEventListener('click', () => { applyAppUpdate(); });
  }
  setTimeout(() => { checkForAppUpdate(false); }, VERSION_CHECK_INITIAL_MS);
  setInterval(() => { checkForAppUpdate(false); }, VERSION_CHECK_INTERVAL_MS);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') checkForAppUpdate(false);
  });
}

document.addEventListener('DOMContentLoaded', init);
