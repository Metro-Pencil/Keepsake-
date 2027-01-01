// Bump this string on any deploy that changes index.html, app.js, or any
// other shell file. It's the only way the browser notices sw.js itself
// changed and re-fetches the shell — otherwise installed PWAs can get
// stuck on an old cached version forever. See the "Force refresh" button
// in Settings for a manual way out of that if a deploy forgets to.
try { importScripts('./version.js'); } catch (e) {}
const CACHE_PREFIX = 'keepsake-shell-';
const SW_BUILD_TAG = 'v71-20270102005500';
const CACHE_NAME = CACHE_PREFIX + (self.KEEPSAKE_VERSION ? self.KEEPSAKE_VERSION + '-' : '') + SW_BUILD_TAG;
const DECODER_CACHE_PREFIX = 'keepsake-audio-codecs-';
const DECODER_CACHE = DECODER_CACHE_PREFIX + 'v2';
const DECODER_CACHE_MAX_ENTRIES = 20;
const ALLOWED_CDN_PREFIXES = [
  'https://cdn.jsdelivr.net/npm/@audio/amr-decode@1.0.0',
  'https://cdn.jsdelivr.net/npm/@breezystack/lamejs@1.2.7',
  'https://esm.sh/@audio/amr-decode@1.0.0',
  'https://esm.sh/@breezystack/lamejs@1.2.7',
];

const CRITICAL_FILES = [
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
];
const OPTIONAL_FILES = [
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

function isAllowedDecoderUrl(href) {
  return ALLOWED_CDN_PREFIXES.some((prefix) => href.startsWith(prefix));
}

async function trimCache(cache, maxEntries) {
  try {
    const keys = await cache.keys();
    if (keys.length > maxEntries) {
      await Promise.all(keys.slice(0, keys.length - maxEntries).map((k) => cache.delete(k)));
    }
  } catch {}
}

// Virtual progressive Range streaming for encrypted/chunked videos (WhatsApp-style playback).
const STREAM_MAP = new Map();
const STREAM_WINDOW = 2 * 1024 * 1024; // 2 MB per HTTP 206 slice
let streamReqSeq = 1;

function pruneStaleStreams() {
  const cutoff = Date.now() - 6 * 60 * 60 * 1000;
  for (const [id, st] of STREAM_MAP.entries()) {
    if (st.createdAt < cutoff) {
      try { st.port.close(); } catch {}
      STREAM_MAP.delete(id);
    }
  }
}

function requestStreamRange(st, start, end, signal) {
  return new Promise((resolve, reject) => {
    const reqId = streamReqSeq++;
    const onAbort = () => {
      if (st.pending.delete(reqId)) {
        try { st.port.postMessage({ type: 'abort', reqId }); } catch {}
        reject(new DOMException('Aborted', 'AbortError'));
      }
    };
    if (signal && signal.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    st.pending.set(reqId, {
      resolve: (buf) => {
        if (signal) signal.removeEventListener('abort', onAbort);
        resolve(buf);
      },
      reject: (err) => {
        if (signal) signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    });
    try {
      st.port.postMessage({ type: 'range', reqId, start, end });
    } catch (e) {
      st.pending.delete(reqId);
      if (signal) signal.removeEventListener('abort', onAbort);
      reject(e);
    }
  });
}

async function handleStreamFetch(event, streamId) {
  const st = STREAM_MAP.get(streamId);
  if (!st || !(st.size > 0)) {
    return new Response('Stream not found', { status: 404 });
  }
  const total = st.size;
  if (event.request.method === 'HEAD') {
    return new Response(null, {
      status: 200,
      headers: {
        'Content-Type': st.mime,
        'Content-Length': String(total),
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'no-store',
      },
    });
  }
  const rangeHdr = event.request.headers.get('Range');
  if (rangeHdr) {
    const m = /^bytes=(\d*)-(\d*)$/i.exec(rangeHdr.trim());
    if (!m) {
      return new Response('Invalid Range', {
        status: 416,
        headers: { 'Content-Range': 'bytes */' + total },
      });
    }
    let start, end;
    if (m[1] === '' && m[2] !== '') {
      const suffix = parseInt(m[2], 10);
      start = Math.max(0, total - suffix);
      end = total - 1;
    } else {
      start = parseInt(m[1], 10);
      end = m[2] !== '' ? parseInt(m[2], 10) : (total - 1);
    }
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start >= total || start > end) {
      return new Response('Range Not Satisfiable', {
        status: 416,
        headers: { 'Content-Range': 'bytes */' + total },
      });
    }
    end = Math.min(total - 1, end, start + STREAM_WINDOW - 1);
    try {
      const buf = await requestStreamRange(st, start, end, event.request.signal);
      return new Response(buf, {
        status: 206,
        statusText: 'Partial Content',
        headers: {
          'Content-Type': st.mime,
          'Content-Range': `bytes ${start}-${end}/${total}`,
          'Content-Length': String(buf.byteLength),
          'Accept-Ranges': 'bytes',
          'Cache-Control': 'no-store',
        },
      });
    } catch (e) {
      if (e && e.name === 'AbortError') return Response.error();
      return new Response('Stream read error', { status: 502 });
    }
  }
  // Full GET without Range header: stream progressively via backpressured ReadableStream
  let cursor = 0;
  const streamAc = typeof AbortController === 'function' ? new AbortController() : null;
  if (streamAc && event.request.signal) {
    if (event.request.signal.aborted) streamAc.abort();
    else event.request.signal.addEventListener('abort', () => streamAc.abort(), { once: true });
  }
  const readable = new ReadableStream({
    async pull(controller) {
      if (cursor >= total) {
        controller.close();
        return;
      }
      const start = cursor;
      const end = Math.min(total - 1, start + STREAM_WINDOW - 1);
      try {
        const buf = await requestStreamRange(st, start, end, streamAc ? streamAc.signal : event.request.signal);
        cursor = end + 1;
        controller.enqueue(new Uint8Array(buf));
        if (cursor >= total) controller.close();
      } catch (e) {
        controller.error(e);
      }
    },
    cancel() {
      if (streamAc && !streamAc.signal.aborted) streamAc.abort();
    },
  });
  return new Response(readable, {
    status: 200,
    headers: {
      'Content-Type': st.mime,
      'Content-Length': String(total),
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'no-store',
    },
  });
}

self.addEventListener('message', (event) => {
  const data = event.data;
  if (!data || typeof data !== 'object') return;
  if (data.type === 'SKIP_WAITING') {
    self.skipWaiting();
    return;
  }
  if (data.type === 'KS_STREAM_REGISTER' && data.id && event.ports && event.ports[0]) {
    pruneStaleStreams();
    const port = event.ports[0];
    const pending = new Map();
    const entry = {
      port,
      size: Number(data.size) || 0,
      mime: String(data.mime || 'video/mp4'),
      pending,
      createdAt: Date.now(),
    };
    port.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg || typeof msg !== 'object') return;
      const p = pending.get(msg.reqId);
      if (!p) return;
      pending.delete(msg.reqId);
      if (msg.error) p.reject(new Error(msg.error));
      else p.resolve(msg.buf);
    };
    STREAM_MAP.set(data.id, entry);
    try { port.postMessage({ type: 'ack' }); } catch {}
    return;
  }
  if (data.type === 'KS_STREAM_UNREGISTER' && data.id) {
    const st = STREAM_MAP.get(data.id);
    if (st) {
      STREAM_MAP.delete(data.id);
      for (const p of st.pending.values()) p.reject(new Error('Stream closed'));
      st.pending.clear();
      try { st.port.close(); } catch {}
    }
  }
});

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(async (cache) => {
      await Promise.all(CRITICAL_FILES.map(async (url) => {
        const response = await fetch(url, { cache: 'reload' });
        if (!response.ok) throw new Error('Failed to cache critical shell file: ' + url);
        await cache.put(url, response);
      }));
      await Promise.all(OPTIONAL_FILES.map((url) =>
        fetch(url, { cache: 'reload' })
          .then((response) => { if (response.ok) return cache.put(url, response); })
          .catch(() => {})
      ));
      // Only activate immediately on fresh install (no active tabs) to avoid
      // mid-session version skew; active sessions opt in via SKIP_WAITING.
      const activeClients = await self.clients.matchAll({ type: 'window' });
      if (activeClients.length === 0) {
        await self.skipWaiting();
      }
    })
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      // Only delete Keepsake's own old caches so sibling apps on the same GitHub Pages origin stay intact.
      .then((keys) => Promise.all(
        keys
          .filter((k) =>
            (k.startsWith(CACHE_PREFIX) && k !== CACHE_NAME) ||
            (k.startsWith(DECODER_CACHE_PREFIX) && k !== DECODER_CACHE)
          )
          .map((k) => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const method = event.request.method;
  const url = new URL(event.request.url);
  if (url.origin === self.location.origin && (method === 'GET' || method === 'HEAD')) {
    const streamMatch = url.pathname.match(/\/ks-stream\/([A-Za-z0-9_-]+)$/);
    if (streamMatch) {
      event.respondWith(handleStreamFetch(event, streamMatch[1]));
      return;
    }
  }
  if (method !== 'GET') return;
  // Cache allowlisted on-demand AMR-WB/AMR-NB/MP3 decoder modules so clips play offline too.
  if (isAllowedDecoderUrl(url.href)) {
    event.respondWith(
      caches.open(DECODER_CACHE).then((cache) =>
        cache.match(event.request).then((cached) => {
          if (cached) return cached;
          return fetch(event.request).then((res) => {
            if (res && res.ok) {
              cache.put(event.request, res.clone())
                .then(() => trimCache(cache, DECODER_CACHE_MAX_ENTRIES))
                .catch(() => {});
            }
            return res;
          }).catch(() => new Response('Decoder unavailable offline', { status: 503, statusText: 'Offline' }));
        })
      )
    );
    return;
  }
  if (url.origin !== self.location.origin) return;
  // Always let version-check probes hit the network directly.
  if (url.searchParams.has('_vcheck')) return;
  event.respondWith(
    caches.match(event.request, { cacheName: CACHE_NAME }).then((cached) => {
      if (cached) return cached;
      if (event.request.mode === 'navigate') {
        return caches.match(event.request, { cacheName: CACHE_NAME, ignoreSearch: true })
          .then((navMatch) => navMatch || caches.match('./index.html', { cacheName: CACHE_NAME }))
          .then((shell) => shell || fetch(event.request));
      }
      return fetch(event.request);
    })
  );
});
