(function (root) {
  'use strict';

  let cfg = null;
  try {
    if (root.KSNativeBridge && typeof root.KSNativeBridge.getConfig === 'function') {
      const parsed = JSON.parse(root.KSNativeBridge.getConfig() || '{}');
      if (parsed && parsed.port && parsed.token && parsed.nativeFs) {
        cfg = parsed;
      }
    }
  } catch (e) {
    cfg = null;
  }

  const isNative = !!cfg;
  const baseUrl = isNative ? ('http://127.0.0.1:' + cfg.port) : '';
  const authHeaders = () => ({ 'X-KS-Token': cfg ? cfg.token : '' });

  async function fsPut(bucket, key, bytesOrBlob) {
    if (!isNative) throw new Error('Native FS unavailable');
    const url = baseUrl + '/fs/' + encodeURIComponent(bucket) + '/' + encodeURIComponent(key);
    const body = (bytesOrBlob instanceof Blob)
      ? bytesOrBlob
      : new Blob([bytesOrBlob], { type: 'application/octet-stream' });
    const res = await root.fetch(url, {
      method: 'PUT',
      headers: authHeaders(),
      body,
    });
    if (!res.ok) throw new Error('Native FS write failed (' + res.status + ')');
    return true;
  }

  async function fsGet(bucket, key) {
    if (!isNative) return null;
    const url = baseUrl + '/fs/' + encodeURIComponent(bucket) + '/' + encodeURIComponent(key);
    const res = await root.fetch(url, {
      method: 'GET',
      headers: authHeaders(),
    });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error('Native FS read failed (' + res.status + ')');
    return await res.blob();
  }

  async function fsDel(bucket, key) {
    if (!isNative) return;
    const url = baseUrl + '/fs/' + encodeURIComponent(bucket) + '/' + encodeURIComponent(key);
    try {
      await root.fetch(url, { method: 'DELETE', headers: authHeaders() });
    } catch (e) { /* best-effort */ }
  }

  async function fsClearBucket(bucket) {
    if (!isNative) return;
    const url = baseUrl + '/fs-bucket/' + encodeURIComponent(bucket);
    try {
      await root.fetch(url, { method: 'DELETE', headers: authHeaders() });
    } catch (e) { /* best-effort */ }
  }

  async function fsStats() {
    if (!isNative) return null;
    try {
      const res = await root.fetch(baseUrl + '/fs-stats', {
        method: 'GET',
        headers: authHeaders(),
      });
      if (!res.ok) return null;
      return await res.json();
    } catch (e) {
      return null;
    }
  }

  async function b2Fetch(url, init) {
    if (!isNative) return root.fetch(url, init);
    const opts = init || {};
    const method = (opts.method || 'GET').toUpperCase();
    const headers = {
      'X-KS-Token': cfg.token,
      'X-KS-Target-Url': String(url),
      'X-KS-Target-Method': method,
    };
    if (opts.headers) {
      if (typeof Headers !== 'undefined' && opts.headers instanceof Headers) {
        opts.headers.forEach((v, k) => { headers['X-KS-Fwd-' + k] = v; });
      } else {
        for (const [k, v] of Object.entries(opts.headers)) {
          if (v !== undefined && v !== null) headers['X-KS-Fwd-' + k] = String(v);
        }
      }
    }
    const fetchInit = {
      method: 'POST',
      headers,
      cache: 'no-store',
    };
    if (opts.signal) fetchInit.signal = opts.signal;
    if (opts.body !== undefined && opts.body !== null) {
      fetchInit.body = opts.body;
    }
    const res = await root.fetch(baseUrl + '/b2-proxy', fetchInit);
    if (res.status === 502 && res.headers.get('X-KS-Error')) {
      throw new Error(res.headers.get('X-KS-Error'));
    }
    return res;
  }

  let pendingFolderResolve = null;

  root.__ksOnFolderPicked = function (jsonStr) {
    const resolve = pendingFolderResolve;
    pendingFolderResolve = null;
    if (!resolve) return;
    if (!jsonStr) {
      resolve(null);
      return;
    }
    try {
      const list = JSON.parse(jsonStr);
      if (!Array.isArray(list)) { resolve([]); return; }
      const fileEntries = list.map((item) => {
        let cachedBlob = null;
        const loadBlob = async () => {
          if (cachedBlob) return cachedBlob;
          const res = await root.fetch(baseUrl + '/picked/' + encodeURIComponent(item.id), {
            method: 'GET',
            headers: authHeaders(),
          });
          if (!res.ok) throw new Error('Could not read picked file: ' + item.name);
          cachedBlob = await res.blob();
          return cachedBlob;
        };
        return {
          name: item.name,
          webkitRelativePath: item.relativePath || item.name,
          size: item.size || 0,
          type: item.type || 'application/octet-stream',
          _isNativePicked: true,
          async slice(start, end) {
            const b = await loadBlob();
            return b.slice(start, end);
          },
          async arrayBuffer() {
            const b = await loadBlob();
            return b.arrayBuffer();
          },
          loadBlob,
        };
      });
      resolve(fileEntries);
    } catch (e) {
      resolve([]);
    }
  };

  function pickFolder() {
    if (!isNative || !root.KSNativeBridge || typeof root.KSNativeBridge.pickFolder !== 'function') {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      pendingFolderResolve = resolve;
      try {
        root.KSNativeBridge.pickFolder();
      } catch (e) {
        pendingFolderResolve = null;
        resolve(null);
      }
    });
  }

  root.KSNative = {
    isNative,
    version: cfg ? cfg.version : null,
    versionCode: cfg ? cfg.versionCode : 0,
    fsPut,
    fsGet,
    fsDel,
    fsClearBucket,
    fsStats,
    b2Fetch,
    pickFolder,
  };
})(typeof window !== 'undefined' ? window : self);
