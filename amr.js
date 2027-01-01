/* Keepsake — amr.js
 * Client-side AMR-WB (.awb) / AMR-NB (.amr) / .3gp support + fast MP3 conversion
 * in a dedicated Web Worker (amr-worker.js).
 *
 * - Duration probing for .awb/.amr/.3gp is pure JS (<1 ms, offline).
 * - Converts .awb/.amr/.3gp (and any non-MP3 imported audio) to standard MP3
 *   (audio/mpeg) off the main thread so clips play natively in every browser
 *   and stay permanently saved as MP3.
 */
(function (root) {
  'use strict';

  const AMR_WB_MAGIC = [0x23, 0x21, 0x41, 0x4d, 0x52, 0x2d, 0x57, 0x42, 0x0a]; // #!AMR-WB\n
  const AMR_NB_MAGIC = [0x23, 0x21, 0x41, 0x4d, 0x52, 0x0a];                   // #!AMR\n

  const WB_FRAME_SIZES = [18, 24, 33, 37, 41, 47, 51, 59, 61, 6, 0, 0, 0, 0, 1, 1];
  const NB_FRAME_SIZES = [13, 14, 16, 18, 20, 21, 27, 32, 6, 6, 6, 6, 0, 0, 0, 1];

  const VALID_MP3_RATES = [8000, 11025, 12000, 16000, 22050, 24000, 32000, 44100, 48000];

  let worker = null;
  let nextReqId = 1;
  const pending = new Map();

  function toU8(input) {
    if (!input) return null;
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    return null;
  }

  function hasMagic(bytes, magic) {
    if (!bytes || bytes.length < magic.length) return false;
    for (let i = 0; i < magic.length; i++) {
      if (bytes[i] !== magic[i]) return false;
    }
    return true;
  }

  function isRawAmrWb(bytes) { return hasMagic(bytes, AMR_WB_MAGIC); }
  function isRawAmrNb(bytes) { return hasMagic(bytes, AMR_NB_MAGIC); }

  function readU32(bytes, off) {
    return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
  }

  function readFourCC(bytes, off) {
    return String.fromCharCode(bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]);
  }

  function iterBoxes(bytes, start, end, fn) {
    let pos = start;
    while (pos + 8 <= end) {
      let size = readU32(bytes, pos);
      const type = readFourCC(bytes, pos + 4);
      let headerLen = 8;
      if (size === 1) {
        if (pos + 16 > end) break;
        const hi = readU32(bytes, pos + 8);
        const lo = readU32(bytes, pos + 12);
        size = hi * 4294967296 + lo;
        headerLen = 16;
      } else if (size === 0) {
        size = end - pos;
      }
      if (size < headerLen || pos + size > end) break;
      const stop = fn(type, pos + headerLen, pos + size);
      if (stop === false) break;
      pos += size;
    }
  }

  function extractAmrFromIsoBmff(bytes) {
    if (!bytes || bytes.length < 16 || readFourCC(bytes, 4) !== 'ftyp') return null;

    let result = null;
    iterBoxes(bytes, 0, bytes.length, (type, start, end) => {
      if (type !== 'moov') return;
      iterBoxes(bytes, start, end, (t2, s2, e2) => {
        if (t2 !== 'trak') return;
        let kind = null;
        let sampleSizes = null;
        let chunkOffsets = null;
        let stscEntries = null;

        iterBoxes(bytes, s2, e2, (t3, s3, e3) => {
          if (t3 !== 'mdia') return;
          iterBoxes(bytes, s3, e3, (t4, s4, e4) => {
            if (t4 !== 'minf') return;
            iterBoxes(bytes, s4, e4, (t5, s5, e5) => {
              if (t5 !== 'stbl') return;
              iterBoxes(bytes, s5, e5, (t6, s6, e6) => {
                if (t6 === 'stsd' && s6 + 16 <= e6) {
                  iterBoxes(bytes, s6 + 8, e6, (codec) => {
                    if (codec === 'sawb') { kind = 'wb'; return false; }
                    if (codec === 'samr') { kind = 'nb'; return false; }
                  });
                } else if (t6 === 'stsz' && s6 + 12 <= e6) {
                  const defaultSize = readU32(bytes, s6 + 4);
                  const count = readU32(bytes, s6 + 8);
                  if (defaultSize > 0) {
                    const safeCount = Math.min(count, Math.ceil(bytes.length / Math.max(1, defaultSize)), 10_000_000);
                    sampleSizes = new Uint32Array(safeCount);
                    sampleSizes.fill(defaultSize);
                  } else {
                    const maxCount = Math.min(count, Math.floor((e6 - (s6 + 12)) / 4));
                    sampleSizes = new Uint32Array(maxCount);
                    for (let i = 0; i < maxCount; i++) {
                      sampleSizes[i] = readU32(bytes, s6 + 12 + i * 4);
                    }
                  }
                } else if (t6 === 'stco' && s6 + 8 <= e6) {
                  const count = Math.min(readU32(bytes, s6 + 4), Math.floor((e6 - (s6 + 8)) / 4));
                  chunkOffsets = new Array(count);
                  for (let i = 0; i < count; i++) chunkOffsets[i] = readU32(bytes, s6 + 8 + i * 4);
                } else if (t6 === 'co64' && s6 + 8 <= e6) {
                  const count = Math.min(readU32(bytes, s6 + 4), Math.floor((e6 - (s6 + 8)) / 8));
                  chunkOffsets = new Array(count);
                  for (let i = 0; i < count; i++) {
                    const hi = readU32(bytes, s6 + 8 + i * 8);
                    const lo = readU32(bytes, s6 + 12 + i * 8);
                    chunkOffsets[i] = hi * 4294967296 + lo;
                  }
                } else if (t6 === 'stsc' && s6 + 8 <= e6) {
                  const count = Math.min(readU32(bytes, s6 + 4), Math.floor((e6 - (s6 + 8)) / 12));
                  stscEntries = new Array(count);
                  for (let i = 0; i < count; i++) {
                    const base = s6 + 8 + i * 12;
                    stscEntries[i] = {
                      firstChunk: readU32(bytes, base),
                      samplesPerChunk: readU32(bytes, base + 4),
                    };
                  }
                }
              });
            });
          });
        });

        if (!kind || !sampleSizes || !chunkOffsets || !stscEntries || !chunkOffsets.length) return;

        let totalPayload = 0;
        for (let i = 0; i < sampleSizes.length; i++) {
          totalPayload += sampleSizes[i];
          if (totalPayload > bytes.length || totalPayload > 128 * 1024 * 1024) return;
        }
        if (totalPayload <= 0) return;
        const magic = kind === 'wb' ? AMR_WB_MAGIC : AMR_NB_MAGIC;
        const out = new Uint8Array(magic.length + totalPayload);
        out.set(magic, 0);

        let writePos = magic.length;
        let sampleIdx = 0;
        let stscIdx = 0;
        let oob = false;
        for (let chunkIdx = 0; chunkIdx < chunkOffsets.length && sampleIdx < sampleSizes.length && !oob; chunkIdx++) {
          const chunkNum = chunkIdx + 1;
          while (stscIdx + 1 < stscEntries.length && stscEntries[stscIdx + 1].firstChunk <= chunkNum) {
            stscIdx++;
          }
          const stscEnt = stscEntries[stscIdx];
          if (!stscEnt || stscEnt.firstChunk > chunkNum) continue;
          const spc = stscEnt.samplesPerChunk;
          let readPos = chunkOffsets[chunkIdx];
          for (let s = 0; s < spc && sampleIdx < sampleSizes.length; s++, sampleIdx++) {
            const sz = sampleSizes[sampleIdx];
            if (readPos + sz > bytes.length || writePos + sz > out.length) { oob = true; break; }
            out.set(bytes.subarray(readPos, readPos + sz), writePos);
            readPos += sz;
            writePos += sz;
          }
        }
        result = { kind, bytes: writePos === out.length ? out : out.subarray(0, writePos) };
        return false;
      });
      if (result) return false;
    });
    return result;
  }

  function normalizeAmr(input) {
    const bytes = toU8(input);
    if (!bytes || bytes.length < 7) return null;
    if (isRawAmrWb(bytes)) return { kind: 'wb', bytes };
    if (isRawAmrNb(bytes)) return { kind: 'nb', bytes };
    return extractAmrFromIsoBmff(bytes);
  }

  function isAmrBytes(input) {
    return !!normalizeAmr(input);
  }

  function isAmrClip(clip) {
    if (!clip) return false;
    const dataStr = typeof clip.data === 'string' ? clip.data : '';
    const m = /^data:([^;,]+)/i.exec(dataStr);
    const mime = (m ? m[1] : (clip.mime || '')).toLowerCase();
    if (mime === 'audio/mpeg' || mime === 'audio/mp3') return false;
    if (mime === 'audio/amr-wb' || mime === 'audio/amr' || mime === 'audio/3gpp' || mime === 'audio/3gpp2') return true;
    if (/\.(awb|amr|3gp|3gpp)$/i.test(clip.name || '')) return true;
    if (/^ks-media:.*\.(awb|amr|3gp|3gpp)$/i.test(dataStr)) return true;
    if (/\.(awb|amr|3gp|3gpp)$/i.test(clip.mediaName || '')) return true;
    const comma = dataStr.indexOf(',');
    if (comma > 0) {
      try {
        const prefix = atob(dataStr.slice(comma + 1, comma + 17));
        if (prefix.startsWith('#!AMR-WB\n') || prefix.startsWith('#!AMR\n')) return true;
      } catch (e) { /* ignore */ }
    }
    return false;
  }

  function probeDuration(input) {
    const norm = normalizeAmr(input);
    if (!norm) return 0;
    const { kind, bytes } = norm;
    const table = kind === 'wb' ? WB_FRAME_SIZES : NB_FRAME_SIZES;
    let pos = kind === 'wb' ? AMR_WB_MAGIC.length : AMR_NB_MAGIC.length;
    let frames = 0;
    while (pos < bytes.length) {
      const ft = (bytes[pos] >> 3) & 0x0f;
      const size = table[ft];
      if (!size || pos + size > bytes.length) break;
      pos += size;
      frames++;
    }
    return frames > 0 ? frames * 0.02 : 0;
  }

  function ensureWorker() {
    if (worker) return worker;
    if (typeof root.Worker !== 'function') throw new Error('Web Workers unavailable');
    const w = new root.Worker('./amr-worker.js', { type: 'module' });
    w.onmessage = (ev) => {
      const msg = ev.data || {};
      const entry = pending.get(msg.id);
      if (!entry) return;
      if (msg.type === 'progress') {
        if (entry.onProgress) entry.onProgress(msg.pct, msg.stage || 'encoding');
        return;
      }
      if (entry.timer) clearTimeout(entry.timer);
      pending.delete(msg.id);
      if (msg.ok) {
        entry.resolve(msg);
      } else {
        const err = new Error(msg.error || 'Audio conversion failed');
        if (msg.decoderLoadFailed) err.decoderLoadFailed = true;
        entry.reject(err);
      }
    };
    const failWorker = (msg) => {
      if (worker === w) worker = null;
      try { w.terminate(); } catch {}
      const err = new Error(msg || 'Audio worker failed');
      for (const [, entry] of pending) {
        if (entry.timer) clearTimeout(entry.timer);
        entry.reject(err);
      }
      pending.clear();
    };
    w._fail = failWorker;
    w.onerror = (ev) => failWorker((ev && ev.message) || 'Audio worker failed');
    w.onmessageerror = () => failWorker('Audio worker message error');
    worker = w;
    return w;
  }

  function floatToInt16(f32) {
    const out = new Int16Array(f32.length);
    for (let i = 0; i < f32.length; i++) {
      let s = f32[i];
      if (s > 1) s = 1;
      else if (s < -1) s = -1;
      out[i] = s < 0 ? (s * 0x8000) | 0 : (s * 0x7fff) | 0;
    }
    return out;
  }

  function nearestMp3Rate(rate) {
    let best = 44100;
    let diff = Infinity;
    for (const r of VALID_MP3_RATES) {
      const d = Math.abs(r - rate);
      if (d < diff) { diff = d; best = r; }
    }
    return best;
  }

  // Converts raw AMR-WB / AMR-NB (or .3gp/.m4a wrapping sawb/samr) directly to an MP3 Blob in the worker.
  async function convertAmrToMp3(input, opts) {
    const norm = normalizeAmr(input);
    if (!norm) throw new Error('Not an AMR/AWB audio file');
    const w = ensureWorker();
    const id = nextReqId++;
    const copy = new Uint8Array(norm.bytes.byteLength);
    copy.set(norm.bytes);
    const onProgress = opts && opts.onProgress;
    const kbps = (opts && opts.kbps) || (norm.kind === 'wb' ? 32 : 24);
    const timeoutMs = (opts && opts.timeoutMs) || 120000;
    const res = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!pending.has(id)) return;
        pending.delete(id);
        reject(new Error('Audio conversion timed out'));
        if (pending.size === 0 && w._fail) w._fail('Audio conversion timed out');
      }, timeoutMs);
      pending.set(id, { resolve, reject, onProgress, timer });
      try {
        w.postMessage({ id, type: 'amr-to-mp3', kind: norm.kind, kbps, bytes: copy.buffer }, [copy.buffer]);
      } catch (e) {
        clearTimeout(timer);
        pending.delete(id);
        reject(e);
      }
    });
    return {
      blob: new Blob([res.mp3], { type: 'audio/mpeg' }),
      duration: res.duration || probeDuration(norm.bytes),
    };
  }

  // Converts any browser-decodable audio file (WAV, M4A, OGG, FLAC, WebM, AAC, etc.) OR AMR/AWB/3GP
  // into a compact, universally playable MP3 Blob.
  async function convertAnyToMp3(input, opts) {
    const bytes = toU8(input);
    if (!bytes || !bytes.length) throw new Error('Empty audio');
    if (isAmrBytes(bytes)) return convertAmrToMp3(bytes, opts);

    const AC = root.AudioContext || root.webkitAudioContext;
    if (!AC) throw new Error('AudioContext unavailable');
    const ctx = new AC();
    let audioBuf;
    try {
      const copy = bytes.slice().buffer;
      audioBuf = await ctx.decodeAudioData(copy);
    } finally {
      try { await ctx.close(); } catch (e) { /* ignore */ }
    }

    let sampleRate = audioBuf.sampleRate || 44100;
    let numChannels = Math.min(2, audioBuf.numberOfChannels || 1);
    let leftF32 = audioBuf.getChannelData(0);
    let rightF32 = numChannels === 2 ? audioBuf.getChannelData(1) : null;

    if (!VALID_MP3_RATES.includes(sampleRate)) {
      const targetRate = nearestMp3Rate(sampleRate);
      const OAC = root.OfflineAudioContext || root.webkitOfflineAudioContext;
      if (OAC) {
        const offline = new OAC(numChannels, Math.max(1, Math.ceil(audioBuf.duration * targetRate)), targetRate);
        const src = offline.createBufferSource();
        src.buffer = audioBuf;
        src.connect(offline.destination);
        src.start(0);
        const resampled = await offline.startRendering();
        sampleRate = targetRate;
        leftF32 = resampled.getChannelData(0);
        rightF32 = numChannels === 2 ? resampled.getChannelData(1) : null;
      } else {
        const ratio = sampleRate / targetRate;
        const resampleLinear = (srcArr) => {
          const outLen = Math.max(1, Math.round(srcArr.length / ratio));
          const dst = new Float32Array(outLen);
          for (let i = 0; i < outLen; i++) {
            const pos = i * ratio;
            const i0 = Math.floor(pos);
            const i1 = Math.min(srcArr.length - 1, i0 + 1);
            const frac = pos - i0;
            dst[i] = srcArr[i0] * (1 - frac) + srcArr[i1] * frac;
          }
          return dst;
        };
        leftF32 = resampleLinear(leftF32);
        if (rightF32) rightF32 = resampleLinear(rightF32);
        sampleRate = targetRate;
      }
    }

    const leftI16 = floatToInt16(leftF32);
    const rightI16 = rightF32 ? floatToInt16(rightF32) : null;
    const kbps = (opts && opts.kbps) || (sampleRate <= 16000 ? 32 : (numChannels === 1 ? 64 : 96));
    const onProgress = opts && opts.onProgress;

    const w = ensureWorker();
    const id = nextReqId++;
    const transfer = rightI16 ? [leftI16.buffer, rightI16.buffer] : [leftI16.buffer];
    const timeoutMs = (opts && opts.timeoutMs) || 120000;
    const res = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!pending.has(id)) return;
        pending.delete(id);
        reject(new Error('Audio conversion timed out'));
        if (pending.size === 0 && w._fail) w._fail('Audio conversion timed out');
      }, timeoutMs);
      pending.set(id, { resolve, reject, onProgress, timer });
      try {
        w.postMessage(
          { id, type: 'pcm-to-mp3', sampleRate, kbps, left: leftI16.buffer, right: rightI16 ? rightI16.buffer : null },
          transfer
        );
      } catch (e) {
        clearTimeout(timer);
        pending.delete(id);
        reject(e);
      }
    });
    return {
      blob: new Blob([res.mp3], { type: 'audio/mpeg' }),
      duration: res.duration || audioBuf.duration || 0,
    };
  }

  function preload() {
    try {
      const w = ensureWorker();
      const id = nextReqId++;
      return new Promise((resolve) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          resolve(false);
        }, 30000);
        pending.set(id, {
          resolve: () => { clearTimeout(timer); resolve(true); },
          reject: () => { clearTimeout(timer); resolve(false); },
          timer,
        });
        w.postMessage({ id, type: 'preload' });
      });
    } catch (e) {
      return Promise.resolve(false);
    }
  }

  root.KSAmr = {
    isAmrBytes,
    isAmrClip,
    normalizeAmr,
    probeDuration,
    convertAmrToMp3,
    convertAnyToMp3,
    preload,
  };
})(typeof window !== 'undefined' ? window : globalThis);
