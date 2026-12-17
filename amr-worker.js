/* Keepsake — amr-worker.js
 * Module Web Worker that decodes AMR-WB (.awb) and AMR-NB (.amr) audio
 * off the main UI thread into a standard 16-bit PCM WAV ArrayBuffer, so
 * long call recordings (30+ minutes) never freeze the app or hit Web Audio
 * memory/duration limits.
 */

const AMR_WB_MAGIC_LEN = 9; // #!AMR-WB\n
const AMR_NB_MAGIC_LEN = 6; // #!AMR\n
const WB_FRAME_SIZES = [18, 24, 33, 37, 41, 47, 51, 59, 61, 6, 0, 0, 0, 0, 1, 1];
const NB_FRAME_SIZES = [13, 14, 16, 18, 20, 21, 27, 32, 6, 6, 6, 6, 0, 0, 0, 1];

const DECODER_URLS = [
  'https://cdn.jsdelivr.net/npm/@audio/amr-decode@1.0.0/+esm',
  'https://esm.sh/@audio/amr-decode@1.0.0',
];

let modPromise = null;

function loadMod() {
  if (modPromise) return modPromise;
  modPromise = (async () => {
    let lastErr = null;
    for (const url of DECODER_URLS) {
      try {
        const mod = await import(url);
        if (mod && (typeof mod.default === 'function' || typeof mod.decode === 'function' || typeof mod.decoder === 'function')) {
          return mod;
        }
      } catch (e) {
        lastErr = e;
      }
    }
    modPromise = null;
    const err = new Error('AMR decoder unavailable offline');
    err.decoderLoadFailed = true;
    err.cause = lastErr;
    throw err;
  })();
  return modPromise;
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

function writeWavFromInt16Chunks(chunks, totalSamples, sampleRate) {
  const dataBytes = totalSamples * 2;
  const buf = new ArrayBuffer(44 + dataBytes);
  const view = new DataView(buf);
  const writeStr = (off, str) => {
    for (let i = 0; i < str.length; i++) view.setUint8(off + i, str.charCodeAt(i));
  };
  writeStr(0, 'RIFF');
  view.setUint32(4, 36 + dataBytes, true);
  writeStr(8, 'WAVE');
  writeStr(12, 'fmt ');
  view.setUint32(16, 16, true);             // PCM fmt chunk size
  view.setUint16(20, 1, true);              // PCM format
  view.setUint16(22, 1, true);              // mono
  view.setUint32(24, sampleRate, true);     // sample rate (16000 or 8000)
  view.setUint32(28, sampleRate * 2, true); // byte rate
  view.setUint16(32, 2, true);              // block align
  view.setUint16(34, 16, true);             // bits per sample
  writeStr(36, 'data');
  view.setUint32(40, dataBytes, true);

  const dst = new Int16Array(buf, 44, totalSamples);
  let offset = 0;
  for (const ch of chunks) {
    dst.set(ch, offset);
    offset += ch.length;
  }
  return buf;
}

// Splits raw AMR-WB or AMR-NB bytes into exact frame-aligned chunks (~500 frames = 10 s each)
// so streaming decode can report progress and keep peak memory low.
function splitFrameChunks(bytes, kind, framesPerChunk) {
  const headerLen = kind === 'wb' ? AMR_WB_MAGIC_LEN : AMR_NB_MAGIC_LEN;
  const table = kind === 'wb' ? WB_FRAME_SIZES : NB_FRAME_SIZES;
  const chunks = [];
  let pos = headerLen;
  let chunkStart = 0; // first chunk includes the file header
  let count = 0;
  while (pos < bytes.length) {
    const ft = (bytes[pos] >> 3) & 0x0f;
    const sz = table[ft];
    if (!sz || pos + sz > bytes.length) break;
    pos += sz;
    count++;
    if (count >= framesPerChunk) {
      chunks.push(bytes.subarray(chunkStart, pos));
      chunkStart = pos;
      count = 0;
    }
  }
  if (pos > chunkStart && (chunks.length > 0 || pos > headerLen)) {
    chunks.push(bytes.subarray(chunkStart, pos));
  }
  return chunks;
}

async function decodeToWav(bytes, kind, onProgress) {
  const mod = await loadMod();
  const defaultRate = kind === 'wb' ? 16000 : 8000;

  // Prefer streaming decoder() in 10-second chunks so peak memory stays small and progress updates smoothly.
  if (typeof mod.decoder === 'function') {
    const frameChunks = splitFrameChunks(bytes, kind, 500);
    if (frameChunks.length > 0) {
      let dec = null;
      try {
        dec = await mod.decoder();
        const pcmChunks = [];
        let totalSamples = 0;
        let sampleRate = defaultRate;
        for (let i = 0; i < frameChunks.length; i++) {
          const res = dec.decode(frameChunks[i]);
          if (res && res.sampleRate) sampleRate = res.sampleRate;
          const f32 = res && res.channelData
            ? (Array.isArray(res.channelData) ? res.channelData[0] : res.channelData)
            : null;
          if (f32 && f32.length) {
            const i16 = floatToInt16(f32);
            pcmChunks.push(i16);
            totalSamples += i16.length;
          }
          if (onProgress) onProgress((i + 1) / frameChunks.length);
        }
        if (typeof dec.flush === 'function') {
          const tail = dec.flush();
          const f32 = tail && tail.channelData
            ? (Array.isArray(tail.channelData) ? tail.channelData[0] : tail.channelData)
            : null;
          if (f32 && f32.length) {
            const i16 = floatToInt16(f32);
            pcmChunks.push(i16);
            totalSamples += i16.length;
          }
        }
        if (totalSamples > 0) {
          return {
            wav: writeWavFromInt16Chunks(pcmChunks, totalSamples, sampleRate),
            duration: totalSamples / sampleRate,
            sampleRate,
          };
        }
      } catch (e) {
        // Fall through to whole-file decode below
      } finally {
        try { if (dec && typeof dec.free === 'function') dec.free(); } catch (e) { /* ignore */ }
      }
    }
  }

  // Fallback: whole-file decode inside the worker (still completely off the main thread).
  const decodeFn = typeof mod.default === 'function' ? mod.default : mod.decode;
  const decoded = await decodeFn(bytes);
  if (!decoded || !decoded.channelData) throw new Error('AMR decode returned empty audio');
  const f32 = Array.isArray(decoded.channelData) ? decoded.channelData[0] : decoded.channelData;
  if (!f32 || !f32.length) throw new Error('AMR decode produced no samples');
  const sampleRate = decoded.sampleRate || defaultRate;
  const i16 = floatToInt16(f32);
  if (onProgress) onProgress(1);
  return {
    wav: writeWavFromInt16Chunks([i16], i16.length, sampleRate),
    duration: i16.length / sampleRate,
    sampleRate,
  };
}

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === 'preload') {
    try { await loadMod(); self.postMessage({ id: msg.id, ok: true }); }
    catch (e) { self.postMessage({ id: msg.id, ok: false, decoderLoadFailed: !!(e && e.decoderLoadFailed), error: String(e && e.message || e) }); }
    return;
  }
  if (msg.type === 'decode') {
    try {
      const bytes = new Uint8Array(msg.bytes);
      let lastPct = -1;
      const out = await decodeToWav(bytes, msg.kind || 'wb', (frac) => {
        const pct = Math.round(frac * 100);
        if (pct !== lastPct && (pct === 100 || pct - lastPct >= 10)) {
          lastPct = pct;
          self.postMessage({ id: msg.id, type: 'progress', pct });
        }
      });
      self.postMessage({ id: msg.id, ok: true, wav: out.wav, duration: out.duration }, [out.wav]);
    } catch (e) {
      self.postMessage({
        id: msg.id,
        ok: false,
        decoderLoadFailed: !!(e && e.decoderLoadFailed),
        error: String(e && e.message || e),
      });
    }
  }
};
