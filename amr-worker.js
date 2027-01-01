/* Keepsake — amr-worker.js
 * Module Web Worker that:
 *   1. Decodes full AMR-WB (.awb) and AMR-NB (.amr) files off the main thread
 *      using @audio/amr-decode (whole-file decode so long 30+ min clips decode
 *      completely, never truncated to 10 s).
 *   2. Encodes decoded PCM (from AMR/AWB or any imported audio format) into
 *      standard MP3 (audio/mpeg) via @breezystack/lamejs so clips play natively
 *      in every browser and stay compact when saved.
 */

const AMR_DECODER_URLS = [
  'https://cdn.jsdelivr.net/npm/@audio/amr-decode@1.0.0/+esm',
  'https://esm.sh/@audio/amr-decode@1.0.0',
];

const MP3_ENCODER_URLS = [
  'https://cdn.jsdelivr.net/npm/@breezystack/lamejs@1.2.7/+esm',
  'https://esm.sh/@breezystack/lamejs@1.2.7',
];

let amrModPromise = null;
let mp3ModPromise = null;

function loadAmrMod() {
  if (amrModPromise) return amrModPromise;
  amrModPromise = (async () => {
    let lastErr = null;
    for (const url of AMR_DECODER_URLS) {
      try {
        const mod = await import(url);
        const fn = (mod && typeof mod.default === 'function' && mod.default)
          || (mod && typeof mod.decode === 'function' && mod.decode)
          || (typeof mod === 'function' ? mod : null);
        if (fn) return fn;
      } catch (e) {
        lastErr = e;
      }
    }
    amrModPromise = null;
    const err = new Error('AMR decoder unavailable offline');
    err.decoderLoadFailed = true;
    err.cause = lastErr;
    throw err;
  })();
  return amrModPromise;
}

function loadMp3EncoderClass() {
  if (mp3ModPromise) return mp3ModPromise;
  mp3ModPromise = (async () => {
    let lastErr = null;
    for (const url of MP3_ENCODER_URLS) {
      try {
        const mod = await import(url);
        const Enc = (mod && mod.Mp3Encoder)
          || (mod && mod.default && mod.default.Mp3Encoder)
          || (typeof mod === 'function' ? mod : null);
        if (Enc) return Enc;
      } catch (e) {
        lastErr = e;
      }
    }
    mp3ModPromise = null;
    const err = new Error('MP3 encoder unavailable offline');
    err.decoderLoadFailed = true;
    err.cause = lastErr;
    throw err;
  })();
  return mp3ModPromise;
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

function concatUint8(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

async function encodeInt16ToMp3(leftI16, rightI16, sampleRate, kbps, onProgress) {
  const Mp3Encoder = await loadMp3EncoderClass();
  const channels = rightI16 ? 2 : 1;
  const encoder = new Mp3Encoder(channels, sampleRate, kbps);
  const blockSize = 1152 * 16; // 18,432 samples per step
  const chunks = [];
  const total = rightI16 ? Math.min(leftI16.length, rightI16.length) : leftI16.length;
  let lastPct = -1;

  for (let i = 0; i < total; i += blockSize) {
    const end = Math.min(i + blockSize, total);
    const l = leftI16.subarray(i, end);
    const mp3buf = rightI16
      ? encoder.encodeBuffer(l, rightI16.subarray(i, end))
      : encoder.encodeBuffer(l);
    if (mp3buf && mp3buf.length > 0) {
      chunks.push(new Uint8Array(mp3buf));
    }
    if (onProgress) {
      const pct = Math.round((end / total) * 100);
      if (pct !== lastPct && (pct === 100 || pct - lastPct >= 5)) {
        lastPct = pct;
        onProgress(pct);
      }
    }
  }
  const tail = encoder.flush();
  if (tail && tail.length > 0) {
    chunks.push(new Uint8Array(tail));
  }
  return concatUint8(chunks);
}

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === 'preload') {
    try {
      await Promise.all([loadAmrMod(), loadMp3EncoderClass()]);
      self.postMessage({ id: msg.id, ok: true });
    } catch (e) {
      self.postMessage({ id: msg.id, ok: false, decoderLoadFailed: !!(e && e.decoderLoadFailed), error: String(e && e.message || e) });
    }
    return;
  }

  if (msg.type === 'amr-to-mp3') {
    try {
      const bytes = new Uint8Array(msg.bytes);
      const kind = msg.kind || 'wb';
      self.postMessage({ id: msg.id, type: 'progress', pct: 0, stage: 'decoding' });
      const decodeFn = await loadAmrMod();
      // Whole-file decode inside worker: decodes 100% of the recording with zero truncation.
      const decoded = await decodeFn(bytes);
      self.postMessage({ id: msg.id, type: 'progress', pct: 15, stage: 'encoding' });
      if (!decoded || !decoded.channelData) throw new Error('AMR decode returned empty audio');
      const f32 = Array.isArray(decoded.channelData) ? decoded.channelData[0] : decoded.channelData;
      if (!f32 || !f32.length) throw new Error('AMR decode produced no samples');
      const sampleRate = decoded.sampleRate || (kind === 'wb' ? 16000 : 8000);
      const kbps = msg.kbps || (sampleRate <= 8000 ? 24 : 32);
      const i16 = floatToInt16(f32);
      const mp3 = await encodeInt16ToMp3(i16, null, sampleRate, kbps, (pct) => {
        self.postMessage({ id: msg.id, type: 'progress', pct: 15 + Math.round(pct * 0.85), stage: 'encoding' });
      });
      self.postMessage(
        { id: msg.id, ok: true, mp3: mp3.buffer, duration: i16.length / sampleRate },
        [mp3.buffer]
      );
    } catch (e) {
      self.postMessage({
        id: msg.id,
        ok: false,
        decoderLoadFailed: !!(e && e.decoderLoadFailed),
        error: String(e && e.message || e),
      });
    }
    return;
  }

  if (msg.type === 'pcm-to-mp3') {
    try {
      const left = new Int16Array(msg.left);
      const right = msg.right ? new Int16Array(msg.right) : null;
      const sampleRate = msg.sampleRate || 44100;
      const kbps = msg.kbps || (sampleRate <= 16000 ? 32 : 96);
      const mp3 = await encodeInt16ToMp3(left, right, sampleRate, kbps, (pct) => {
        self.postMessage({ id: msg.id, type: 'progress', pct, stage: 'encoding' });
      });
      self.postMessage(
        { id: msg.id, ok: true, mp3: mp3.buffer, duration: left.length / sampleRate },
        [mp3.buffer]
      );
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
