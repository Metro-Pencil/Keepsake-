/* Keepsake — amr.js
 * Client-side AMR-WB (.awb) and AMR-NB (.amr) audio support — including
 * AMR-WB / AMR-NB tracks wrapped inside .3gp / .m4a (ISO-BMFF) containers.
 *
 * - Duration probing is 100% pure JS (RFC 4867 / 3GPP TS 26.201 & TS 26.101),
 *   runs in <1 ms, and works completely offline.
 * - Audio decoding uses opencore-amr compiled to WebAssembly (@audio/amr-decode),
 *   loaded on demand and cached by the service worker for offline playback.
 */
(function (root) {
  'use strict';

  const AMR_WB_MAGIC = [0x23, 0x21, 0x41, 0x4d, 0x52, 0x2d, 0x57, 0x42, 0x0a]; // #!AMR-WB\n
  const AMR_NB_MAGIC = [0x23, 0x21, 0x41, 0x4d, 0x52, 0x0a];                   // #!AMR\n

  // Total frame size in bytes INCLUDING the 1-byte TOC header (20 ms per frame).
  // 3GPP TS 26.201 (AMR-WB) & 3GPP TS 26.101 (AMR-NB), RFC 4867.
  const WB_FRAME_SIZES = [18, 24, 33, 37, 41, 47, 51, 59, 61, 6, 0, 0, 0, 0, 1, 1];
  const NB_FRAME_SIZES = [13, 14, 16, 18, 20, 21, 27, 32, 6, 6, 6, 6, 0, 0, 0, 1];

  const DECODER_URLS = [
    'https://cdn.jsdelivr.net/npm/@audio/amr-decode@1.0.0/+esm',
    'https://esm.sh/@audio/amr-decode@1.0.0',
  ];

  let decoderPromise = null;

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

  // Extracts raw AMR-WB (sawb) or AMR-NB (samr) frames from a .3gp / .m4a ISO-BMFF file
  // and prepends the standard #!AMR-WB\n or #!AMR\n file header.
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
                  // FullBox: 4 bytes version/flags, 4 bytes entry_count, then sample entry boxes
                  iterBoxes(bytes, s6 + 8, e6, (codec) => {
                    if (codec === 'sawb') { kind = 'wb'; return false; }
                    if (codec === 'samr') { kind = 'nb'; return false; }
                  });
                } else if (t6 === 'stsz' && s6 + 12 <= e6) {
                  const defaultSize = readU32(bytes, s6 + 4);
                  const count = readU32(bytes, s6 + 8);
                  sampleSizes = new Uint32Array(count);
                  if (defaultSize > 0) {
                    sampleSizes.fill(defaultSize);
                  } else {
                    const maxCount = Math.min(count, Math.floor((e6 - (s6 + 12)) / 4));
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
        for (let i = 0; i < sampleSizes.length; i++) totalPayload += sampleSizes[i];
        const magic = kind === 'wb' ? AMR_WB_MAGIC : AMR_NB_MAGIC;
        const out = new Uint8Array(magic.length + totalPayload);
        out.set(magic, 0);

        let writePos = magic.length;
        let sampleIdx = 0;
        let stscIdx = 0;
        for (let chunkIdx = 0; chunkIdx < chunkOffsets.length && sampleIdx < sampleSizes.length; chunkIdx++) {
          const chunkNum = chunkIdx + 1;
          while (stscIdx + 1 < stscEntries.length && stscEntries[stscIdx + 1].firstChunk <= chunkNum) {
            stscIdx++;
          }
          const spc = stscEntries[stscIdx] ? stscEntries[stscIdx].samplesPerChunk : 0;
          let readPos = chunkOffsets[chunkIdx];
          for (let s = 0; s < spc && sampleIdx < sampleSizes.length; s++, sampleIdx++) {
            const sz = sampleSizes[sampleIdx];
            if (readPos + sz > bytes.length || writePos + sz > out.length) break;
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
    if (!clip || typeof clip.data !== 'string') return false;
    const m = /^data:([^;,]+)/i.exec(clip.data);
    const mime = m ? m[1].toLowerCase() : '';
    if (mime === 'audio/amr-wb' || mime === 'audio/amr' || mime === 'audio/3gpp' || mime === 'audio/3gpp2') return true;
    if (/\.(awb|amr|3gp|3gpp)$/i.test(clip.name || '')) return true;
    // Peek at the first 12 bytes of base64 payload for #!AMR-WB\n or #!AMR\n even if MIME was normalized to audio/mpeg.
    const comma = clip.data.indexOf(',');
    if (comma > 0) {
      try {
        const prefix = atob(clip.data.slice(comma + 1, comma + 17));
        if (prefix.startsWith('#!AMR-WB\n') || prefix.startsWith('#!AMR\n')) return true;
      } catch (e) { /* ignore */ }
    }
    return false;
  }

  // Computes exact duration in seconds from AMR-WB or AMR-NB frame headers (20 ms / frame).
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

  function loadDecoder() {
    if (decoderPromise) return decoderPromise;
    decoderPromise = (async () => {
      let lastErr = null;
      for (const url of DECODER_URLS) {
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
      decoderPromise = null;
      const err = new Error('AMR decoder unavailable offline');
      err.decoderLoadFailed = true;
      err.cause = lastErr;
      throw err;
    })();
    return decoderPromise;
  }

  async function decodeToAudioBuffer(input, audioCtx) {
    const norm = normalizeAmr(input);
    if (!norm) throw new Error('Not an AMR/AWB audio file');
    if (!audioCtx) throw new Error('AudioContext unavailable');
    const decode = await loadDecoder();
    const decoded = await decode(norm.bytes);
    if (!decoded || !decoded.channelData) throw new Error('AMR decode returned empty audio');
    const samples = Array.isArray(decoded.channelData) ? decoded.channelData[0] : decoded.channelData;
    if (!samples || !samples.length) throw new Error('AMR decode produced no samples');
    const sampleRate = decoded.sampleRate || (norm.kind === 'wb' ? 16000 : 8000);
    const buf = audioCtx.createBuffer(1, samples.length, sampleRate);
    if (typeof buf.copyToChannel === 'function') buf.copyToChannel(samples, 0);
    else buf.getChannelData(0).set(samples);
    return buf;
  }

  root.KSAmr = {
    isAmrBytes,
    isAmrClip,
    normalizeAmr,
    probeDuration,
    decodeToAudioBuffer,
    preload: () => loadDecoder().catch(() => {}),
  };
})(typeof window !== 'undefined' ? window : globalThis);
