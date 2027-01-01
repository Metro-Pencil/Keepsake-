## v1.20.10 — 2027-01-02 (Comprehensive Security, Reliability, Media & Accessibility Hardening)

- **Critical Runtime Fixes**:
  - `app.js` (`APP-001`): Replaced undefined `lazyRefName(...)` calls in `audioMime()` and `ensureAudioClipLoaded()` with `KSMedia.refName(...)` and null-safe `editorMediaManifest` lookups, restoring lazy-loaded audio playback, MIME detection, and AMR-to-MP3 conversion.
  - `devices.js` (`DEV-001`): Computed and passed the real SHA-256 hex digest to `KSB2.putBytes(...)` when quarantining corrupted monthly device logs (preventing `XAmzContentSHA256Mismatch` signature failures).
- **Security & Concurrency Hardening**:
  - `b2.js` (`DEV-002`, `B2-002`, `B2-003`, `B2-004`): Implemented and exported `KSB2.putTextIfNoneMatch()` (`If-None-Match: *`) for atomic first-time master key claiming; added per-tab `TAB_SESSION_ID` optimistic concurrency checks so two open tabs on the same device detect conflicting saves; wired `abort` cancellation in `KSStream.createChunkStream()`; replaced multi-pass `xmlUnescape()` with a single-pass bounds-checked decoder.
  - `devices.js` (`DEV-003`, `DEV-004`, `DEV-005`, `DEV-006`): Aborted master key rotation if any device inbox fails re-signing; serialized `command()` and `setAccess()` per `targetId`; added `onblocked` handler to `keepsake-device` IndexedDB; escaped `d.id` in rendered device list rows.
  - `deploy.js` (`DEP-001`–`DEP-006`, `CSS-002`): Kept GitHub PAT in `sessionStorage` only and stopped prefilling raw PAT into DOM inputs; enforced shared ZIP path-traversal validation (`assertSafeZipPath`) across both native unzip and JSZip fallback; validated `owner/repo` slugs; restricted retired-file deletion to known Keepsake asset patterns; added `pollInFlight` guard; validated `https://github.com/` action URLs with `rel="noopener noreferrer"`; fixed worker status pill tone classes.
  - `app.js` (`APP-002`–`APP-012`): Scoped Duplicate Finder blob URLs to modal lifecycle; stopped prefilling raw Backblaze Application Key into `#settings-b2-appkey`; moved `URL.createObjectURL` inside the active-editor guard in `convertClipInPlaceToMp3`; escaped all 8 dynamic `data-id` `querySelector` interpolations with `CSS.escape`; guarded lazy refs in `audioUrlSync`; invoked superseded cancel handlers in `openConfirm`; awaited `clearLocalDraft` with stale-editor guards; wrapped `decryptNote` `JSON.parse` in `try/catch`; added `onerror` handlers to `migrateToV3` cursors; cleaned up `clipConvState` and `audioPrioritizedId` in `deleteClip`; fixed numeric/timestamp build comparison.
- **Storage, Media, Streaming & Offline Reliability**:
  - `files.js` (`FIL-001`–`FIL-008`): Unified native `fsDelete`/`fsDel` bridge calls; added cycle guards to `folderStats`, `collectSubtree`, and `collectFolderImageSections`; preserved failed remote deletes in `pendingDeletes`; resolved target note lock state in `uploadOneFile`; purged `lockedEnvelopes` in `deleteForNote`; tracked and revoked `viewerPosterUrl`; persisted `lastModified`; passed abort signal and race guards to audio viewer.
  - `media.js` (`MED-001`, `MED-003`, `MED-004`): Awaited in-flight verification batches and returned accurate uploaded video-part counts; added `try/finally` bitmap/canvas disposal in `makeThumbBytes`; broadened quota error detection.
  - `offline.js` (`OFF-001`–`OFF-005`): Populated and verified expected SHA-256 hashes for plain-note video parts; switched partial-cache cleanup to `getAllKeys()`; handled quota/network errors during attached-file prefetch; broadened quota detection and fixed exact `contentUpdatedAt` comparison; swept OPFS temps in `deleteAll()`.
  - `video.js` & `player.js` (`VID-001`–`VID-006`, `PLY-001`–`PLY-003`): Preserved valid `cs` in `sanitize()`; added `sweepOpfsTemps()` called at boot and cache clear; warned when suspended `AudioContext` forces muted compression; added EBML bounds checks and canvas null/cleanup guards; enabled `#vp-err-download` when `onDownload` is provided; guarded zero-width rects, broadened modal-above keyboard detection, guarded `webkitEnterFullscreen`, and cleared poster src on close.
  - `amr.js` & `amr-worker.js` (`AMR-001`–`AMR-006`): Fixed `stsz` `safeCount` calculation when `moov` trails `mdat`; hardened `stsc` chunk bounds; isolated per-job timeout rejection; clamped `OfflineAudioContext` frame count to `>= 1`; guarded stereo channel length mismatch in `encodeInt16ToMp3`.
  - `sw.js` (`SW-001`, `SW-003`): Replaced non-standard HTTP `499` on stream abort with `Response.error()`; added `AbortController` + `cancel()` cleanup on full-GET `ReadableStream`; bumped shell cache tag to `v71-20270102005500`.
- **HTML & CSS Polish (`index.html`)**:
  - Removed eager unverified JSZip `<script>` (`HTML-001`); added `type="button"` to all 30 missing buttons (`HTML-003`); wired `aria-labelledby="appshell-heading"` (`HTML-004`); declared `--z-update` and added `.update-popup.is-in-modal` (`CSS-001`); aligned `.ks-deploy-pill` tone classes (`CSS-002`); removed `min-height: 100dvh` from fixed `inset: 0` overlays (`CSS-003`); preserved reduced-motion progress indicators (`CSS-004`); added 44px touch expanders (`CSS-005`); darkened `--ink-faint` to `#636156` for WCAG AA (`CSS-006`); added `min-width: 0` to flex ellipsis rules (`CSS-007`); consolidated `:root` tokens and removed unused `@keyframes photo-shimmer` (`CSS-008`); fixed `.vp-bubble` RTL positioning (`CSS-009`); replaced `--ink-mute` (`CSS-010`).

## v1.20.2 — Comprehensive Security, Logic, Offline & UI Fix Release

- **Critical & Data-Loss Fixes:**
  - Fixed `ReferenceError: editingMeta is not defined` crash in `maybeOfferDraftRestore()` (`app.js`).
  - Fixed locked-note file encryption mode checks (`isNoteLockedById`) and prevented locked-note file metadata from falling back to bucket-key mode (`files.js`).
  - Stopped persisting plaintext per-note media encryption keys (`keyB64`) in IndexedDB (`media.js`); keys remain in volatile session memory only.
  - Fixed incomplete remote wipe (`DEV-002` / `DEV-005`): `runPendingWipe()` now unconditionally clears Backblaze `appKey`/config, GitHub Deployer secrets, localStorage/sessionStorage secrets, and Android native cached files even if the tab closes during the 3-second telemetry window.
  - Added OPFS streaming assembly for large videos and files (`> 256 MB`) to prevent RAM OOM crashes (`video.js`, `files.js`).
  - Fixed `reEncrypt()` writing plaintext video chunks back to IndexedDB when locking a note (`video.js`).
  - Enforced the v1.4.3 zero-plaintext-draft invariant across lock removal and `flushBeforeLeave()` (`app.js`), and prevented locked note titles from appearing in the recoverable-draft banner.
- **Device Security & Multi-Tab Fixes:**
  - `showLock()` now immediately halts active video/audio playback and clears decrypted editor DOM behind the lock overlay (`devices.js`, `app.js`).
  - `replaceMasterKey()` no longer aborts on a single corrupted device inbox (`devices.js`).
  - `appendLog()` quarantines corrupted monthly logs instead of wedging logging for the rest of the month (`devices.js`).
  - `logoutMaster()` restores last non-master device policy instead of temporarily enabling normal notes (`devices.js`).
  - `commitAccess()` purges cached locked-note file envelopes when locked-note access is revoked (`devices.js`, `files.js`).
  - Fixed same-millisecond command timestamp handling in `judge()` and strengthened `createMaster()` race detection (`devices.js`).
- **Files, Offline, Media, Player, Audio & Deployer Fixes:**
  - Fixed File Viewer rename erroneously firing delete callback; synced Folder Browser deletes to `<ks-file>` cards; scoped deduplication to `noteId` + `lastModified`; preserved offline-created metadata and queued offline deletes across `syncMetaFromB2()`; added per-file cancel and O(N) folder stats (`files.js`).
  - Fixed `KSOffline.deleteAll()` to clear locked session keys, file metadata, and native cache; added `KSFiles` offline prefetch; replaced permanent range-request disable with 5-minute TTL + SHA-256 verification; stopped double-counting `.th` thumbnails (`offline.js`).
  - Respected `heldBases` during cache eviction, wired `VERIFY_EVERY` incremental video-part verification, normalized `uploadPending()` return shape, fixed `prepTotal` overcounting, added `kind`/`sha` to `prefetchNote()`, and excluded `.th` thumbnails from export bundles (`media.js`).
  - Fixed `Voice.unlocking` wedge on AMR failure, `openDuplicateFinder()` cross-note guard, `openConfirm()` double-click & async error handling, `KSPlayer` modal keyboard hijack, touch double-tap fullscreen conflict, and AMR worker timeout/termination/ISO-BMFF bounds (`app.js`, `player.js`, `amr.js`).
  - Moved GitHub PAT to `sessionStorage`, expanded deployer sanity checks to all 18 core files, preferred native unzip with ZIP64/bounds/path-traversal guards, handled retired file deletions, and tracked all matching Actions runs (`deploy.js`).
- **PWA, CSS, CSP & Docs Fixes:**
  - Raised `.update-popup` z-index above editor/modals, removed localhost dev origins from production CSP, fixed `100dvh` overlay conflict, `button:disabled` cursor, font weights, hardcoded hex colors, dual loading animations, and iOS bottom safe-area inset (`index.html`).
  - Scoped Service Worker CDN caching to exact allowlisted decoder modules with eviction and offline fallback; switched SW activation to opt-in `SKIP_WAITING` (`sw.js`, `app.js`).
  - Updated `cors.json` (`HEAD` + `Content-Length`/`Content-Range`/`Accept-Ranges`) and `README.md` to match current architecture.

## v1.20.1 — Fix Locked-Note Folder & File Upload (`atob` Error)
- **Locked-note encryption key fix**: Fixed `files.js` passing the `{ keyB64, key }` object returned by `KSMedia.noteKey()` into `atob()` instead of using its `CryptoKey`, which threw `Failed to execute 'atob' on 'Window'` when uploading folders/files or unlocking encrypted file metadata inside locked notes.
- **Base64 & key import hardening**: Hardened `b2.js` `bytesFromB64()` (base64url & padding normalization) and `importRawKeyB64()` (accepts `CryptoKey` or `{ key, keyB64 }` directly).

## v1.20.0 — Full Client-Side AES-256-GCM Encryption Everywhere & Files Inside Locked Notes
- **Zero plaintext leaves the device**: Added a client-side AES-256-GCM encryption layer (`KSB2.crypto`, derived locally via PBKDF2-SHA-256 from your B2 app key + bucket — never transmitted over the wire) that encrypts **every** unlocked note body, note metadata (titles & previews), time-lock vault record, device registry/activity log, file chunk, file thumbnail, and file/folder metadata before upload to Backblaze B2, while remaining 100% backwards-compatible with existing files and notes.
- **Files & folders enabled inside locked notes**: Removed the lock restriction on file/folder attachments. Files, folders, thumbnails, and metadata attached inside a locked note are encrypted with that locked note's secret per-note AES-256-GCM key (`mediaKey`, stored only inside the password-encrypted note payload) and never cached as plaintext on disk.

## v1.19.10 — Fix Deployer CSP Eval Check
- **Fixed One-Click Repo Deployer false JS syntax error**: `deploy.js` now detects when the strict Content-Security-Policy blocks `new Function()` string evaluation and skips the in-browser eval check cleanly instead of aborting the deploy.

## v1.19.9 — Live Files & Folders Size in Note Size Meter & Modal
- **Note size meter & modal now show attached files & folders**: `noteSizeBreakdown()` reads live `KSFiles` folder/file totals, the top Note size pill appends `(+XX MB)` when files or folders are attached, and the Note size modal displays a dedicated **Files & folders — not counted above** breakdown row that updates automatically after metadata syncs.

## v1.19.8 — Fix One-Click Repo Deployer CSP & Built-In Native Unzip
- **Fixed deployer hang on "Loading JSZip & unzipping…"**: `index.html`'s Content-Security-Policy previously blocked `cdnjs.cloudflare.com` (preventing JSZip from loading) and omitted `https://api.github.com` from `connect-src`. Updated CSP to allow `https://api.github.com`, switched JSZip fallback to `cdn.jsdelivr.net` with a 12-second timeout, and added a zero-dependency native `DecompressionStream('deflate-raw')` ZIP extractor inside `deploy.js` so archives unzip instantly without any CDN.

## v1.19.7 — Resumable Crash-Safe Folder Uploads & Subfolder-Grouped Photo Grids
- **Resumable & crash-safe folder uploads**: Root folders are now linked to the note immediately at upload start so any files completed before a crash, restart, or cancellation remain safely saved in Backblaze B2 and visible in the note. Re-uploading the same folder syncs remote metadata, compares existing files by subfolder path, filename, and size, skips everything already uploaded, and uploads only the missing files.
- **Subfolder-grouped normal photo grids**: Folders containing images now render their photos directly in the note (and in the Folder Browser) using the exact same responsive square `.photo-tile` grid as normal note photos, neatly separated into scrollable sections per subfolder with lazy `IntersectionObserver` thumbnail loading.

## v1.19.6 — Live Upload Speed Everywhere & Screen Wake Lock During Uploads
- **Live upload speed for every upload**: Added unified upload-byte telemetry (`KSUploadTelemetry`) directly inside `b2.js` (`putBytesOnce` and `s3` PUT/POST) and fixed parallel `jobReporter` progress tracking across all 6 concurrent workers in `app.js`, so every upload—including small note-text saves, photos, audio clips, videos, single files, and folder batches—immediately displays live `KB/s` or `MB/s` speed in the sync bar, editor activity bar, and inline cards.
- **Screen Wake Lock during all uploads**: Upgraded `KeepAwake` (`navigator.wakeLock.request('screen')`) to stay active across *every* upload type (note saves, media, video, files, and folders), auto-reacquire on `visibilitychange`, `focus`, `pageshow`, OS drop, or 15-second heartbeat while any upload is running, show a subtle `Screen kept on` indicator, and release only once all uploads have completely finished.

## v1.19.5 — 6x Parallel High-Throughput Uploads & Instant Cancel Button
- **Max-speed parallel uploads**: Large file uploads in `files.js` now upload **6 chunks concurrently** (48 MB in flight) and skip redundant per-chunk HEAD verification stalls (relying on Backblaze B2's native `x-amz-content-sha256` verification), with live MB/s throughput shown on every card and progress bar. Multi-file/folder batches upload up to 3 files simultaneously.
- **6x faster photo, audio & video uploads**: `media.js` now uploads photos, audio clips, and video segments 6-at-a-time in parallel instead of 1-at-a-time sequentially.
- **Instant Cancel (×) button**: Added `AbortSignal` XHR abort support in `b2.js` and wired one-tap Cancel (×) buttons onto every active upload card, the editor top activity bar, and the folder browser upload bar—aborting active transfers immediately and cleaning up partial chunks in the background.

## v1.19.4 — Instant Note Open with Lazy Per-Item Audio Loading & Tap-to-Prioritize
- **Instant note opening on heavy audio notes**: `media.js` (`inflateLazy`) no longer blocks opening a note while downloading and base64-encoding every audio clip sequentially. Notes now open immediately and show a per-item loading spinner on each clip as it streams in (2 concurrent background downloads).
- **Tap-to-prioritize**: Tapping any loading audio chip immediately jumps it to the front in a dedicated priority slot and auto-plays it as soon as it finishes loading. Tapping a loading photo tile also prioritizes its thumbnail.
- **Zero false-dirty saves & lower RAM**: Lazy audio clips stay referenced as `ks-media:<name>` in memory and stream via native `Blob` URLs rather than base64 strings.

# Changelog

All notable changes to this project are recorded here, following
[Keep a Changelog](https://keepachangelog.com) conventions and
[Semantic Versioning](https://semver.org). Every change — however
small — gets a version bump. If the version number hasn't moved,
nothing changed; that's the whole point of keeping one.

## v1.19.3 — 2026-12-28

- **Added One-Click Repo Deployer (`deploy.js`, `index.html`, `sw.js`)**: Ported the in-browser GitHub `.zip` deployer into Settings with Keepsake sanity tests, exact Git SHA-1 diff-only blob uploads, atomic single-commit updates, and GitHub Actions/Pages status polling (`keepsake-shell-v52`).

## v1.19.2 — 2026-12-28

Comprehensive stability, security, and CSS audit release fixing all defects found across v1.18–v1.19.1:

- **Fixed file/folder insert & delete crash (`app.js`)**: Replaced undefined `scheduleAutosave()` with `onEditorContentChanged()` so attaching or removing `<ks-file>` cards autosaves reliably.
- **Fixed closed-note file attachment corruption (`app.js`)**: Rewrote `ksAppendFileCardToClosedNote()` to preserve `html`, `body`, `audio`, `videos`, `drawing`, `_lazyManifest`, `_lazyMediaKey`, and metadata, and to refuse overwriting locked/encrypted notes in plaintext.
- **Fixed locked-note file safety & remote wipe (`files.js`, `devices.js`, `offline.js`)**: Disabled unencrypted file attachments inside locked notes; included `keepsake-files` IndexedDB in master remote wipe and Settings "Delete offline data"; wired `KSFiles.deleteForNote()` into note deletion.
- **Fixed AMR/AWB playback in File Viewer & voice notes (`files.js`, `app.js`, `amr.js`, `sw.js`)**: Fixed `KSAmr.convertAmrToMp3(Uint8Array, {})` call; fixed `voicePlay()` silent-WAV autoplay unlock race; added linear resampler fallback and `stsz` allocation clamping in `amr.js`; cached transitive CDN worker modules in `sw.js` (`keepsake-shell-v51`).
- **Fixed media externalization & offline thumbnail sync (`media.js`, `offline.js`, `b2.js`)**: Preserved already-externalized `ks-media:` audio references during `externalize()` so `pruneMedia()` never deletes them; protected local legacy `.th` thumbnails during offline sync and classified them as images; guarded `pruneMedia()` with `clock.known()`.
- **Fixed File Viewer, Folder Browser & CSS tokens (`index.html`, `files.js`)**: Replaced all 15 undefined `--border`/`--ink-muted`/`--brand` CSS variables with `--line`/`--ink-soft`/`--pine`; styled `.fv-head`/`.fv-title`/`.fv-head-actions`; wired `#btn-file-viewer-rename`, `#btn-file-viewer-delete`, and `#file-viewer-meta`; fixed `#editor-activity` `.show` class; fixed `@media (prefers-reduced-motion: reduce)` spinner override; added `dvh` modal sizing and moved modals above `<script>` tags.
- **Restored PWA icons**: Added `icon-192.png` and `icon-512.png`.

## v1.18.0 – v1.19.1 — 2026-12-28

- Added in-note `<ks-date>` date section headers and inline `<ks-file>` file/folder attachment cards with Folder Browser and File Viewer modals.

## v1.17.0 — 2026-12-28

- **Thumbnail-only grid loading & on-demand HD photo viewer.** Photos now save a compact encrypted ~360px JPEG thumbnail (`<name>.th`) alongside the full-resolution original. Opening and scrolling notes only loads tiny thumbnails into RAM (`KSMedia.loadThumb`), never downloading full HD photos until you tap one; tapping a photo opens the lightbox immediately with the low-quality preview plus a **"Loading HD photo…"** indicator, then seamlessly swaps in the full HD image once loaded (with backward-compatible local thumbnail caching for older notes).
- **Photo-only rolling LRU cache eviction & 1 GB per-note limit.** Separated full-res HD photo caching (`120 MB` rolling LRU cap, automatically evicting oldest-viewed synced HD photos as newer ones load) from tiny thumbnails (`60 MB` cap) and audio (`150 MB` cap), tightened RAM lightbox LRU to 6 HD photos, and raised the per-note limit from **150 MB** to **1 GB**.
- **New "Files" section for arbitrary files & nested folders (`files.js`).** Added a dedicated **Files** tab supporting uploads of any file type (ZIPs, PDFs, APKs, docs, videos, audio, photos, up to 2 GB per file in 8 MB chunks) as well as full folder uploads (`webkitdirectory`) that preserve nested folder/subfolder hierarchies, breadcrumb navigation, manual folder creation, rename, and recursive delete. Clicking images (preview + "Loading HD photo…"), videos, audio (including `.awb`/`.amr`), or text files opens them inline right inside the app.
- Service worker cache v47.

## v1.16.15 — 2026-12-27

- **Fixed false "unsaved changes from an earlier session" banner & permanent paragraph loss on Resume.** Tagged local drafts with a per-session ID (`CURRENT_SESSION_ID`) and tracked per-note `lastLocalSaveAt` timestamps in the local cache so `checkForRecoverableDrafts()` and `maybeOfferDraftRestore()` never surface drafts from the current session, notes currently open or saving/queued, or stale drafts older than (or identical to) a completed save. Auto-hides `#draft-banner` the instant its draft is cleared, re-reads fresh draft state on Resume instead of trusting a stale closure, clears lingering drafts on unchanged Save/close, and backs up queued mid-upload edits (`state.queued`) so an abrupt close never reverts to an older draft.
- **Fixed reopening a note mid-upload dropping the latest edit.** `handleOpenCard()` now opens unlocked notes from `state.queued` when a newer edit is waiting behind an in-flight upload instead of reading the older IndexedDB cache.
- **Fixed draft recovery losing lazy-loaded photos.** `saveDraftNow()` now preserves `_lazyManifest` in drafts and `maybeOfferDraftRestore()` preserves existing `editorMediaManifest`/`editorMediaKey`.
- **Fixed closed-editor ghost timers, background AMR conversion callbacks, and stuck audio import progress bar.** Guarded `onEditorContentChanged()`, `triggerAutosave()`, `closeEditorAndSync()`, `maybeOfferDraftRestore()`, `hydrateAudioChips()`, `convertClipInPlaceToMp3()`, `compressSavedPhoto()`, `compressSavedClip()`, and `attachAudioFiles()` with `editorShowing(...)` instead of checking `editingNoteId` alone; cancelled pending AMR auto-conversion and hid `#editor-activity` on editor close; revoked unused ObjectURLs when conversion completes after leaving a note; fixed stuck top sync bar on failed uncompressed audio import; prevented `KSAmr.isAmrClip()` from re-flagging already-converted MP3s; and skipped an unnecessary `DELETE vault/{id}.txt` request on brand-new normal note saves in `b2.js`.
- Service worker cache v46.

## v1.16.14 — 2026-12-18

- **Visible live MP3 conversion progress bars inside the note editor and clip options (`···`) dialog.** Wired the in-editor `#editor-activity` bar right below the top bar so batch and single-clip MP3 conversions show live percentage progress while you're inside a note (instead of only on the main screen behind the editor), added a dedicated MP3 conversion status and progress bar inside the `···` audio clip dialog (showing Decoding, Converting %, Queued position, or Converted ✓), and added subtle fill progress directly on the actively converting audio chip.
- Service worker cache v45.

## v1.16.13 — 2026-12-18

- **Fixed 10-second truncation on `.awb`/`.amr` clips and added automatic MP3 conversion & permanent saving.** Switched `amr-worker.js` to full-file AMR decoding (fixing the 500-frame/10-second chunk cutoff) and wired in `@breezystack/lamejs` MP3 encoding off the main thread. Opening any note with existing `.awb`/`.amr`/`.3gp` clips now automatically converts them to compact, universally playable `.mp3` files and saves them back to the note, and all newly imported non-MP3 audio files are automatically converted to `.mp3` on import.
- Service worker cache v44.

## v1.16.12 — 2026-12-17

- **Fixed UI freeze and long-clip (>15 min) failure when playing `.awb` / `.amr` recordings.** Moved AMR-WB/AMR-NB decoding off the main thread into a dedicated Web Worker (`amr-worker.js`) that streams frames in 10-second chunks into a standard 16-bit PCM WAV Blob played by the browser's native `<audio>` element—eliminating UI freezes, removing the 15-minute Web Audio fallback cap, and cutting memory usage in half. Also made initial `.awb` duration probing asynchronous so opening notes with many large call recordings stays responsive.
- Service worker cache v43.

## v1.16.11 — 2026-12-17

- **In-app playback and duration support for AMR-WB (`.awb`), AMR-NB (`.amr`), and `.3gp` call recordings.** Added `amr.js` (`KSAmr`) with instant pure-JS frame-header duration probing (so clips show real lengths instead of `–:––`), ISO-BMFF `.3gp`/`.m4a` `sawb`/`samr` container extraction, and on-demand WebAssembly decoding (`@audio/amr-decode`, cached by the service worker for offline playback) wired directly into Keepsake's Web Audio player.
- Service worker cache v42.

## v1.16.10 — 2026-12-16

- **Fixed false "Conflict: edited on another device" errors on the same device.** Each device now stamps its persistent client ID (`updatedBy`) on saved note metadata so retries, queued edits, and interrupted saves from the same device never falsely conflict with themselves while genuine multi-device edits are still protected. Also fixed stale `baseRev`/`baseUpdatedAt` propagation across queued mid-flight edits, `synthesizeMeta()`, `flushOutbox()`, and note reopens.
- **Locked note order by creation date and time (newest first).** Notes in both the Notes and Locked tabs now stay permanently sorted by `createdAt` descending (preserving original creation time even across offline creation and repeated edits), and note cards display the creation date.
- Service worker cache v41.

## v1.16.9 — 2026-11-27

- **Fixed Backblaze B2 `501 NotImplemented` save failure.** Removed the `If-Match` conditional header on `PutObject` in `b2.js` (which Backblaze B2's S3 API rejects with *"A header you provided implies functionality that is not implemented"*), keeping immutable revisioned content/vault writes and adding a final pre-commit revision check right before updating `meta/{id}.json`.
- Service worker cache v40.

## v1.16.8 — 2026-11-23

- **Fixed critical video upload and app-update crashes.** Declared `compressFailed` in `attachVideoFiles()` with `try/finally` modal cleanup, fixed `SHELL_FILES` -> `FORCE_REFRESH_SHELL_FILES` in `applyAppUpdate()`, and scoped Service Worker/Cache Storage cleanup strictly to Keepsake so sibling apps on the same origin stay intact.
- **Hardened Backblaze B2 saves, downloads, and offline sync.** Added revisioned content/vault keys with `If-Match` ETag conflict protection (`cors.json` updated with `if-match` / `if-none-match`), kept `s3()` timeouts active through body reads with cancelable `AbortSignal` support, added `503`/`429`/`5xx` and `RequestTimeTooSkewed` retries, deferred partial-chunk deletion until after `cachePut()`, halted cleanly on `QuotaExceededError`, fixed stale Stage 1 metadata caching in `syncText()`, added Wake Lock during offline downloads, and parallelized `deleteMedia()`.
- **Fixed media key loss, RAM pressure, video playback, and downloads.** Recovered `_lazyMediaKey` in `externalize()`, blocked raw `ks-media:` fallback saves in `buildSavePayload()`, stopped pinning full-res photos in `lazyPhotoUrls` during grid thumbnailing (8-entry lightbox LRU + promise deduplication), reused hashed bytes and cleared intermediate Blobs in `KSVideo.open()`, protected pending cached parts from deletion, added B2 self-heal on lock, fixed `compress()` startup/audio/stall sync and portrait poster sizing, fixed `KSPlayer` `dialogStack` focus trapping, fullscreen modal lockouts, mouse click cancellation, stuck buffering spinners, and added `showSaveFilePicker()` + safe blob-URL lifecycle in `downloadVideo()`.
- **Fixed multi-device lock security and Windows multi-tab sync.** Protected `#ks-ov-lock` from `Escape`, unified `Escape` handling on `dialogStack`, fixed `judge()` replay unblocking and monotonic server-clock timestamps, started background polling in `afterConnect()`, kept `access.known` true on `logoutMaster()`, fixed eye-revealed password inputs in `formDialog()`, added cross-tab `storage` sync and fixed `runPendingWipe()` `onblocked` double-decrement, committed local enforcement before telemetry, and hardened `replaceMasterKey()`, `changePassword()`, `createMaster()`, and `getIdentity()`.
- **Fixed Android, Windows, and windowed/aspect-ratio UI & navigation.** Added Android Back button (`pushState`/`popstate`) handling, `overscroll-behavior-y: contain`, `body.modal-open` scroll lock, `interactive-widget=resizes-content`, pinch-zoom guards in `applyViewportFix()`, `beforeunload` unsaved/upload protection, desktop `Ctrl+S` and Ink `Ctrl+Z`/`Ctrl+Y` shortcuts, Ink `pointercancel` discard, and fixed `.editor-toolbar` / `.vp-row` / `.vp-menu` / `.btn-row` / `.toast` overflow, landscape `env(safe-area-inset-*)` preservation, 3-row `.lightbox` grid layout, and `#update-popup` layering/ARIA.
- Service worker cache v39.

## v1.16.7 — 2026-11-23

- **Fixed notes becoming infinitely scrollable and uneditable after removing duplicates or reopening.** Drained `MutationObserver.takeRecords()` synchronously during intentional photo removals and note opens, and added a `data-id` deduplication check inside the media guard so reopening a note never duplicates photo blocks at the bottom of the editor.
- **Always allow typing below photo grids.** Automatically ensures an editable trailing line below photo/video blocks after opening or removing photos, and clicking empty space on the editor sheet focuses the cursor at the end.
- **Tightened visual duplicate matching.** Added aspect-ratio and hash-entropy checks to `dHash` so dark or low-contrast photos never false-match.
- Service worker cache v38.

## v1.16.6 — 2026-11-22

- **Fixed endless sync / stuck spinner bugs.** Added a circuit breaker (`flushBlockedIds`) so notes that fail with non-network errors (such as 409 conflicts or missing media) stop auto-retrying every 30 seconds until manually retried or edited; fixed orphaned `SyncJobs` entries leaving `.sync-bar` spinning; fixed the startup banner spinning whenever `outboxCount > 0` even while idle/offline/blocked; excluded lazy manifest fields from `snapshotKey` and deduplicated identical in-flight saves so autosave never re-triggers endlessly.
- Service worker cache v37.

## v1.16.5 — 2026-11-22

- **Duplicate photo prevention.** Adding photos now immediately resets the file picker, deduplicates repeated entries in the same selection, and skips photos whose SHA-256 hash already exists in the note (with a clear toast). Opening a note also cleans up any duplicate `<ks-photo>` DOM nodes.
- **Find & remove duplicate photos in existing notes.** Added a "Find duplicate photos" tool (in both the editor toolbar and the Note Size dialog) that scans all photos in a note (including lazy-loaded locked photos) using both exact SHA-256 hashing and 64-bit perceptual hashing (`dHash`) to catch exact and re-compressed duplicates, pre-selecting extra copies while keeping the highest-quality copy for one-tap removal.
- Service worker cache v36.

## v1.16.4 — 2026-11-20

- **Fixed vertical single-letter text wrapping across all screen sizes and aspect ratios.** Replaced fragile `auto 1fr` + `overflow-wrap: anywhere` grid tracks in Offline Copy steps (`.off-step`), device details (`.dev-facts`), storage inventory (`.off-have`), startup steps (`.boot-step`), and upload progress rows (`.sync-step`) with safe `minmax(0, 1fr)` tracks and clean 2-line stacking on narrow portrait/split windows.
- Service worker cache v35.

## v1.16.3 — 2026-11-20

- **Automatic update checker and refresh popup.** Polls `version.js` every 3 minutes (and when returning to the tab) bypassing the service worker cache, and displays a bottom-right "Update available" popup with the old → new version and a **Refresh now** button that clears stale caches and reloads into the new release (plus **Later** to dismiss for that version).
- Service worker cache v34.

## v1.16.2 — 2026-11-20

- **Fixed editor card cutting off mid-way through long photo grids.** Updated `.editor-sheet` (`flex: 1 0 auto; height: auto`) and added float containment on `.rich-body` and photo grid blocks so the white paper sheet extends cleanly past the last row of photos at any scroll length.
- **Instant note opening & scroll-driven lazy loading for photos.** Opening a note (including locked notes with dozens or hundreds of encrypted photos) no longer downloads and decrypts every photo upfront before opening. Notes open immediately and fetch/decrypt only the photos currently scrolling into view, while saving mid-scroll preserves all unloaded photos safely with zero re-uploads.
- Service worker cache v33.

## v1.16.1 — 2026-11-20

- **Fixed false "Text over 25 MB" limit error on photo-heavy notes.** `noteSizeBreakdown()` previously measured `body.innerHTML`, which included hydrated `<img src="data:...">` thumbnails inside `<ks-photo>` and `<ks-video>` tiles and double-counted megabytes of photos as text. It now measures only actual text and markup, skipping hydrated media DOM.
- Service worker cache v32.

## v1.16.0 — 2026-11-20

- **Windowed and desktop display optimization.** Expanded the main shell and notes grid across wider desktop/windowed viewports (up to 1560px), framed the note editor as a spacious centered paper sheet with aligned top and bottom toolbars, scaled the inline photo grid from 2 up to 7 columns on wide screens, and tightened vertical padding for short/split desktop windows.
- **Detailed upload progress bar.** Shows the active note title, queued note count, per-kind file counts and remaining files, bytes transferred vs. total size, live upload speed, estimated time remaining (ETA), and per-note queue chips. The startup banner no longer claims "Everything is up to date" while uploads are actively running.
- **Incremental, never-restart-from-zero media uploads.** Adding new photos, renaming a note, or locking/unlocking a note mid-upload or later never restarts uploads from zero or re-uploads already-uploaded files. Media now uses a persistent per-note encryption key and SHA-256 index in IndexedDB, and active uploads cooperatively hand off mid-flight edits seamlessly without resetting progress.
- **Protected photos and videos from accidental Backspace/Delete.** Fixed Backspace/Delete (including across `<div>` line breaks below a photo grid, word/line deletes, Cut, and selections spanning photos) from instantly deleting photos or videos, backed by a DOM restoration guard.
- Service worker cache v31.

## v1.15.1 — 2026-11-18

- **A device a master has restricted can still make notes of that type.** Restricting is about what a device SHOWS, not
  what it can make. In 1.15.0 the lock button was hidden on a device that may not show locked notes, so a locked note
  could not be made there. The lock button is now on every device. A note made on a device that may not show its type
  (locked, or normal) is saved to Backblaze as that type, then forgotten by the device, with a message saying so (once
  per note). It appears only on devices a master allows. If the device is offline, the note waits marked "Not synced"
  and goes through the same steps once it uploads. Before a device's first check-in nothing is hidden or forgotten.
- Service worker cache v26.

## v1.15.0 — 2026-11-18

- **Offline copy fixed and made manual-only.** Nothing downloads by itself any more - not at start-up, not when the
  connection returns, not for a master. The old hidden background download is gone (it was what filled the device with
  files while the section said "0 notes synced"). **Download** works on any device and is the only way a copy starts.
- **Text first, then only the files you tick.** A run saves the text of every note first, so every note opens at once
  with no connection. Then it saves only the types you ticked - **Images, Audio, Videos**. Unticked types are fetched
  live when you open a note. Locked notes whose files cannot be told apart are saved with Images (or Audio if only Audio
  is ticked).
- **You can see what happened.** The section shows a status card with a progress bar, a step list (notes, text, check,
  images, audio, videos) and the file being handled, plus an "On this device now" count per type. Anything already
  saved while you used the app counts as downloaded. Buttons: Download / Continue / Download again / Stop / Delete
  offline data. A stopped or interrupted run says why and continues where it stopped.
- **Fast start with every step visible.** Saved notes are drawn first, before the network is touched, with placeholder
  cards while nothing is saved yet. A start-up panel at the top lists every step with its time (app opened, notes
  read from the device, edits waiting, access check, latest list from Backblaze, merge, sending edits, drafts,
  tidying), shows "Your notes are ready - on screen in N ms" while the rest continues, and folds away when finished
  (Details reopens it). Fonts no longer block the first paint.
- **A master controls what each device may open - normal notes and locked notes separately.** Settings -> Devices ->
  tap a device -> *What this device can open*. A device that is not allowed locked notes does not show the Locked tab,
  does not download them and forgets any it held; the same for normal notes. The setting is signed with the master key
  and checked by the device. By default a device opens normal notes and no locked notes until a master allows them; a
  master device and a bucket with no master account open everything. Until a device has checked in for the first time
  it neither hides nor forgets anything.
- **Devices and the activity log are now separate.** Devices lists the devices with what each may open; a device's own
  screen has its info, its access choices and actions. The log has its own screen (Settings -> Activity log) with a
  device picker and an "Everything / Problems only" filter.
- All new styling follows the stylesheet checklist: design tokens, 44px targets, visible focus, reduced-motion,
  high-contrast and forced-colors handling, state never shown by colour alone.
- Service worker cache v25.

## v1.14.0 — 2026-11-10

- **Sync all data offline** (Settings -> Offline copy, shown while this device is logged in as master). Downloads every
  note's text and every photo, audio clip and video part to the device, one file at a time. Files over 8 MB come in
  4 MB slices, each saved as it arrives, so if the app closes mid-sync it carries on from the last saved slice when it
  opens again (also when the connection returns or the app comes back to the screen). Finished notes are remembered, so
  a restart skips them and only fetches what changed. The synced files are "pinned": the usual size caps never drop
  them. It pauses by itself if the master login ends, and the browser is asked to keep the data. A confirmation shows
  the size and free space first. If the bucket's CORS rule refuses range requests it falls back to whole files.
- **Delete offline data** (same place): removes everything saved on the device for offline use - the full copy, the
  ordinary cached photos, audio and video, and the saved text of every note - and stops the sync. The note list stays,
  your notes in the bucket are untouched, and edits or uploads still waiting to be sent are kept. Nothing is quietly
  refilled until the app is next opened.
- **Two-step confirmation on the buttons that can't be taken back:** Block, Sign out with "erase saved notes" ticked,
  Forget, Replace master key and Delete offline data now ask a second time, naming what is about to happen; cancelling
  either card does nothing.
- While a full sync is on, the app's ordinary background download of photos and audio steps aside so the sync can
  bring them in resumable pieces.
- Wiping a device (Sign out / Block with erase) also removes its offline copy and sync settings.
- Service worker cache v24. New file: offline.js.

## v1.13.0 — 2026-11-10

- **The master account is now a password kept in the bucket.** Any device can log in as master with that
  password alone, do what a master does, and **log out of master** again. Nothing is tied to one phone any more.
  Behind the password is the same signed-command design as before: the master key is stored in
  `devices/_master.json` encrypted with the password (PBKDF2-SHA256, 600,000 rounds, then AES-256-GCM), and a wrong
  password simply fails to open it. As agreed, the password is not hidden from someone who holds the Backblaze key;
  it is guarded by the slow hash.
- **The app looks for a master account when it opens.** If the bucket has none, it offers to create one (and after
  "Not now" stays quiet for a week; Settings always has the button). If one exists, no way to create another is shown,
  and creating a second is refused. Two devices creating at the same moment end with exactly one.
- **Change password** (Settings → Devices & logins). Needs the current password; every device keeps working.
- **Replace master key** — for a lost or stolen phone that was logged in as master. Makes a new key pair, so every
  device that was logged in loses its master login (and can then be blocked), and re-signs any block or sign-out
  already waiting so none of them lapses. Optionally sets a new password at the same time.
- **Erase saved notes on Sign out and Block.** Both confirmations now have an "Also erase the notes saved on that
  device" checkbox. It clears that device's offline copies (notes, photos, audio, video, unsent edits, the note list)
  the next time it checks in; the notes in the bucket are untouched. The blocked/signed-out notice says it happened and
  the device's detail view shows whether it is confirmed.
- **Removed:** Promote to master, Show master key and the promotion grants. The password replaces them.
- **Accounts made by 1.12** have a key but no password. A device that is already a master sees "Set a master
  password" (the key itself does not change, so existing blocks stay valid); a device holding the old `KSM1.` key can
  paste it under "Enter old master key" and then set one. If neither exists, delete the `devices/` folder in Backblaze
  and create a new master account.
- A master login ends by itself, and is logged, when the master key is replaced or the device is signed out or blocked.
- Service worker cache v23.

## v1.12.0 — 2026-10-16

- **The application key is visible again.** Settings fills in the saved key (masked, with the eye icon to
  reveal it) and it can be copied. Undoes the hiding done in 1.8.0. The old Cloudflare access token field
  keeps its no-copy rule.
- **Every login is recorded.** Each time the app opens, or Save and test succeeds, a login entry is written to
  the bucket (`devices/`): time, browser and version, system and version, model, installed app or browser tab,
  screen, language, time zone, network, app version. Failed attempts (wrong key, CORS, offline) are kept on
  the device and logged with its next successful login. A reload within two minutes is not logged twice.
- **Each device has its own key, made by the app.** The first connection makes an RSA key pair (private half
  non-extractable, in IndexedDB), a device id, and a name you can change (it starts as "Chrome on Android").
- **A master key and a master view.** The first device to connect becomes master and is shown the master key once.
  Settings -> Devices & logins (master only) lists every device, its status and its logins, and can **Sign out**,
  **Block**, **Allow** and **Forget** a device, and **Promote** one to master (the master key is encrypted to the
  other device's key, so only it can open it). Commands are signed with the master key and verified by the
  device; a master can't be blocked by another master. Show master key / Enter master key give a backup and a
  second way to make a device master.
- **Enforcement.** A signed-out or blocked device has its Backblaze key removed, shows a full-screen notice
  (which survives a reload and works offline), and optionally has its saved note copies erased. Open apps ask
  every two minutes. A blocked device that tries to sign in again is refused and the attempt is logged.
- **Limits, stated plainly:** with no server this is enforced by the app on each device, so it can't stop a
  copied Backblaze key used elsewhere (make a new key in Backblaze for that), and IP addresses are not visible.
  New file `devices.js`; service worker cache v22; `devices/` added to the bucket layout in the README.

## v1.11.0 — 2026-10-16

Merges two builds of the video feature (1.10.0 and a separately-made 1.10.1), keeping the stronger design of
each.

- **Kept from 1.10.0:** a video is cut into 4 MB parts as it is added and kept on disk, never held in memory,
  so big videos work (up to 2 GB; 1.10.1 held the whole video in memory as text and refused anything near 90 MB).
  Parts upload one at a time, are confirmed against the bucket, resume after an interruption and are re-sent if
  lost. Locked notes encrypt every part.
- **Added from 1.10.1:** videos are now **photo-sized tiles in the photo grid** (instead of full-width cards);
  **Compress…** for a video already in the note; and a per-part **Upload details** view (new here: it checks the
  bucket live and has a "Send missing parts" button). Also its fix for notes whose metadata lacks a media size
  (migrated or older notes): Storage now works their size out from the note's own list of media, and
  `migrate.js` records it.
- **Left out on purpose:** 1.10.1's background packet checker (a clean save sent most packets twice in testing;
  every save already re-checks the bucket), tiny 2 MB packets, the in-memory fallbacks for IndexedDB and
  localStorage (a notes app should fail loudly rather than quietly keep data only until the tab closes), the
  hand-written SHA-256/HMAC fallback for non-HTTPS pages (encryption needs a secure page anyway), and its
  shortened README (all sections kept).
- The "Compress" confirmation uses the normal button, not the red delete one. Service worker cache v21.

## v1.10.0 — 2026-10-15

- **Fixed: "Biggest notes" ignored photos and audio.** The list in Settings → Storage ranked notes by their
  written part only and showed that number, so a note with 200 photos looked tiny and could never appear at
  the top, even though the usage total above it was right. It now ranks and shows each note's full size
  (text + photos + audio + video), lists five instead of three, and under each title says what is in it
  ("200 photos · 4 KB text"). Notes saved from now on remember their photo/clip/video counts (older notes
  just show their size until they are next saved).
- **Videos in notes.** New video button in the editor. Like photos and audio, it first asks **Original or
  Compressed** - and for video the dialog shows, per file, its length and resolution and what it would
  come to if compressed, with a "Final size" line that follows your choice. Compressing (Settings →
  Compressed quality → Video: Standard or High) is real-time, keeps the screen awake, can be cancelled, and
  ends by showing the actual size ("8.0 MB → 1.8 MB") before the video is added; if it wouldn't be smaller,
  the original is kept. WebM recordings get their length written in so they can be seeked.
- **Big videos upload in tagged parts, not one file.** A video is cut into 4 MB parts, each checksummed and
  stored on the device as it is cut, named `<video id>.<part number>` in the bucket. Parts upload one at a
  time and are only counted once a listing of the bucket confirms them. A dropped connection or a sleeping
  phone loses at most the part in flight; the next attempt sends only what is missing. On every save the
  parts are checked against the bucket and any that were lost are sent again from the device (or the save
  stops with a clear message if a part is gone from both). The screen is asked to stay awake during uploads
  and compression. Videos are never held in memory, never inlined in the note, and not downloaded just
  because a note is opened. Parts of locked notes are encrypted one by one; locking a note whose video was
  already saved re-encrypts it. Orphaned parts from notes never saved are swept after a day.
- **A better video player and card.** In the note a video is a poster card with its length, whether it
  is Original or Compressed, its size, and a badge showing upload state (waiting / N of M parts / saved /
  in the cloud - icon and words, not just colour). The full-screen player has a big play button, a seek bar
  with buffered range and drag preview, double-tap to jump 10 s, speed, mute, full screen, picture-in-picture,
  download and remove, auto-hiding controls, keyboard shortcuts (Space/K, arrows, J/L, M, F, Esc), screen
  reader labels, a "Getting video ready - 12 / 125 parts" state with Cancel, and respects reduced motion,
  high contrast and phone notches.
- New files `video.js` and `player.js`; `media.js`/`b2.js` learned the part names. Service worker cache
  bumped to v19.

## v1.9.1 — 2026-10-11

- **Text now flows around photos, like a newspaper.** A photo grid used to be a solid block, so the
  empty cells at the end of its last row (say, 2 photos in a row of 3) stayed blank and your text always
  started underneath. Photos now float, so whatever you type after a grid fills those empty cells beside
  the last row and then runs full width below it. A blank line (where the cursor sits before you type)
  goes to the same spot, so the cursor no longer jumps when you type the first letter. A grid whose last
  row is full leaves nothing to fill, so the text starts underneath as before. A second batch of photos
  always starts its own grid below the first. Nothing about saved notes changes, so old notes open the
  same way. Service worker cache bumped to v18.

## v1.9.0 — 2026-10-11

- **Photos live in the text, in a bigger grid, and can't be deleted by accident.** The little × on every
  thumbnail is gone. A photo is now an inline item like an audio clip: it goes in right after the line
  your cursor was in (between lines, never splitting one), and photos added together form one grid that
  fills the full width (3 across on a phone, 2 on a very narrow screen, 4 on a wide one) instead of a row
  of 72px squares. Tap a photo to open it; **Remove photo** is in the viewer only (top-left, away from
  Close), and asks first. Backspace/Delete next to a photo no longer takes it out of the note. Notes
  from before open with their photos in one grid at the end of the text. Thumbnails are made two at a
  time and only near the screen, so a 100-photo note opens without decoding 100 full-size pictures.
- **Quick lock after lots of photos now sticks.** Locking (or any edit) re-encrypts and re-uploads every
  photo before the note itself is saved - minutes for a big note - and nothing had been written down
  yet, so closing the app in that time silently lost the lock. Now the note, its lock and a to-do list
  of what is left are written to the device **before** the first byte is uploaded, and the note shows as
  locked straight away. The app also starts saving the moment you switch away from it.
- **Uploads are one file at a time, resumable, and checked.** Close the app mid-upload and, on reopening,
  it carries on with the next file: it asks the bucket what it already has instead of starting over
  (a file cut off mid-send is sent again in full, since S3 stores a file whole or not at all). Every file
  is checked against the SHA-256 taken when it was made before it is sent, and read back from the bucket
  (size) afterwards; the note is written only once every one of its files is verified, so it can never
  point at a missing or short file. Files saved from now on also carry their SHA-256, which is checked on
  every download. A short "busy" answer (503) from Backblaze is retried. A file missing from both the
  device and the bucket stops the save with a clear message.
- **Progress for every part.** The bar now shows a row per kind - *Photos 3 / 60*, *Audio pending*,
  *Note text pending* - each with its own bar, counted across a whole queue of notes. On reopening with
  data still waiting it appears immediately ("Picking up where the upload stopped...") with the counts
  where it left off, before the connection to Backblaze is even made.
- **Audio.** The clip dialog and the recorder's preview used the browser's own player, which reports an
  infinite length for a recording - so its bar sat at the end. Both now use our own player (play/pause,
  a seek bar that works, elapsed / total) driven by the real length, and the chip's fill resets to the
  start when a clip finishes instead of staying full. Playback goes through the <audio> element first;
  if that is refused, errors, or never actually moves, it switches by itself to decoding the clip with
  Web Audio and plays from the same spot. On Safari the audio session is set to "playback" so sound
  comes from the speaker, even after the microphone was used.
- **Application key and old access token:** no eye icon, and they can't be copied or cut (also no
  drag-out or context menu). The saved value is never put back into the field - it shows a placeholder
  and a blank field means "keep the saved one" - so there is nothing to reveal, select or copy.
- Smaller: a draft is written as two records, so typing rewrites a few kilobytes instead of the note's
  whole 150 MB of media every second; "Remove this photo?" appears above the photo viewer.

## v1.8.1 — 2026-10-10

- **The size at the top of a note is the whole note now.** It used to read "x / 25 MB" and ignore
  photos and audio, so a note with a 4 MB photo showed 0.0. It now adds up text, drawing, photos and
  audio against the real limit, 150 MB per note (50 MB "getting heavy", 100 MB "close to the limit").
  The details dialog, the recorder's size line and every "over the limit" message use the same figures.
  One photo or clip may be up to 90 MB; the written part alone up to 25 MB.
- **Original / Compressed now has an OK button.** Tapping an option only selects it (Original is
  pre-selected); nothing happens until OK. Cancel and Escape add nothing.
- **Recorded audio playback:** the clip's player no longer waits on an asynchronous step before
  starting, which browsers such as Safari treat as "not started by a tap" and refuse. When a browser
  does refuse, or can't play the format, it now says so instead of staying silent. The progress fill
  works for recordings, which report no length. A recording that is silent or almost silent is flagged
  on the review screen before it is added.
- **Cards:** the lock pill and the "Not synced" pill touched each other and sat at different heights.
  They now share one shape in a wrapping row with a gap, on every kind of card; the date row wraps
  instead of squashing, and the buttons on locked cards line up with the card's edge.
- **Error messages** (wrong password, passwords don't match, ...) were plain black because the
  style only matched an error inside a form field; they are red, with an icon, now.
- Smaller: the progress bar's label wraps so the percentage is never cut off; the lightbox's
  "Compress this photo" button is 44px and its focus ring shows on the dark backdrop; "Restore"
  (draft) is no longer a red delete-style button; a photo with no file type keeps image/* so it
  reopens; autosave timing is based on the written part only; the header badge no longer starts as
  "v1.5.0"; duplicate CSS rules merged. Service worker cache bumped to v16.

## v1.8.0 — 2026-10-09

- **Time-locked notes use Backblaze's clock.** Opening one asks Backblaze for the time right then,
  so changing the phone's clock can't release it early. Time-locked notes are also stamped with
  server time; ordinary notes keep using the phone's clock. Settings shows the difference.
- **Every file's size in the Original / Compressed prompt**, and the progress bar along the top
  now names each file, its size and a percentage for every compression, then shows the result
  ("5.4 MB → 1.2 MB").
- **Compress saved media any time:** "Compress this photo" in the photo viewer and "Compress" in
  a clip's dialog, with the new size shown and a confirmation before the original is replaced.
- **Bucket lifecycle:** the README and Settings now say to set the bucket's Lifecycle to "Keep
  only the last version of the file", otherwise overwritten and deleted files stay in storage.
- `cors.json` now also exposes the `Date` header.

## v1.7.0 — 2026-10-09

**Backblaze B2 only: Cloudflare is gone**

- **No server any more.** The app talks straight to your private Backblaze B2 bucket (its
  S3-compatible API), signing each request in the browser. Notes, locks, second passwords,
  photos and audio all live in the bucket (`meta/`, `content/`, `vault/`, `media/`). The
  Worker, the KV namespace and `wrangler.toml` are not needed and have been removed.
- **Settings now takes four values** (endpoint, bucket, key ID, application key) instead of a
  Worker address and token, with a **Save and test** that tells apart a wrong key, a wrong
  bucket, a missing CORS rule, a skewed clock and no connection. The bucket needs a CORS rule
  for your site (see the README and `cors.json`).
- **Photos and audio always go to the bucket** as separate files, so the old on/off switch is
  gone. Notes saved before keep their media inside until you next save them.
- **Original or Compressed, every time.** Adding photos, attaching an audio file or starting a
  recording now asks first. Photos: Original is byte for byte, Compressed resizes. Audio files:
  Original is kept as is, Compressed re-encodes in real time (the original is kept if that
  wouldn't make it smaller). Recording: Original turns the microphone's noise suppression,
  echo cancellation and auto-gain off and records at the highest quality; Compressed uses the
  usual processing at the chosen bitrate. Settings → Media quality became Compressed quality
  and only sets how strong Compressed is.
- **Storage meter** counts photos and audio with the notes and defaults to 10 GB (Backblaze's
  free plan). Change it in Settings if your plan differs.
- **One-time move from Cloudflare** (this version only): Settings → Move notes from Cloudflare
  copies every note, its second password and any photos or audio from the old Worker into the
  bucket, reading each note back to check it. It only reads from the old side, never deletes,
  and is safe to run again. It lives entirely in `migrate.js`; delete that file when you're done.
- **Time lock note:** with no server, the unlock date is enforced by the app on the device (it
  uses the device's clock) rather than by a server. See the README.

**Under the hood**

- New `b2.js` (SigV4 signing checked against Amazon's published test vectors, listing with
  pagination, a metadata cache so the list only re-reads changed notes, upload progress).
  `media.js` now uses it instead of a Worker. Service worker cache bumped to v14.

## v1.6.0 — 2026-10-09

**Photos and audio in Backblaze B2 (optional)**

- **Connect a Backblaze B2 bucket and a note's photos and audio are stored there** instead
  of inside the note. Files can be up to about 90 MB each and a note can carry about 150 MB
  of them; they no longer count toward the 25 MB note limit or the 1 GB KV allowance. Leave
  the four new Worker settings empty and nothing changes: everything stays inside notes as
  in v1.5.0.
- **The browser only talks to your Worker**, which signs requests to the (private) bucket.
  No CORS rules and no public bucket needed.
- **Locked notes stay locked:** media is encrypted on the device with a random per-note key
  that is kept inside the note's encrypted content, so the bucket only holds ciphertext for
  them. Unlocked notes' media is stored as it is.
- **New Settings → Photos & audio storage** shows whether the Worker has Backblaze set up
  and has a switch to turn it off. Settings → Storage shows how much is in Backblaze.
- The size meter, the recorder and the "add photo / attach audio" checks use the new limits
  when it is on, and the size breakdown lists photos & audio as stored in Backblaze.
- **Offline still works:** media is fetched when a note is opened or synced and kept on the
  device (about 300 MB, least-recently-used dropped first). A note saved offline keeps its
  media on the device and uploads it, with the note, once you are back online.
- **Download includes the media** (still encrypted for locked notes), so the file is a
  complete backup. If a note's media is bigger than 200 MB the file points to the bucket
  instead.
- **Housekeeping:** deleting a note deletes its files; photos removed from a note are
  deleted from the bucket after an hour (so an in-flight save never loses a file).
- Notes saved before this keep their media inside until you next save them.

**Under the hood**

- New `media.js` (browser side, with its own small local database) and new Worker routes
  `/api/media-config` and `/api/media/{noteId}/{file}`, with AWS Signature V4 signing checked
  against Amazon's published test vectors. `sw.js` cache bumped to v13 and `media.js` added
  to the app shell.

## v1.5.0 — 2026-10-03

**Audio in notes**

- **Record or attach audio and place it anywhere in the text** — between two
  sentences or two words. A clip shows as a small inline player: tap ▶ to listen
  (the pill fills as it plays), tap ⋯ for the clip on its own, where you can listen,
  **download just that clip**, or delete it. A file you attach is stored byte-for-byte;
  a recording is saved in whatever format the browser records (WebM/Opus, M4A on Safari).
- Locked notes encrypt their audio with everything else. Cards and plain-text copies
  show a 🎙 0:12 marker where a clip sits.
- Recording shows a live timer, a level meter and what the clip will add to the note's
  size, stops itself before the note would go over 25 MB, and can't be dismissed by an
  accidental tap or Escape (closing asks first). A blocked microphone gets a clear
  message, and attaching a file is always available.

**Quality**

- **New Settings → Media quality.** Photos: Standard (1600px) / High (2560px, the new
  default) / Original (untouched file). Recordings: 64 / 128 (default) / 256 kbps.
  Original photos keep their location data, and the setting says so.

**Size meter and storage**

- **The editor shows the note's size against the 25 MB limit** (top bar, next to Save),
  with a warning level — comfortable, getting heavy (12 MB), close to the limit (20 MB),
  over the limit — each with its own icon and wording rather than colour alone. Tap it for
  a breakdown (text / photos / audio / drawing / lock encryption), advice, and what each
  level means. The estimate matched the stored size within 0.01% in testing.
- Photos or clips that would push a note over 25 MB are refused with a message instead of
  failing later at save time; a locked note's extra ≈ 33% is counted.
- **Settings → Storage** adds up every note against your account limit (1,000 MB by
  default, editable), warns at 70% and 90% with a bar, lists your biggest notes, and a
  small "Storage NN%" pill appears in the header from 70%. Note cards show their size.

**Speed**

- **Opening a note and entering a password are much faster.** A note whose copy on this
  device is current opens straight from it instead of downloading the whole note again
  on every tap. Measured on six photo-heavy notes (4.4 MB each) over an ~8 Mbit/s link:
  opening 4.8 s → 0.02 s, unlocking 6.5 s → 0.1 s. (v1.4.2 and v1.4.3 measured the
  same — the cost had always been there and grows with note size.) What remains of an
  unlock is mostly the password key-derivation, which is deliberate.
- The list is refreshed when you come back to the app, so a note edited on another device
  is still noticed.
- The local cache keeps a note's heavy content apart from its small details, so updating a
  title, password or flag no longer re-reads and re-writes megabytes. Existing data is
  migrated automatically on first launch. Other speed-ups: one shared database connection,
  faster base64 conversion, a time-lock's second password and the note fetched together,
  thumbnails drawn from a small decoded copy (important with Original photos), and
  "has anything changed?" checks that no longer serialise every photo on each autosave.
- Autosave waits a little longer between saves on heavy notes (it re-sends the whole note).

**Bugs fixed**

- **Locked-card buttons never went away.** The Download / Delete buttons that appear on the
  first tap now tuck away after 5 seconds, when you tap anywhere else, switch tabs or press
  Escape; touching them keeps them around. Two causes: nothing ever dismissed them, and a
  tapped button kept focus, which held them open indefinitely.
- Large dialogs' explanatory text had no style outside form fields; fixed.

**Worker (optional redeploy)**

- The Worker records each note's `size`, rejects a save with no content, and returns stored
  content as-is instead of parsing and re-serialising it (less CPU/memory for big notes).
  Everything works against the old Worker too — the storage total just takes longer to fill.

**CSS / accessibility**

- Every new control is at least 44px; new colours were checked for contrast; the size,
  storage and recording notices pair a distinct icon with words; the editor top bar and
  toolbar fit from 320 to 768px (the toolbar wraps at 320); progress bars use `role="meter"`.

## v1.4.3 — 2026-10-02

**Lock dialog**

- **Fixed the lock dialog coming up blank for a time lock whose date had
  passed.** The date field was only filled in while the date was still in the
  future, so reopening the lock on a note after its time lock ended showed an
  empty "Unlock at" and "Update time lock" then refused with "Pick a date and
  time". The passed date is now shown, with a line explaining that the note
  already opens with just your password. Keeping that date as it is is allowed;
  only a *changed* date must be in the future.
- The padlock in the editor now reads "Change lock" and lights up while a lock
  is on. The summary line says which lock is set and how to change it, and
  tells you when a time lock has ended.
- Quick lock / Time lock choices expose their selected state to screen readers
  and show a check mark, so selection isn't carried by colour alone. The two
  choice titles now line up.
- **Removing a lock now asks first.** One stray tap on the unlocked-padlock icon
  used to strip the lock and autosave the note unencrypted two seconds later.

**Bugs fixed**

- **Deleting a note from the editor could bring it back.** An autosave scheduled
  a moment earlier landed after the delete and re-created the note on the server.
- **Emptying an existing note didn't stick.** Clearing the title and text and
  closing reopened the note with its old text. An existing note that you empty
  is now saved as empty; a brand-new empty note is still just dropped.
- **Photos could be attached to the wrong note.** Picking several large photos
  and opening another note before they finished processing added them to that
  other note. They are now dropped, with a message.
- **Pressing Escape in the photo viewer also closed the editor** behind it.
- **Enter now submits dialogs** (unlock, lock chooser). It did nothing before.
- **A server error was reported as "Wrong password."** Unlock now tells a bad
  token, a sealed-by-the-server note (check the device clock), and a network
  problem apart from a wrong password, and shows "Opening…" while it works.
- **An offline edit could be hidden behind an older server copy.** While a note
  has an unsynced change, opening or downloading it now uses the local version.
- **Transparent PNGs turned solid black** when compressed to JPEG; they now get
  a white backdrop.
- **Locked notes no longer write a plain-text draft to the device.** The
  encrypted copy still reaches the outbox/server a couple of seconds after you
  stop typing. Trade-off: abruptly closing the app within about two seconds of
  typing in a locked note can lose that last stretch.
- "Resume" on a recovered draft of a locked note now goes through the normal
  unlock; opening it directly left a note that could never be saved.
- The sync bar's spinner stops once it says "Saved".
- Card ids and photo sources are escaped/validated before going into markup.

**CSS / accessibility**

- Text colours that failed contrast now pass 4.5:1: the grey for dates, hints
  and the composer (2.9:1 → 4.9:1) and the amber for time-lock pills, banners
  and warnings (3.4:1 → 5.2:1). Form field edges are now visible (3:1).
- Every control is at least 44px: header tabs and gear, card download/delete,
  Save, dialog buttons and inputs, the photo "×" (now 32px, hanging off the
  corner), and the lightbox close button.
- The editor's Delete button is back at the far edge of the toolbar — `.spacer`
  was used but never defined.
- Lightbox arrows no longer jump down while pressed (the pressed-button
  transform overwrote their vertical centring).
- The header wraps into two tidy rows on phones (brand + gear, then full-width
  tabs) instead of stranding the gear on its own line. The composer spans the
  full width.
- Text sizes are in `rem` so the device's text-size setting applies; side
  padding respects landscape notches; the toast clears the home indicator;
  forced-colors mode keeps ink swatches distinct; dialogs have proper roles and
  labels.
- Bumped the service worker's cache name. No Worker redeploy needed.

## v1.4.2 — 2026-10-01

- **Locked-note titles now live on the server, so every device shows them.**
  The title is stored in plain text alongside the note (capped at 200
  characters); the text, photos and drawing inside stay encrypted, and a
  locked note's preview is still never stored. The lock dialog says so.
  **Requires redeploying the Worker** (`wrangler deploy`). Until then the
  app keeps working and falls back to the v1.4.1 behaviour (titles
  remembered on the device). Notes locked before this release get their
  title pushed automatically: once the Worker is redeployed, open each one
  (unlock, then close) a single time and it re-saves with its title.
- **The lock dialog remembers what you entered.** Reopening it on a note
  with a lock set — whether moments ago or from unlocking it — now shows the
  chosen lock type, password, confirmation and unlock date instead of a
  blank form, and the button reads "Update quick/time lock".
- **Show/hide password eye** on every password field (lock dialogs, unlock
  dialogs, and the Settings access token). It's a 44px target, keeps the
  keyboard open while you tap it, and passwords re-hide whenever a dialog
  closes.
- Bumped the service worker's cache name.

## v1.4.1 — 2026-10-01

- **Locked notes now show their title on the card**, so a stack of locked
  notes (quick or time) can be told apart at a glance. The title is kept
  **only on the device** — the server still stores nothing readable about a
  locked note, exactly as before. It's remembered whenever you save or
  unlock a locked note, so: notes locked from now on show it straight away;
  notes that were already locked show it after you unlock them once on each
  device (until then they read "Locked note", in a lighter shade). A device
  you've never unlocked a note on won't know its title.
- No Worker redeploy needed.

## v1.4.0 — 2026-09-30

- **Fixed "Not synced" staying on forever.** The Worker answers a delete
  for a note it doesn't have with a 404, and the app treated that as a real
  failure: a delete queued for a note that never reached the server (or was
  already gone) stayed in the outbox permanently, retrying silently every
  30s, so the "Not synced" pill never cleared no matter how many later saves
  succeeded. A 404 on delete now counts as done — including for anything
  already stuck in the queue, which clears the next time the app opens.
- **Formatting.** The note body is now a rich-text editor with a bar above
  the toolbar: **bold**, *italic*, underline, two heading sizes, and
  bulleted / numbered lists (Ctrl/Cmd+B, I, U also work). Pasting always
  inserts plain text. Formatting is stored as sanitized HTML in
  `content.html`, with the plain text kept in `content.body`, so previews
  and older notes are unaffected — old notes simply open as ordinary lines.
- **Draw on notes.** New pencil/scribble button in the editor toolbar
  switches to drawing mode directly over the note: pen, highlighter (tints
  text instead of hiding it), eraser (removes whole strokes), five colours,
  three thicknesses, undo / redo / clear, and a scroll tool for moving the
  page without drawing. Drawings are saved as vector strokes in
  `content.drawing` (encrypted along with everything else on locked notes),
  scale with the note's width, and autosave like text.
- **Download and Delete moved inside normal notes.** They're gone from the
  card face on ordinary notes and live in the editor's toolbar (Download is
  new there; Delete already was). **Locked notes keep them on the card** —
  Download has to work while a note is sealed.
- **Dialogs are centred instead of sliding up from the bottom** (lock
  chooser, unlock, confirm, settings). They also follow the on-screen
  keyboard, re-centring in the space left above it, and a focused field
  scrolls into the middle, so password fields are no longer hidden by it.
  Dialog inputs are now 16px, which stops iOS zooming the page on focus.
- Editor buttons are now 44px touch targets; the new UI uses spacing,
  radius and z-index tokens.
- Bumped the service worker's cache name so this reaches installed copies.
- No Worker redeploy needed for this release.

## v1.3.0 — 2026-09-28

- **Every note now works offline — locked and unlocked.** The app keeps a
  full local copy of all your notes (still encrypted, for locked ones) in
  IndexedDB and renders the list from that, so opening the app with no
  connection shows your notes as normal cards instead of a "Could not load
  notes" warning. After each successful sync it quietly downloads the
  content of anything it doesn't have yet, so notes you've never opened on
  this device are available too. Opening, unlocking, and downloading a note
  all fall back to the local copy when the server can't be reached.
  (One limit: a time-locked note whose date passes *while you're offline*
  needs one connection to fetch its released second password.)
- **Writing works offline.** Creating, editing, locking, and deleting notes
  with no connection no longer errors — the change is saved on the device,
  queued, and shown right away. A queued note appears as a normal card
  with a small "Not synced" tag, and everything is pushed to the server
  automatically once a connection is back (on reconnect, and every 30s
  while anything is waiting). Only real server errors (bad token, 500s)
  still surface as errors; being offline no longer does.
- **"Not synced" indicator in the top bar**, next to the version badge:
  shows "Offline", "Offline · N not synced", or "N not synced", and
  disappears when everything has reached the server.
- **The save/progress bar no longer slides down from the top on every
  autosave.** It now lives in one fixed spot — a strip directly under the
  title row of the front page — and, because the full-screen editor sits
  above it, it isn't shown while you're writing. (Its progress text and bar
  are unchanged; it just no longer overlays everything.)
- **Note cards: download and delete now sit inline with the date** instead
  of in a separate bordered footer strip, and are a bit larger to tap.
  On **locked** notes they're hidden until you tap the card once; a second
  tap opens the unlock prompt as before.
- Fixed opening a locked note and closing it without changes re-encrypting
  and re-uploading it anyway (the "already saved" baseline was built in a
  different shape than the snapshot it's compared to, so it never matched).
- Deleting is now local-first: the note leaves the list immediately and the
  server delete is queued, instead of being rolled back if the request
  fails.
- The header now pads for the device's top safe area itself (that used to
  be handled only by the old fixed sync bar).
- Bumped the service worker's cache name so this reaches installed copies.

## v1.2.1 — 2026-09-28

- **Fixed "Force refresh" not actually refreshing.** It correctly cleared
  the service worker's own cache, but that's a separate layer from the
  browser's plain HTTP cache — which could still hand back an old `app.js`
  with no network request at all. That's why the version number in
  Settings would bump but the actual behavior stayed the same, and why
  reopening the app later could even revert the version number back down
  (a freshly (re)installed service worker was precaching straight from
  that same stale HTTP cache). Both the button and the service worker's
  own install step now force a real network fetch for every shell file,
  so a refresh — manual or automatic — always loads current code.

## v1.2.0 — 2026-09-28

- **Opening a note no longer force-opens the keyboard.** The title field
  used to grab focus automatically every time — new note or existing —
  which popped the keyboard even when you just wanted to read. It now
  waits until you actually tap into the title or body.
- **Fixed the dark bar that appeared above the keyboard.** The full-screen
  editor is pinned to the whole screen (`inset: 0`), and mobile browsers
  don't shrink that box when the keyboard opens — only the visible area
  shrinks — so a gap opened up behind the keyboard. The editor now tracks
  `visualViewport` and resizes itself to match whenever the keyboard
  opens or closes, so the toolbar sits right above the keyboard with
  nothing behind it.
- **Each photo now shows its saved (compressed) size** as a small badge
  on its thumbnail and in the new photo viewer below.
- **Tapping a photo now opens it full-screen**, with left/right arrows
  (or a swipe) to page through every photo on the note, and a close
  button / tap-outside / Escape to dismiss.
- **The "Saving photos…" progress message no longer appears while you're
  just typing text.** Because a note's text and photos are stored
  together as one blob (see the README's KV notes), every autosave still
  has to resend the whole thing — but the status strip now only calls it
  out as a photo save when the photos themselves actually changed since
  the last successful save; a text-only edit now just says "Saving…"
  like it should.

## v1.1.0 — 2026-09-27

- **Autosave.** While a note is open, changes are cached locally (IndexedDB)
  about once a second and synced to the server in the background a couple
  of seconds after you pause typing, with a periodic safety net during a
  long unbroken typing session. If a session ever ends abruptly — crash,
  dead battery, a swiped-away tab — before a change reached the server,
  reopening that note (or relaunching the app) offers to restore it.
- **Save and closing the editor (✕/Escape) are now instant.** They close
  the editor right away and finish the actual encrypt/upload in the
  background instead of blocking on it. Progress for that background save
  — and for adding photos — now shows in a status strip fixed to the very
  top of the page, above everything else, so it's always visible instead
  of hidden behind the editor. This is also the fix for the photo-upload
  progress bar not showing up: it used to live inside the editor's
  scrolling area, where a stretched, empty textarea (or the on-screen
  keyboard) could push it out of view.
- Because closing now always triggers a save if anything changed, the
  "Discard this note?" prompt from v1.0.4 is gone — there's essentially
  nothing left to discard.
- **Fixed the root cause of duplicate notes**, not just the double-tap
  case from v1.0.4. A note's id is now generated on the device the moment
  you start editing it, and saving is a single idempotent operation on
  that id (see `worker.js`) — so a double-tap, autosave overlapping a
  manual save, or retrying a save that looked like it failed can no longer
  create a second note; each one just overwrites the same one.
  **Requires redeploying the Worker** (`wrangler deploy`) — the frontend
  alone doesn't ship this fix.
- Removed the instructions for finding a time-locked note's second
  password early (from the lock-setup screen and the "I have both
  passwords" unlock dialog). The early-unlock feature itself is unchanged.
- Saving or deleting a note updates the list immediately from the
  response you already have, instead of re-fetching and rebuilding the
  entire grid every time.
- Added visible press feedback (and matching transitions) to every
  button, card, and tab — including on touch, where the old :hover-only
  states never fired at all. This is the main fix for taps feeling slow
  or unresponsive.
- Bumped the service worker's cache name so this update reaches everyone
  already using the installed app.

## v1.0.4 — 2026-09-27

- Added a progress bar in the editor for adding photos (shows "photo X of
  N" while each one is compressed) and for saving a note that contains
  photos (shows real upload percentage).
- Photos now appear as thumbnails one by one as each finishes processing,
  instead of all at once at the end.
- Fixed a bug where the Cancel/Close buttons inside the unlock dialog
  didn't do anything — they're built fresh each time the dialog opens, but
  were only ever wired once at startup, before they existed.
- Fixed a bug where pressing Escape while a smaller dialog (e.g. the lock
  chooser) was open over the note editor closed both at once, silently
  discarding whatever was in the editor.
- Closing the editor (✕ button or Escape) with unsaved changes now asks
  "Discard this note?" instead of silently dropping them.
- Fixed a bug where a fast double-tap on Save while creating a new note
  could send two save requests and create a duplicate note. Save is now
  disabled (and shows "Saving…") until the request finishes.
- Skipped photos (ones that fail to read) are now reported with a toast
  instead of silently disappearing.
- Added a heads-up if a note's photos push it over Workers KV's 25MB
  cap, both while adding photos and before attempting to save, instead of
  only finding out from a server error after the fact.
- The notes list now shows a "Loading…" state on first load instead of a
  blank screen while the initial fetch is in flight.
- The Worker URL field in Settings is now checked for an http(s)://
  prefix — without one, requests were silently misrouted with a confusing
  failure.
- Disabled buttons (Force refresh, Add photo while processing) now look
  visibly dimmed instead of appearing clickable while inactive.

## v1.0.3 — 2026-09-27

- Added a "Force refresh" button in Settings that unregisters the service
  worker, clears the cached app shell, and reloads — a manual way to get
  the newest deployed version if the app ever looks stuck on an old one.
- Bumped the service worker's cache name so this deploy itself is picked
  up by everyone already using the installed app, not just new visits.

## v1.0.2 — 2026-09-27

- Replaced the cramped bottom-sheet note editor with a full-screen writing
  view — title, a body that expands to fill the available height, and a
  bottom toolbar for photo/lock/delete, closer to how Google Keep opens a
  note rather than a small popup.

## v1.0.1 — 2026-09-27

- Flattened the repo layout — no `icons/` or `worker/` subfolders anymore.
  Every file sits at the root, so there's nothing to create when uploading
  straight into GitHub.

## v1.0.0 — 2026-09-26

Initial release.

- Basic note taking: title, long-form body text, multiple photos per note.
- **Quick lock** — protect an individual note with a single password.
- **Time lock** — protect a note with two passwords: one you choose, one Keepsake
  generates. After the unlock date, your password alone opens the note — the
  Worker releases the second password automatically. Before that date, the only
  way in is to download the note (works even while locked) and look up the
  second password inside the downloaded file yourself.
- Notes stay stored in Cloudflare (Workers KV — no R2, no payment method
  required) indefinitely, even once a time lock's date has passed — no
  prompts to archive or download.
- Download button on every note, locked or not, exporting it as a standalone
  JSON file.
- Installable PWA shell — the interface works offline; note data always
  requires a connection to your Worker.
