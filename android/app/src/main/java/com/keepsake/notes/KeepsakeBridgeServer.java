package com.keepsake.notes;

import android.content.ContentResolver;
import android.content.Context;
import android.net.Uri;
import android.os.StatFs;
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Loopback-only (127.0.0.1) HTTP/1.1 bridge server for Keepsake APK.
 *
 * Provides:
 *  1. Unlimited native filesystem storage in context.getFilesDir()/keepsake_store/
 *     (zero browser IndexedDB quota limits, raw binary streaming with no base64 bloat).
 *  2. Native HTTPS proxy (/b2-proxy) for Backblaze B2 so CORS never blocks APK requests.
 *  3. Streaming endpoint (/picked/<id>) for files selected via Android's native folder picker.
 */
public class KeepsakeBridgeServer {
    private static final String TAG = "KeepsakeBridge";
    private static final int IO_BUF_SIZE = 64 * 1024;

    private final Context appContext;
    private final File storeRoot;
    private final String authToken;
    private final ConcurrentHashMap<String, Uri> pickedUris = new ConcurrentHashMap<>();

    private ServerSocket serverSocket;
    private ExecutorService pool;
    private volatile boolean running = false;
    private int port = 0;

    public KeepsakeBridgeServer(Context context) {
        this.appContext = context.getApplicationContext();
        this.storeRoot = new File(this.appContext.getFilesDir(), "keepsake_store");
        if (!this.storeRoot.exists()) {
            //noinspection ResultOfMethodCallIgnored
            this.storeRoot.mkdirs();
        }
        this.authToken = generateToken();
    }

    private static String generateToken() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        StringBuilder sb = new StringBuilder(64);
        for (byte v : b) {
            sb.append(String.format(Locale.US, "%02x", v & 0xff));
        }
        return sb.toString();
    }

    public synchronized void start() throws IOException {
        if (running) return;
        serverSocket = new ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"));
        port = serverSocket.getLocalPort();
        running = true;
        pool = Executors.newCachedThreadPool();
        Thread acceptThread = new Thread(() -> {
            while (running) {
                try {
                    final Socket sock = serverSocket.accept();
                    sock.setSoTimeout(120_000);
                    pool.execute(() -> handleClient(sock));
                } catch (IOException e) {
                    if (running) Log.w(TAG, "Accept error", e);
                }
            }
        }, "KeepsakeBridgeAccept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        Log.i(TAG, "Bridge server listening on 127.0.0.1:" + port);
    }

    public synchronized void stop() {
        running = false;
        if (serverSocket != null) {
            try { serverSocket.close(); } catch (IOException ignored) {}
            serverSocket = null;
        }
        if (pool != null) {
            pool.shutdownNow();
            pool = null;
        }
        pickedUris.clear();
    }

    public int getPort() {
        return port;
    }

    public String getToken() {
        return authToken;
    }

    public String registerPickedUri(Uri uri) {
        String id = UUID.randomUUID().toString().replace("-", "");
        pickedUris.put(id, uri);
        return id;
    }

    public void clearPickedUris() {
        pickedUris.clear();
    }

    private boolean tokenMatches(String candidate) {
        if (candidate == null || candidate.length() != authToken.length()) return false;
        int diff = 0;
        for (int i = 0; i < authToken.length(); i++) {
            diff |= candidate.charAt(i) ^ authToken.charAt(i);
        }
        return diff == 0;
    }

    private void handleClient(Socket sock) {
        try (Socket s = sock) {
            BufferedInputStream in = new BufferedInputStream(s.getInputStream(), IO_BUF_SIZE);
            OutputStream out = s.getOutputStream();

            String requestLine = readLine(in);
            if (requestLine == null || requestLine.isEmpty()) return;

            String[] parts = requestLine.split(" ");
            if (parts.length < 2) {
                sendSimple(out, 400, "Bad Request", "text/plain", "Bad Request".getBytes(StandardCharsets.UTF_8), null);
                return;
            }
            String method = parts[0].toUpperCase(Locale.US);
            String rawTarget = parts[1];

            Map<String, String> headers = new HashMap<>();
            Map<String, String> rawHeaders = new HashMap<>();
            String line;
            while ((line = readLine(in)) != null && !line.isEmpty()) {
                int idx = line.indexOf(':');
                if (idx > 0) {
                    String k = line.substring(0, idx).trim();
                    String v = line.substring(idx + 1).trim();
                    headers.put(k.toLowerCase(Locale.US), v);
                    rawHeaders.put(k, v);
                }
            }

            if ("OPTIONS".equals(method)) {
                sendCorsPreflight(out);
                return;
            }

            String path = rawTarget;
            String query = "";
            int qIdx = rawTarget.indexOf('?');
            if (qIdx >= 0) {
                path = rawTarget.substring(0, qIdx);
                query = rawTarget.substring(qIdx + 1);
            }

            String token = headers.get("x-ks-token");
            if (token == null && !query.isEmpty()) {
                token = getQueryParam(query, "t");
            }
            if (!tokenMatches(token)) {
                sendSimple(out, 403, "Forbidden", "text/plain", "Forbidden".getBytes(StandardCharsets.UTF_8), null);
                return;
            }

            long contentLength = 0;
            String clHeader = headers.get("content-length");
            if (clHeader != null) {
                try { contentLength = Long.parseLong(clHeader); } catch (NumberFormatException ignored) {}
            }

            if (path.startsWith("/fs/")) {
                handleFsRequest(method, path.substring(4), in, contentLength, out);
            } else if (path.startsWith("/fs-bucket/") && "DELETE".equals(method)) {
                handleClearBucket(path.substring(11), out);
            } else if ("/fs-stats".equals(path) && "GET".equals(method)) {
                handleFsStats(out);
            } else if ("/b2-proxy".equals(path) && "POST".equals(method)) {
                handleB2Proxy(rawHeaders, headers, in, contentLength, out);
            } else if (path.startsWith("/picked/") && "GET".equals(method)) {
                handlePickedFile(path.substring(8), out);
            } else {
                sendSimple(out, 404, "Not Found", "text/plain", "Not Found".getBytes(StandardCharsets.UTF_8), null);
            }
        } catch (Exception e) {
            Log.w(TAG, "Client handler error: " + e.getMessage());
        }
    }

    /* ---------------- Native Filesystem Storage ---------------- */

    private File resolveStoreFile(String bucket, String key) throws Exception {
        if (bucket == null || !bucket.matches("^[a-z0-9_-]{1,32}$")) {
            throw new IllegalArgumentException("Invalid bucket");
        }
        String decodedKey = URLDecoder.decode(key, "UTF-8");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(decodedKey.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder(64);
        for (byte b : digest) hex.append(String.format(Locale.US, "%02x", b & 0xff));
        String h = hex.toString();
        File dir = new File(new File(storeRoot, bucket), h.substring(0, 2));
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return new File(dir, h + ".bin");
    }

    private void handleFsRequest(String method, String rest, InputStream in, long contentLength, OutputStream out) throws Exception {
        int slash = rest.indexOf('/');
        if (slash <= 0 || slash == rest.length() - 1) {
            sendSimple(out, 400, "Bad Request", "text/plain", "Missing bucket/key".getBytes(StandardCharsets.UTF_8), null);
            return;
        }
        String bucket = rest.substring(0, slash);
        String key = rest.substring(slash + 1);
        File target = resolveStoreFile(bucket, key);

        if ("PUT".equals(method)) {
            File tmp = new File(target.getParentFile(), target.getName() + "." + UUID.randomUUID() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                copyExact(in, fos, contentLength);
                fos.getFD().sync();
            } catch (Exception e) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                throw e;
            }
            if (target.exists()) {
                //noinspection ResultOfMethodCallIgnored
                target.delete();
            }
            if (!tmp.renameTo(target)) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                sendSimple(out, 500, "Internal Server Error", "text/plain", "Rename failed".getBytes(StandardCharsets.UTF_8), null);
                return;
            }
            sendSimple(out, 200, "OK", "application/json", ("{\"ok\":true,\"size\":" + target.length() + "}").getBytes(StandardCharsets.UTF_8), null);
        } else if ("GET".equals(method) || "HEAD".equals(method)) {
            if (!target.exists() || !target.isFile()) {
                sendSimple(out, 404, "Not Found", "text/plain", new byte[0], null);
                return;
            }
            long len = target.length();
            writeStatusAndHeaders(out, 200, "OK", "application/octet-stream", len, null);
            if ("GET".equals(method)) {
                try (FileInputStream fis = new FileInputStream(target)) {
                    byte[] buf = new byte[IO_BUF_SIZE];
                    int n;
                    while ((n = fis.read(buf)) != -1) {
                        out.write(buf, 0, n);
                    }
                }
            }
            out.flush();
        } else if ("DELETE".equals(method)) {
            if (target.exists()) {
                //noinspection ResultOfMethodCallIgnored
                target.delete();
            }
            sendSimple(out, 204, "No Content", "text/plain", new byte[0], null);
        } else {
            sendSimple(out, 405, "Method Not Allowed", "text/plain", new byte[0], null);
        }
    }

    private void handleClearBucket(String bucket, OutputStream out) throws IOException {
        if (!bucket.matches("^[a-z0-9_-]{1,32}$")) {
            sendSimple(out, 400, "Bad Request", "text/plain", new byte[0], null);
            return;
        }
        File dir = new File(storeRoot, bucket);
        deleteRecursive(dir);
        sendSimple(out, 200, "OK", "application/json", "{\"ok\":true}".getBytes(StandardCharsets.UTF_8), null);
    }

    private void handleFsStats(OutputStream out) throws IOException {
        long used = dirSize(storeRoot);
        StatFs sf = new StatFs(storeRoot.getAbsolutePath());
        long free = sf.getAvailableBytes();
        long total = sf.getTotalBytes();
        String json = String.format(Locale.US,
                "{\"usedBytes\":%d,\"freeBytes\":%d,\"totalBytes\":%d,\"storage\":\"native-android-files-dir\"}",
                used, free, total);
        sendSimple(out, 200, "OK", "application/json", json.getBytes(StandardCharsets.UTF_8), null);
    }

    /* ---------------- Native Backblaze B2 HTTPS Proxy (Zero CORS) ---------------- */

    private void handleB2Proxy(Map<String, String> rawHeaders, Map<String, String> lowerHeaders,
                               InputStream in, long contentLength, OutputStream out) throws IOException {
        String targetUrl = lowerHeaders.get("x-ks-target-url");
        String targetMethod = lowerHeaders.get("x-ks-target-method");
        if (targetUrl == null || !targetUrl.startsWith("https://")) {
            sendSimple(out, 400, "Bad Request", "text/plain", "Only https:// targets allowed".getBytes(StandardCharsets.UTF_8), null);
            return;
        }
        if (targetMethod == null || targetMethod.isEmpty()) targetMethod = "GET";
        targetMethod = targetMethod.toUpperCase(Locale.US);

        HttpURLConnection conn = null;
        try {
            URL url = new URL(targetUrl);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod(targetMethod);
            conn.setConnectTimeout(30_000);
            conn.setReadTimeout(120_000);
            conn.setInstanceFollowRedirects(true);
            conn.setUseCaches(false);

            for (Map.Entry<String, String> e : rawHeaders.entrySet()) {
                String k = e.getKey();
                if (k.toLowerCase(Locale.US).startsWith("x-ks-fwd-")) {
                    String fwdName = k.substring("x-ks-fwd-".length());
                    if (!fwdName.isEmpty()) {
                        conn.setRequestProperty(fwdName, e.getValue());
                    }
                }
            }

            boolean hasBody = contentLength > 0 || "PUT".equals(targetMethod) || "POST".equals(targetMethod);
            if (hasBody && contentLength >= 0 && !"GET".equals(targetMethod) && !"HEAD".equals(targetMethod) && !"DELETE".equals(targetMethod)) {
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(contentLength);
                try (OutputStream cos = conn.getOutputStream()) {
                    if (contentLength > 0) copyExact(in, cos, contentLength);
                }
            } else if (contentLength > 0) {
                drain(in, contentLength);
            }

            int status = conn.getResponseCode();
            String msg = conn.getResponseMessage();
            if (msg == null || msg.isEmpty()) msg = "OK";

            Map<String, String> extraHeaders = new HashMap<>();
            copyRespHeader(conn, extraHeaders, "ETag");
            copyRespHeader(conn, extraHeaders, "Date");
            copyRespHeader(conn, extraHeaders, "Content-Range");
            copyRespHeader(conn, extraHeaders, "Accept-Ranges");

            String contentType = conn.getContentType();
            if (contentType == null || contentType.isEmpty()) contentType = "application/octet-stream";

            InputStream respStream = null;
            if (!"HEAD".equals(targetMethod)) {
                respStream = (status >= 400) ? conn.getErrorStream() : conn.getInputStream();
            }

            long respLen = conn.getContentLengthLong();
            if (respStream == null) {
                writeStatusAndHeaders(out, status, msg, contentType, 0, extraHeaders);
                out.flush();
            } else if (respLen >= 0) {
                writeStatusAndHeaders(out, status, msg, contentType, respLen, extraHeaders);
                byte[] buf = new byte[IO_BUF_SIZE];
                int n;
                while ((n = respStream.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                respStream.close();
                out.flush();
            } else {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buf = new byte[IO_BUF_SIZE];
                int n;
                while ((n = respStream.read(buf)) != -1) {
                    baos.write(buf, 0, n);
                }
                respStream.close();
                byte[] body = baos.toByteArray();
                sendSimple(out, status, msg, contentType, body, extraHeaders);
            }
        } catch (Exception e) {
            if (contentLength > 0) {
                try { drain(in, contentLength); } catch (Exception ignored) {}
            }
            Map<String, String> errH = new HashMap<>();
            errH.put("X-KS-Error", e.getMessage() != null ? e.getMessage() : "Network error");
            sendSimple(out, 502, "Bad Gateway", "text/plain",
                    ("Proxy error: " + e.getMessage()).getBytes(StandardCharsets.UTF_8), errH);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static void copyRespHeader(HttpURLConnection conn, Map<String, String> out, String name) {
        String v = conn.getHeaderField(name);
        if (v == null) {
            for (Map.Entry<String, List<String>> e : conn.getHeaderFields().entrySet()) {
                if (e.getKey() != null && e.getKey().equalsIgnoreCase(name) && e.getValue() != null && !e.getValue().isEmpty()) {
                    v = e.getValue().get(0);
                    break;
                }
            }
        }
        if (v != null && !v.isEmpty()) out.put(name, v);
    }

    /* ---------------- Native Folder Picker File Stream ---------------- */

    private void handlePickedFile(String id, OutputStream out) throws IOException {
        Uri uri = pickedUris.get(id);
        if (uri == null) {
            sendSimple(out, 404, "Not Found", "text/plain", new byte[0], null);
            return;
        }
        ContentResolver cr = appContext.getContentResolver();
        String mime = cr.getType(uri);
        if (mime == null || mime.isEmpty()) mime = "application/octet-stream";
        try (InputStream is = cr.openInputStream(uri)) {
            if (is == null) {
                sendSimple(out, 404, "Not Found", "text/plain", new byte[0], null);
                return;
            }
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[IO_BUF_SIZE];
            int n;
            while ((n = is.read(buf)) != -1) {
                baos.write(buf, 0, n);
            }
            byte[] data = baos.toByteArray();
            sendSimple(out, 200, "OK", mime, data, null);
        }
    }

    /* ---------------- HTTP & IO Utilities ---------------- */

    private static void sendCorsPreflight(OutputStream out) throws IOException {
        String resp = "HTTP/1.1 204 No Content\r\n" +
                "Access-Control-Allow-Origin: https://localhost\r\n" +
                "Access-Control-Allow-Methods: GET, PUT, POST, DELETE, HEAD, OPTIONS\r\n" +
                "Access-Control-Allow-Headers: *\r\n" +
                "Access-Control-Max-Age: 3600\r\n" +
                "Connection: close\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    private static void writeStatusAndHeaders(OutputStream out, int code, String reason, String contentType,
                                              long contentLength, Map<String, String> extra) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n");
        sb.append("Access-Control-Allow-Origin: https://localhost\r\n");
        sb.append("Access-Control-Expose-Headers: ETag, Date, Content-Type, Content-Length, Content-Range, Accept-Ranges, X-KS-Error\r\n");
        sb.append("Content-Type: ").append(contentType).append("\r\n");
        sb.append("Content-Length: ").append(contentLength).append("\r\n");
        if (extra != null) {
            for (Map.Entry<String, String> e : extra.entrySet()) {
                sb.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
            }
        }
        sb.append("Connection: close\r\n\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.US_ASCII));
    }

    private static void sendSimple(OutputStream out, int code, String reason, String contentType,
                                   byte[] body, Map<String, String> extra) throws IOException {
        writeStatusAndHeaders(out, code, reason, contentType, body.length, extra);
        if (body.length > 0) out.write(body);
        out.flush();
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(128);
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') baos.write(b);
            if (baos.size() > 65536) throw new IOException("Header line too long");
        }
        if (b == -1 && baos.size() == 0) return null;
        return baos.toString("UTF-8");
    }

    private static void copyExact(InputStream in, OutputStream out, long len) throws IOException {
        byte[] buf = new byte[IO_BUF_SIZE];
        long remaining = len;
        while (remaining > 0) {
            int want = (int) Math.min(buf.length, remaining);
            int n = in.read(buf, 0, want);
            if (n == -1) throw new IOException("Unexpected EOF");
            out.write(buf, 0, n);
            remaining -= n;
        }
    }

    private static void drain(InputStream in, long len) throws IOException {
        byte[] buf = new byte[8192];
        long remaining = len;
        while (remaining > 0) {
            int n = in.read(buf, 0, (int) Math.min(buf.length, remaining));
            if (n == -1) break;
            remaining -= n;
        }
    }

    private static String getQueryParam(String query, String key) {
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(key)) {
                try { return URLDecoder.decode(pair.substring(eq + 1), "UTF-8"); }
                catch (Exception e) { return pair.substring(eq + 1); }
            }
        }
        return null;
    }

    private static long dirSize(File f) {
        if (f == null || !f.exists()) return 0;
        if (f.isFile()) return f.length();
        long sum = 0;
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) sum += dirSize(c);
        }
        return sum;
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File c : children) deleteRecursive(c);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }
}
