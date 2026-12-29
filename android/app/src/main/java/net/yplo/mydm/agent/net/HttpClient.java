// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.net;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.BuildConfig;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.SyncEngine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * HTTPS to the MDM server. When the enrollment carried a {@code ca_sha256} pin, TLS trusts only a
 * chain containing a certificate with that SHA-256 (several, separated by commas, while the
 * server's root CA is being replaced: contract §50) (first contact is pinned, never trust on first
 * use; ARCHITECTURE.md §7.1). Interim: the device credential is a bearer token until mTLS lands.
 */
public final class HttpClient implements SyncEngine.Http {
    private final String baseUrl;
    private final String caSha256;
    private final String credential;
    /** Signed time only: certificate dates are not checked (the answer is trusted by its signature). */
    private final boolean ignoreDates;

    /**
     * Milliseconds added to the system clock for certificate date checks: 0 while the clock is
     * sane, the known floor or the signed time while it is impossible (docs/contracts/v1.md §33).
     */
    private static volatile long clockOffsetMs;

    public static void setClockOffset(long ms) {
        clockOffsetMs = ms;
    }

    /** The agent's time in milliseconds: the system clock plus the offset above. */
    public static long nowMs() {
        return System.currentTimeMillis() + clockOffsetMs;
    }

    private HttpClient(HttpClient o, boolean ignoreDates) {
        this.baseUrl = o.baseUrl;
        this.caSha256 = o.caSha256;
        this.credential = o.credential;
        this.ignoreDates = ignoreDates;
    }

    /** The same connection settings for {@code /device/v1/time}: certificate dates ignored. */
    public HttpClient forSignedTime() {
        return new HttpClient(this, true);
    }

    public HttpClient(String baseUrl, String caSha256, String credential) {
        this.ignoreDates = false;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.caSha256 = caSha256 == null || caSha256.isEmpty() ? null : caSha256.toLowerCase();
        // With a device certificate over HTTPS the certificate is the login (mTLS); the interim
        // bearer credential is not sent at all.
        boolean mtls = this.baseUrl.startsWith("https://") && this.caSha256 != null && DeviceIdentity.hasCertificate();
        this.credential = mtls ? null : credential;
    }

    @Override
    public SyncEngine.Response get(String path, String ifNoneMatch) throws IOException {
        HttpURLConnection c = open(path);
        c.setRequestMethod("GET");
        if (ifNoneMatch != null) c.setRequestProperty("If-None-Match", ifNoneMatch);
        return read(c);
    }

    @Override
    public SyncEngine.Response post(String path, JSONObject body) throws IOException {
        return send("POST", path, "application/json", body.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** Send a file's bytes. */
    public SyncEngine.Response put(String path, String type, byte[] body) throws IOException {
        return send("PUT", path, type, body);
    }

    private SyncEngine.Response send(String method, String path, String type, byte[] b) throws IOException {
        HttpURLConnection c = open(path);
        c.setRequestMethod(method);
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", type);
        c.setFixedLengthStreamingMode(b.length);
        try (OutputStream out = c.getOutputStream()) {
            out.write(b);
        }
        return read(c);
    }

    /** For the one route that takes something back (removal requests). */
    public SyncEngine.Response delete(String path) throws IOException {
        HttpURLConnection c = open(path);
        c.setRequestMethod("DELETE");
        return read(c);
    }

    /**
     * Download a content-store blob to {@code dest} and check its SHA-256 (PLAN.md "Offline content":
     * the hash, not the source, is what's trusted). Deletes the file on any mismatch.
     */
    public void download(String sha256, java.io.File dest, long maxBytes) throws IOException {
        download(sha256, dest, maxBytes, null);
    }

    /** Bytes so far and the size ({@code -1} when the server sent none), for progress bars. */
    public interface Progress {
        void update(long done, long total);
    }

    /**
     * SHA-256 (lowercase hex) of revoked CA certificates from the signed list of roots
     * (docs/contracts/v1.md §50.1): a chain that presents one is refused. Set at start and by the sync.
     */
    private static volatile java.util.Set<String> revoked = java.util.Collections.emptySet();
    /** The same CAs' keys: SHA-256 of their SubjectPublicKeyInfo (§50.6). */
    private static volatile java.util.Set<String> revokedKeys = java.util.Collections.emptySet();

    /** Revoked CA certificates and their keys, as SHA-256 hex. */
    public static void setRevoked(java.util.Collection<String> certs, java.util.Collection<String> keys) {
        revoked = lower(certs);
        revokedKeys = lower(keys);
    }

    private static java.util.Set<String> lower(java.util.Collection<String> list) {
        java.util.Set<String> s = new java.util.HashSet<>();
        for (String h : list) s.add(h.toLowerCase(java.util.Locale.ROOT));
        return java.util.Collections.unmodifiableSet(s);
    }

    /** Branch edges to try before the server ({@code mdm.content_sources@1}), set by the sync. */
    private static volatile java.util.List<String> edges = java.util.Collections.emptyList();

    /** The site's edges, in order (an empty list: the server only). */
    public static void setEdges(java.util.List<String> list) {
        edges = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(list));
    }

    public static java.util.List<String> edges() {
        return edges;
    }

    /** What went wrong with edges since the last report (sent by {@link #sendEdgeReports}). */
    private static final java.util.List<JSONObject> EDGE_REPORTS = new java.util.ArrayList<>();
    /** Edges that served a file with the wrong hash: not asked again until the next round. */
    private static final java.util.Set<String> BAD_EDGES = new java.util.HashSet<>();

    /** The kind of an edge failure: a hash mismatch, no connection, or an HTTP error. */
    static String edgeFailure(IOException e) {
        String m = String.valueOf(e.getMessage());
        if (m.startsWith("hash mismatch")) return "hash_mismatch";
        return unreachable(e) ? "unreachable" : "http_error";
    }

    /** Whether nothing answered at all, so asking for something else now would fail as well. */
    public static boolean unreachable(IOException e) {
        return e instanceof java.net.ConnectException || e instanceof java.net.UnknownHostException
                || e instanceof java.net.SocketTimeoutException || e instanceof java.net.NoRouteToHostException;
    }

    private static void noteEdgeFailure(String edge, String sha256, IOException e) {
        String kind = edgeFailure(e);
        synchronized (EDGE_REPORTS) {
            if (kind.equals("hash_mismatch")) BAD_EDGES.add(edge);
            if (EDGE_REPORTS.size() >= 50) return;
            JSONObject r = new JSONObject();
            r.put("url", edge);
            r.put("kind", kind);
            r.put("sha256", sha256);
            String m = String.valueOf(e.getMessage());
            r.put("detail", m.length() > 200 ? m.substring(0, 200) : m);
            EDGE_REPORTS.add(r);
        }
    }

    /**
     * Send what went wrong with edges to the server ({@code POST /device/v1/edge-reports}; an older
     * server answers 404 and the reports are dropped) and forget the edges skipped this round.
     */
    public void sendEdgeReports() {
        JSONArray list = new JSONArray();
        synchronized (EDGE_REPORTS) {
            for (JSONObject r : EDGE_REPORTS) list.put(r);
            EDGE_REPORTS.clear();
            BAD_EDGES.clear();
        }
        if (list.length() == 0) return;
        try {
            JSONObject body = new JSONObject();
            body.put("reports", list);
            post("/device/v1/edge-reports", body);
        } catch (IOException e) {
            // Offline or an older server: the reports aren't kept.
        }
    }

    /**
     * As {@link #download(String, java.io.File, long)}, telling {@code progress} about twice a
     * second. The site's edges are tried first (without the device's credential: edges don't
     * check it), then the server; the hash decides, wherever the bytes came from.
     */
    public void download(String sha256, java.io.File dest, long maxBytes, Progress progress) throws IOException {
        download(sha256, dest, maxBytes, progress, false);
    }

    /**
     * As above. {@code mayWait}: the server may answer that too many devices download at once
     * (contract §37.1), which is thrown as {@link SyncEngine.Busy}; nothing is wrong then.
     */
    public void download(String sha256, java.io.File dest, long maxBytes, Progress progress, boolean mayWait) throws IOException {
        for (String edge : edges) {
            synchronized (EDGE_REPORTS) {
                if (BAD_EDGES.contains(edge)) continue;
            }
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(edge.replaceAll("/+$", "") + "/device/v1/content/" + sha256).openConnection();
                c.setConnectTimeout(5_000);
                c.setReadTimeout(30_000);
                c.setUseCaches(false);
                c.setRequestProperty("Mdm-Agent-Version", BuildConfig.VERSION_NAME + "; device-api=" + BuildConfig.DEVICE_API);
                if (c instanceof HttpsURLConnection && caSha256 != null) {
                    try {
                        SSLContext ctx = SSLContext.getInstance("TLS");
                        ctx.init(null, new TrustManager[]{new PinnedTrust(caSha256, false)}, null);
                        ((HttpsURLConnection) c).setSSLSocketFactory(ctx.getSocketFactory());
                    } catch (java.security.GeneralSecurityException e) {
                        throw new IOException(e);
                    }
                }
                c.setRequestMethod("GET");
                downloadFrom(c, sha256, dest, maxBytes, progress);
                return;
            } catch (IOException e) {
                // Not there, unreachable or a bad copy: noted for the server, then the next edge.
                noteEdgeFailure(edge, sha256, e);
            }
        }
        HttpURLConnection c = open("/device/v1/content/" + sha256);
        c.setRequestMethod("GET");
        if (mayWait) c.setRequestProperty("Mdm-Download", "scheduled");
        downloadFrom(c, sha256, dest, maxBytes, progress);
    }

    private static void downloadFrom(HttpURLConnection c, String sha256, java.io.File dest, long maxBytes, Progress progress)
            throws IOException {
        int status = c.getResponseCode();
        if (status != 200) {
            long retryAfter = net.yplo.mydm.core.Backoff.parseRetryAfter(c.getHeaderField("Retry-After"));
            c.disconnect();
            SyncEngine.Busy busy = SyncEngine.Busy.of(new SyncEngine.Response(status, "", null, retryAfter));
            if (busy != null) throw busy;
            throw new IOException("download " + sha256 + ": HTTP " + status);
        }
        java.security.MessageDigest md;
        try {
            md = java.security.MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        java.io.File tmp = new java.io.File(dest.getPath() + ".part");
        long total = 0;
        long size = c.getContentLengthLong();
        long last = 0;
        if (progress != null) progress.update(0, size);
        try (InputStream in = c.getInputStream(); java.io.FileOutputStream out = new java.io.FileOutputStream(tmp)) {
            byte[] b = new byte[64 * 1024];
            int n;
            while ((n = in.read(b)) > 0) {
                total += n;
                if (total > maxBytes) throw new IOException("download larger than expected");
                md.update(b, 0, n);
                out.write(b, 0, n);
                long now = System.currentTimeMillis();
                if (progress != null && (now - last >= 500 || total == size)) {
                    last = now;
                    progress.update(total, size);
                }
            }
            out.getFD().sync();
        } catch (IOException e) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw e;
        } finally {
            c.disconnect();
        }
        String got = B64.hex(md.digest());
        if (!got.equals(sha256)) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("hash mismatch: expected " + sha256 + ", got " + got);
        }
        if (!tmp.renameTo(dest)) throw new IOException("cannot move download into place");
    }

    /** A TLS socket to the server with the pinned root and the device certificate (MQTT client). */
    public static javax.net.ssl.SSLSocket socket(String caSha256, String host, int port) throws IOException {
        return DeviceRoute.socket(socketFactory(caSha256), host, port, 20_000);
    }

    private static javax.net.ssl.SSLSocketFactory socketFactory(String caSha256) throws IOException {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(DeviceIdentity.keyManagers(), new TrustManager[]{new PinnedTrust(caSha256.toLowerCase(), false)}, null);
            return ctx.getSocketFactory();
        } catch (java.security.GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    private HttpURLConnection open(String path) throws IOException {
        URL url = new URL(baseUrl + path);
        javax.net.ssl.SSLSocketFactory tls = null;
        if ("https".equalsIgnoreCase(url.getProtocol()) && caSha256 != null) {
            try {
                // Pinned root, and the device certificate from the Keystore once it has one (mTLS).
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(DeviceIdentity.keyManagers(), new TrustManager[]{new PinnedTrust(caSha256, ignoreDates)}, null);
                tls = ctx.getSocketFactory();
            } catch (java.security.GeneralSecurityException e) {
                throw new IOException(e);
            }
        }
        HttpURLConnection c = DeviceRoute.open(url, tls);
        c.setConnectTimeout(15_000);
        c.setReadTimeout(30_000);
        c.setUseCaches(false);
        c.setRequestProperty("Accept", "application/json");
        c.setRequestProperty("Mdm-Agent-Version", BuildConfig.VERSION_NAME + "; device-api=" + BuildConfig.DEVICE_API);
        if (credential != null) c.setRequestProperty("Authorization", "Bearer " + credential);
        return c;
    }

    private static SyncEngine.Response read(HttpURLConnection c) throws IOException {
        int status = c.getResponseCode();
        InputStream in = status >= 400 ? c.getErrorStream() : (status == 304 ? null : c.getInputStream());
        String body = "";
        if (in != null) {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] b = new byte[8192];
            int n;
            long total = 0;
            while ((n = in.read(b)) > 0) {
                total += n;
                if (total > 32L * 1024 * 1024) throw new IOException("response too large");
                buf.write(b, 0, n);
            }
            in.close();
            body = buf.toString("UTF-8");
        }
        String etag = c.getHeaderField("ETag");
        long retryAfter = net.yplo.mydm.core.Backoff.parseRetryAfter(c.getHeaderField("Retry-After"));
        c.disconnect();
        return new SyncEngine.Response(status, body, etag, retryAfter);
    }

    /**
     * Accepts a chain only if one of its certificates hashes to a pin, and none of the certificates
     * the server sent is revoked (every one counts, needed for the path or not).
     */
    static final class PinnedTrust implements X509TrustManager {
        private final java.util.List<String> pins;
        private final boolean ignoreDates;

        PinnedTrust(String pin, boolean ignoreDates) {
            this.pins = net.yplo.mydm.core.ServerTrust.parsePins(pin);
            this.ignoreDates = ignoreDates;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client side only");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (chain == null || chain.length == 0) throw new CertificateException("empty chain");
            // A certificate counts as revoked by its own hash or by its key's: whoever holds a
            // leaked key can re-sign the certificate into a valid copy with another hash (an ECDSA
            // signature (r, s) is as valid as (r, n - s)), never with another key.
            java.util.Set<String> refused = revoked, refusedKeys = revokedKeys;
            if (!refused.isEmpty() || !refusedKeys.isEmpty()) {
                for (X509Certificate c : chain) {
                    String h = B64.sha256Hex(c.getEncoded());
                    if (refused.contains(h)) throw new CertificateException("revoked CA certificate in the server's chain: " + h);
                    if (!refusedKeys.isEmpty() && refusedKeys.contains(B64.sha256Hex(c.getPublicKey().getEncoded()))) {
                        throw new CertificateException("certificate with a revoked CA key in the server's chain: " + h);
                    }
                }
            }
            // Every link up to the pinned certificate must be signed by the next one, so a chain
            // that merely includes a copy of the CA certificate can't pass.
            for (int i = 0; i < chain.length; i++) {
                if (!ignoreDates) chain[i].checkValidity(new java.util.Date(nowMs()));
                if (pins.contains(B64.sha256Hex(chain[i].getEncoded()))) {
                    try {
                        chain[i].verify(chain[i].getPublicKey()); // the pinned root is self-signed
                    } catch (java.security.GeneralSecurityException e) {
                        // An intermediate may be pinned too; it then has no self-signature, which is fine.
                    }
                    return;
                }
                if (i + 1 >= chain.length) break;
                try {
                    chain[i].verify(chain[i + 1].getPublicKey());
                } catch (java.security.GeneralSecurityException e) {
                    throw new CertificateException("broken chain at " + i, e);
                }
            }
            throw new CertificateException("server certificate chain does not contain the pinned CA");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
