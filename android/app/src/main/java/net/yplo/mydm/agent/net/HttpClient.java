// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.net;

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
 * chain containing a certificate with that SHA-256 (first contact is pinned, never trust on first
 * use; ARCHITECTURE.md §6.1). Interim: the device credential is a bearer token until mTLS lands.
 */
public final class HttpClient implements SyncEngine.Http {
    private final String baseUrl;
    private final String caSha256;
    private final String credential;

    public HttpClient(String baseUrl, String caSha256, String credential) {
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
        HttpURLConnection c = open(path);
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/json");
        byte[] b = body.toString().getBytes(StandardCharsets.UTF_8);
        c.setFixedLengthStreamingMode(b.length);
        try (OutputStream out = c.getOutputStream()) {
            out.write(b);
        }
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

    /** As {@link #download(String, java.io.File, long)}, telling {@code progress} about twice a second. */
    public void download(String sha256, java.io.File dest, long maxBytes, Progress progress) throws IOException {
        HttpURLConnection c = open("/device/v1/content/" + sha256);
        c.setRequestMethod("GET");
        int status = c.getResponseCode();
        if (status != 200) {
            c.disconnect();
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

    /** TLS sockets with the pinned root and the device certificate (used by the MQTT client). */
    public static javax.net.ssl.SSLSocketFactory socketFactory(String caSha256) throws IOException {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(DeviceIdentity.keyManagers(), new TrustManager[]{new PinnedTrust(caSha256.toLowerCase())}, null);
            return ctx.getSocketFactory();
        } catch (java.security.GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    private HttpURLConnection open(String path) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(baseUrl + path).openConnection();
        c.setConnectTimeout(15_000);
        c.setReadTimeout(30_000);
        c.setUseCaches(false);
        c.setRequestProperty("Accept", "application/json");
        c.setRequestProperty("Mdm-Agent-Version", BuildConfig.VERSION_NAME + "; device-api=" + BuildConfig.DEVICE_API);
        if (credential != null) c.setRequestProperty("Authorization", "Bearer " + credential);
        if (c instanceof HttpsURLConnection && caSha256 != null) {
            try {
                // Pinned root, and the device certificate from the Keystore once it has one (mTLS).
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(DeviceIdentity.keyManagers(), new TrustManager[]{new PinnedTrust(caSha256)}, null);
                ((HttpsURLConnection) c).setSSLSocketFactory(ctx.getSocketFactory());
            } catch (java.security.GeneralSecurityException e) {
                throw new IOException(e);
            }
        }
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
        c.disconnect();
        return new SyncEngine.Response(status, body, etag);
    }

    /** Accepts a chain only if one of its certificates hashes to the pin. */
    static final class PinnedTrust implements X509TrustManager {
        private final String pin;

        PinnedTrust(String pin) {
            this.pin = pin;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client side only");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (chain == null || chain.length == 0) throw new CertificateException("empty chain");
            // Every link up to the pinned certificate must be signed by the next one, so a chain
            // that merely includes a copy of the CA certificate can't pass.
            for (int i = 0; i < chain.length; i++) {
                chain[i].checkValidity();
                if (B64.sha256Hex(chain[i].getEncoded()).equals(pin)) {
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
