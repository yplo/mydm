// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.content.Context;
import android.os.Build;
import android.os.PersistableBundle;
import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.BuildConfig;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.Envelope;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.TrustStore;

/**
 * Token enrollment (ARCHITECTURE.md §7): POST /device/v1/enroll with the token from the QR admin
 * extras (or adb in the lab), check the returned key manifest against the returned trust roots before
 * keeping anything, store the credential and offline secret under the Keystore key, then sync.
 */
public final class Enrollment {
    private static final String TAG = "mdm.enroll";

    private Enrollment() {}

    /** Admin extras: server_url, enroll_token, ca_sha256 (optional), management_mode (optional). */
    public static void startFromExtras(Context ctx, PersistableBundle extras) {
        // Short keys (s, t, p = base64url pin, m) keep the provisioning QR code small; the long
        // names still work.
        String url = extras.getString("server_url", extras.getString("s"));
        String token = extras.getString("enroll_token", extras.getString("t"));
        String pin = extras.getString("ca_sha256");
        if (pin == null && extras.getString("p") != null) pin = hex(java.util.Base64.getUrlDecoder().decode(extras.getString("p")));
        String mode = extras.getString("management_mode", extras.getString("m", "fully_managed"));
        WorkProfileNotices.keepFromExtras(ctx.getApplicationContext(), extras.getString(WorkProfileNotices.EXTRA));
        startAsync(ctx, url, token, pin, mode);
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    /**
     * Remember the enrollment request (token sealed under the Keystore key) and let the sync job
     * carry it out, so a network that isn't up yet (first boot, Wi-Fi from the QR still joining)
     * is retried with backoff instead of losing the enrollment.
     */
    public static void startAsync(Context ctx, String url, String token, String pin, String mode) {
        Context app = ctx.getApplicationContext();
        try {
            AgentStore store = AgentStore.get(app);
            if (store.isEnrolled()) return;
            JSONObject p = new JSONObject();
            p.put("server_url", url);
            if (pin != null) p.put("ca_sha256", pin);
            p.put("management_mode", mode == null ? "fully_managed" : mode);
            store.putSecret("pending_token", token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            store.savePendingEnrollment(p);
            Log.i(TAG, "enrollment queued (" + p.optString("management_mode") + ")");
            SyncJobService.syncNow(app);
        } catch (Exception e) {
            Log.e(TAG, "cannot queue enrollment", e);
        }
    }

    /** Called by the sync job while a queued enrollment is pending. Throws to get retried. */
    public static void runPending(Context ctx) throws Exception {
        AgentStore store = AgentStore.get(ctx);
        JSONObject p = store.pendingEnrollment();
        if (p == null || store.isEnrolled()) return;
        byte[] token = store.getSecret("pending_token");
        if (token == null) return;
        String url = p.getString("server_url"), pin = p.optString("ca_sha256", null);
        String mode = p.optString("management_mode", "fully_managed");
        String tok = new String(token, java.nio.charset.StandardCharsets.UTF_8);
        // A link that needs a sign-in (follow-ups part 5): wait for the person's sign-in, then enroll
        // with its ticket instead of the token.
        String ticket = null;
        if (EnrollSignin.waiting(store)) {
            ticket = EnrollSignin.poll(ctx, url, pin);
            if (ticket == null) return; // still waiting; EnrollSignin scheduled the next look
        }
        try {
            enroll(ctx, url, ticket == null ? tok : null, ticket, pin, mode);
        } catch (SigninRequired e) {
            EnrollSignin.start(ctx, url, pin, tok);
            return;
        }
        EnrollSignin.clear(ctx);
        store.clearPendingEnrollment();
    }

    /** The server wants a sign-in before this token enrolls anything (code {@code signin_required}). */
    public static final class SigninRequired extends Exception {
        SigninRequired() {
            super("the enrollment link needs a sign-in");
        }
    }

    public static synchronized void enroll(Context ctx, String url, String token, String pin, String mode) throws Exception {
        enroll(ctx, url, token, null, pin, mode);
    }

    /** Enroll with the token, or with a sign-in ticket (contract §34) when {@code ticket} is set. */
    public static synchronized void enroll(Context ctx, String url, String token, String ticket, String pin, String mode) throws Exception {
        if (url == null || (token == null && ticket == null)) throw new IllegalArgumentException("server_url and enroll_token are required");
        AgentStore store = AgentStore.get(ctx);
        if (store.isEnrolled()) {
            Log.i(TAG, "already enrolled; ignoring");
            return;
        }
        // Android's own state wins over what the QR or link said (contract §31): an Android 8-10
        // phone asked for a company-owned work profile is set up fully managed instead.
        String owned = ownerMode(ctx);
        if (owned != null) mode = owned;
        mode = net.yplo.mydm.core.ManagementMode.normalize(mode);
        boolean personal = net.yplo.mydm.core.ManagementMode.BYOD.equals(mode);
        JSONObject req = new JSONObject();
        req.put("token", token == null ? "" : token);
        if (ticket != null) req.put("signin_ticket", ticket);
        req.put("platform", "android");
        req.put("hostname", Build.MODEL);
        req.put("os_version", "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        req.put("agent_version", BuildConfig.VERSION_NAME);
        req.put("management_mode", mode);
        // The hardware serial lets the server replace this device's old record when it enrolls
        // again after a factory reset (device owners may read it; otherwise it's left out).
        if (!personal) net.yplo.mydm.agent.AgentApp.allowDeviceIds(ctx);
        if (!personal) try {
            String serial = Build.getSerial();
            if (serial != null && !serial.isEmpty() && !Build.UNKNOWN.equals(serial)) req.put("serial", serial);
        } catch (SecurityException ignored) {
            // not allowed on this device or profile
        }
        // Device identity key in the Keystore; the server issues the certificate from this CSR.
        try {
            req.put("csr", net.yplo.mydm.agent.net.DeviceIdentity.newKeyAndCsr(net.yplo.mydm.agent.net.DeviceIdentity.ALIAS));
        } catch (Exception e) {
            Log.w(TAG, "no Keystore key; enrolling with the bearer credential only", e);
        }
        SyncEngine.Response r = new HttpClient(url, pin, null).post("/device/v1/enroll", req);
        if (r.status == 403 && ticket == null && r.body != null && r.body.contains("\"signin_required\"")) throw new SigninRequired();
        if (r.status != 201) throw new IllegalStateException("enroll: HTTP " + r.status + " " + r.body);
        JSONObject e = new JSONObject(r.body);

        // Check the trust bundle before keeping anything (contract §7).
        TrustStore trust = new TrustStore(e.getString("tenant_id"), e.optJSONArray("trust_roots"));
        JSONObject km = e.optJSONObject("key_manifest");
        if (km == null) throw new IllegalStateException("server sent no key manifest; signing is not set up");
        trust.acceptManifest(Envelope.fromJson(km));

        // Device certificate chain: kept on the Keystore entry, used for mTLS from now on. The root
        // must be the one the QR pinned.
        JSONArray chain = e.optJSONArray("certificate_chain");
        if (chain != null && chain.length() > 0) {
            java.util.List<String> pems = new java.util.ArrayList<>();
            for (int i = 0; i < chain.length(); i++) pems.add(chain.getString(i));
            JSONArray roots = e.optJSONArray("root_cas");
            int own = pems.size();
            for (int i = 0; roots != null && i < roots.length(); i++) pems.add(roots.getString(i));
            java.util.List<java.security.cert.X509Certificate> certs = net.yplo.mydm.agent.net.DeviceIdentity.parsePems(pems);
            if (pin != null && !pin.isEmpty()) {
                boolean pinned = false;
                for (java.security.cert.X509Certificate c : certs) pinned |= B64.sha256Hex(c.getEncoded()).equalsIgnoreCase(pin);
                if (!pinned) throw new IllegalStateException("enrollment chain does not contain the pinned root CA");
            }
            // Any listed root may be the pinned one; only the first is kept with the key.
            if (certs.size() > own + 1) certs = new java.util.ArrayList<>(certs.subList(0, own + 1));
            net.yplo.mydm.agent.net.DeviceIdentity.storeChain(net.yplo.mydm.agent.net.DeviceIdentity.ALIAS, certs);
        }
        store.putSecret("credential", e.getString("device_credential").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String secret = e.optString("offline_secret", null);
        if (secret != null) store.putSecret("offline_secret", B64.decode(secret));
        JSONObject cfg = new JSONObject();
        cfg.put("server_url", url);
        if (pin != null) cfg.put("ca_sha256", pin);
        cfg.put("tenant_id", e.getString("tenant_id"));
        cfg.put("device_id", e.getString("device_id"));
        cfg.put("management_mode", mode);
        SyncEngine.State st = new SyncEngine.State();
        st.trust = trust;
        st.deviceId = e.getString("device_id");
        st.pollIntervalSecs = e.optLong("poll_interval_secs", 300);
        store.saveState(st);
        store.saveConfig(cfg);
        Log.i(TAG, "enrolled as " + st.deviceId);
        SyncJobService.schedulePeriodic(ctx);
        net.yplo.mydm.agent.AgentApp.startPush(ctx);
    }

    /** The mode Android says the agent runs in, or null when it is neither device nor profile owner. */
    static String ownerMode(Context ctx) {
        android.app.admin.DevicePolicyManager d = ctx.getSystemService(android.app.admin.DevicePolicyManager.class);
        if (!d.isDeviceOwnerApp(ctx.getPackageName()) && !d.isProfileOwnerApp(ctx.getPackageName())) return null;
        return net.yplo.mydm.agent.backend.DpcBackend.currentMode(ctx);
    }

    static String opt(JSONArray a) {
        return a == null ? "[]" : a.toString();
    }
}
