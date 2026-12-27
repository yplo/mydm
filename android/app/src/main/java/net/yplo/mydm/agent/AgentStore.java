// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.B64;
import net.yplo.mydm.core.SyncEngine;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Agent state on the device. Non-secret state (trust store, held manifests and policies, seen
 * commands) is JSON in no-backup storage. Secrets (device credential, offline secret) are AES-GCM
 * sealed under a hardware-backed Android Keystore key where the device has one
 * (ARCHITECTURE.md §8.3).
 */
public final class AgentStore {
    private static final String KEY_ALIAS = "mdm-state-key";
    private static AgentStore instance;

    private final File dir;
    private JSONObject config; // server_url, ca_sha256, tenant_id, device_id, management_mode

    private AgentStore(Context c) {
        dir = c.getApplicationContext().getNoBackupFilesDir();
        config = readJson("config.json");
    }

    public static synchronized AgentStore get(Context c) {
        if (instance == null) instance = new AgentStore(c);
        return instance;
    }

    public synchronized boolean isEnrolled() {
        return config != null && config.has("device_id") && new File(dir, "credential.bin").exists();
    }

    public synchronized JSONObject config() {
        return config == null ? new JSONObject() : new JSONObject(config.toString());
    }

    public synchronized void saveConfig(JSONObject c) {
        writeAtomic("config.json", c.toString().getBytes(StandardCharsets.UTF_8));
        config = c;
    }

    public synchronized SyncEngine.State loadState() {
        JSONObject s = readJson("state.json");
        return s == null ? null : SyncEngine.State.fromJson(s);
    }

    public synchronized void saveState(SyncEngine.State s) {
        writeAtomic("state.json", s.toJson().toString().getBytes(StandardCharsets.UTF_8));
    }

    /** Free-form JSON the backends keep (e.g. restrictions the agent set, to undo them later). */
    public synchronized JSONObject backendState() {
        JSONObject s = readJson("backend.json");
        return s == null ? new JSONObject() : s;
    }

    public synchronized void saveBackendState(JSONObject s) {
        writeAtomic("backend.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    public synchronized void putSecret(String name, byte[] value) throws Exception {
        writeAtomic(name + ".bin", seal(value));
    }

    public synchronized void deleteSecret(String name) {
        new File(dir, name + ".bin").delete();
    }

    public synchronized byte[] getSecret(String name) throws Exception {
        File f = new File(dir, name + ".bin");
        if (!f.exists()) return null;
        return open(Files.readAllBytes(f.toPath()));
    }

    /**
     * The personal side's work profile notices (docs/design/android-work-profile-follow-ups.md,
     * parts 1 and 3): server, pin, whether the profile was seen, the last notice sent. The key
     * itself is the sealed secret {@code notice_key}. Never makes this copy count as enrolled.
     */
    public synchronized JSONObject noticeState() {
        JSONObject s = readJson("notices.json");
        return s == null ? new JSONObject() : s;
    }

    public synchronized void saveNoticeState(JSONObject s) {
        writeAtomic("notices.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    public synchronized void clearNoticeState() {
        new File(dir, "notices.json").delete();
        deleteSecret("notice_key");
    }

    /** Location reports waiting to be sent and when the last one was made (contract §42). */
    public synchronized JSONObject locationState() {
        JSONObject s = readJson("locations.json");
        return s == null ? new JSONObject() : s;
    }

    public synchronized void saveLocationState(JSONObject s) {
        writeAtomic("locations.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** Lost mode (contract §42.2): kept in its own file so it survives a restart. */
    public synchronized JSONObject lostMode() {
        JSONObject s = readJson("lost_mode.json");
        return s == null ? new JSONObject() : s;
    }

    public synchronized void saveLostMode(JSONObject s) {
        writeAtomic("lost_mode.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** The app store's history (contract §72, core {@code InstallHistory}); empty before the first look. */
    public synchronized JSONObject installHistory() {
        JSONObject s = readJson("install_history.json");
        return s == null ? new JSONObject() : s;
    }

    public synchronized void saveInstallHistory(JSONObject s) {
        writeAtomic("install_history.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** The time since the last contact (contract §57, core {@code ContactLoss}); empty before the first look. */
    public synchronized JSONObject contactLoss() {
        JSONObject s = readJson("contact_loss.json");
        return s == null ? new JSONObject() : s;
    }

    public synchronized void saveContactLoss(JSONObject s) {
        writeAtomic("contact_loss.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    public synchronized JSONObject pendingEnrollment() {
        return readJson("pending_enroll.json");
    }

    public synchronized void savePendingEnrollment(JSONObject p) {
        writeAtomic("pending_enroll.json", p.toString().getBytes(StandardCharsets.UTF_8));
    }

    public synchronized void clearPendingEnrollment() {
        //noinspection ResultOfMethodCallIgnored
        new File(dir, "pending_enroll.json").delete();
        //noinspection ResultOfMethodCallIgnored
        new File(dir, "pending_token.bin").delete();
    }

    /** Queue a device event (offline unlock attempts…) for the next compliance report. */
    public synchronized void queueEvent(String type, java.time.Instant at, JSONObject data) {
        JSONObject q = readJson("events.json");
        if (q == null) q = new JSONObject().put("events", new com.github.openjson.JSONArray());
        com.github.openjson.JSONArray a = q.getJSONArray("events");
        if (a.length() >= 1000) a.remove(0); // storage budget: keep the newest 1000
        a.put(new JSONObject().put("type", type).put("at", at.toString()).put("data", data));
        writeAtomic("events.json", q.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** Queued events, oldest first. */
    public synchronized com.github.openjson.JSONArray events() {
        JSONObject q = readJson("events.json");
        return q == null ? new com.github.openjson.JSONArray() : q.getJSONArray("events");
    }

    /** Drop the first {@code n} events after they were delivered. */
    public synchronized void dropEvents(int n) {
        com.github.openjson.JSONArray a = events();
        com.github.openjson.JSONArray rest = new com.github.openjson.JSONArray();
        for (int i = n; i < a.length(); i++) rest.put(a.get(i));
        writeAtomic("events.json", new JSONObject().put("events", rest).toString().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * What the status screen shows (PLAN.md, "Optional settings view"): last attempt and success,
     * the last error, and each setting's state from the last report. Never holds a secret.
     */
    public synchronized JSONObject status() {
        JSONObject s = readJson("status.json");
        return s == null ? new JSONObject() : s;
    }

    /** A round started ({@code settings} null) or finished: merged into status.json. */
    public synchronized void recordRound(java.time.Instant at, String error, com.github.openjson.JSONArray settings) {
        JSONObject s = status();
        s.put("last_attempt", at.toString());
        if (error == null) {
            s.put("last_sync", at.toString());
            s.remove("last_error");
            s.remove(REENROLL_SINCE);
        } else {
            error = net.yplo.mydm.core.DeviceAddress.shownIn(error);
            s.put("last_error", error.length() > 300 ? error.substring(0, 300) : error);
        }
        if (settings != null) {
            s.put("settings", settings);
            s.put("checked_at", at.toString());
        }
        writeAtomic("status.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Since when the server refuses to renew the expired certificate (the grace window is over), so
     * only enrolling again helps; gone after the next full round.
     */
    public static final String REENROLL_SINCE = "reenroll_since";

    /** True when this is new, so the person is told once. */
    public synchronized boolean markReenrollNeeded(java.time.Instant at) {
        JSONObject s = status();
        if (s.has(REENROLL_SINCE)) return false;
        s.put(REENROLL_SINCE, at.toString());
        writeAtomic("status.json", s.toString().getBytes(StandardCharsets.UTF_8));
        return true;
    }

    /** What the last look at the installed apps found (core {@code Provenance}); empty before it. */
    public synchronized JSONObject provenance() {
        JSONObject s = readJson("app-provenance.json");
        return s == null ? new JSONObject() : s;
    }

    public synchronized void saveProvenance(JSONObject s) {
        writeAtomic("app-provenance.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** Removal requests: the server's answer and a running notice (RemovalManager); never null. */
    public synchronized JSONObject removal() {
        JSONObject s = readJson("removal.json");
        return s != null ? s : new JSONObject();
    }

    public synchronized void saveRemoval(JSONObject s) {
        writeAtomic("removal.json", s.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** After an offline code was used the secret must be rotated (PLAN.md key inventory). */
    public synchronized void markOfflineSecretUsed() {
        JSONObject c = config();
        c.put("offline_secret_used", true);
        saveConfig(c);
    }

    /** Forget everything (after unenroll). */
    public synchronized void clear() {
        for (String n : new String[]{"config.json", "state.json", "backend.json", "credential.bin", "offline_secret.bin", "breakglass.bin", "pending_enroll.json", "pending_token.bin", "events.json", "status.json", "app-provenance.json", "locations.json", "lost_mode.json", "contact_loss.json", "removal.json", "install_history.json"}) {
            //noinspection ResultOfMethodCallIgnored
            new File(dir, n).delete();
        }
        config = null;
    }

    private JSONObject readJson(String name) {
        File f = new File(dir, name);
        if (!f.exists()) return null;
        try {
            return new JSONObject(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    private void writeAtomic(String name, byte[] data) {
        File tmp = new File(dir, name + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(data);
            out.getFD().sync();
        } catch (Exception e) {
            throw new IllegalStateException("cannot write " + name, e);
        }
        if (!tmp.renameTo(new File(dir, name))) throw new IllegalStateException("cannot replace " + name);
    }

    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return g.generateKey();
    }

    private static byte[] seal(byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain);
        byte[] out = new byte[1 + iv.length + ct.length];
        out[0] = (byte) iv.length;
        System.arraycopy(iv, 0, out, 1, iv.length);
        System.arraycopy(ct, 0, out, 1 + iv.length, ct.length);
        return out;
    }

    private static byte[] open(byte[] sealed) throws Exception {
        int ivLen = sealed[0];
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, sealed, 1, ivLen));
        return c.doFinal(sealed, 1 + ivLen, sealed.length - 1 - ivLen);
    }

    public static String hex(byte[] b) {
        return B64.hex(b);
    }
}
