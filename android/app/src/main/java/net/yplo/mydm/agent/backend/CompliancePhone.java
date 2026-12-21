// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.UserManager;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.core.ComplianceFacts;
import net.yplo.mydm.core.KeyAttestation;
import net.yplo.mydm.core.ManagementMode;

import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;

/** The facts of compliance checks as Android tells them ({@link ComplianceFacts}, contract §55.2). Reads only. */
final class CompliancePhone implements ComplianceFacts.Phone {
    private static final String TAG = "mdm.compliance";
    private static final String KEY_ALIAS = "mydm-compliance-attestation";

    /** How the phone started can't change while it runs, so the hardware is asked once. */
    private static KeyAttestation started;

    private final Context ctx;
    private final DevicePolicyManager dpm;

    CompliancePhone(Context ctx) {
        this.ctx = ctx;
        this.dpm = ctx.getSystemService(DevicePolicyManager.class);
    }

    @Override
    public int sdk() {
        return Build.VERSION.SDK_INT;
    }

    @Override
    public String securityPatch() {
        return Build.VERSION.SECURITY_PATCH;
    }

    @Override
    public boolean screenLockSet() {
        return ctx.getSystemService(KeyguardManager.class).isDeviceSecure();
    }

    @Override
    public boolean screenLockSufficient() {
        return dpm.isActivePasswordSufficient();
    }

    @Override
    public long lockLimitMs() {
        return dpm.getMaximumTimeToLock(null);
    }

    @Override
    public long screenTimeoutMs() {
        return Settings.System.getLong(ctx.getContentResolver(), Settings.System.SCREEN_OFF_TIMEOUT, Integer.MAX_VALUE);
    }

    @Override
    public String encryption() {
        switch (dpm.getStorageEncryptionStatus()) {
            case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER: return "file_based";
            case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE: return "active";
            case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY: return "default_key";
            case DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED: return null;
            default: return "inactive";
        }
    }

    @Override
    public KeyAttestation attestation() {
        synchronized (CompliancePhone.class) {
            if (started == null) started = attest();
            return started;
        }
    }

    /** A throwaway key whose certificate says how the phone started; null without such hardware. */
    private static KeyAttestation attest() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            try {
                byte[] challenge = new byte[16];
                new SecureRandom().nextBytes(challenge);
                KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
                g.initialize(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setAttestationChallenge(challenge)
                        .build());
                g.generateKeyPair();
                List<X509Certificate> chain = new ArrayList<>();
                for (Certificate c : ks.getCertificateChain(KEY_ALIAS)) chain.add((X509Certificate) c);
                return KeyAttestation.of(chain);
            } finally {
                ks.deleteEntry(KEY_ALIAS);
            }
        } catch (Exception e) {
            Log.i(TAG, "no key attestation: " + e);
            return null;
        }
    }

    @Override
    public boolean developerOptions() {
        return global(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED);
    }

    @Override
    public boolean usbDebugging() {
        return global(Settings.Global.ADB_ENABLED);
    }

    private boolean global(String name) {
        return Settings.Global.getInt(ctx.getContentResolver(), name, 0) != 0;
    }

    @Override
    public Boolean restriction(String field) {
        switch (field) {
            case "cameraDisabled": return dpm.getCameraDisabled(null);
            case "screenCaptureDisabled": return dpm.getScreenCaptureDisabled(null);
            case "debuggingFeaturesAllowed": return !inForce(UserManager.DISALLOW_DEBUGGING_FEATURES);
            default:
                String r = DpcBackend.USER_RESTRICTIONS.get(field);
                if (r == null) return null;
                return inForce(r);
        }
    }

    /** In this profile, or set on the personal side of a company-owned phone. */
    private boolean inForce(String restriction) {
        if (ctx.getSystemService(UserManager.class).hasUserRestriction(restriction)) return true;
        if (!ManagementMode.COPE.equals(DpcBackend.currentMode(ctx))) return false;
        android.content.ComponentName admin = AdminReceiver.component(ctx);
        return dpm.getParentProfileInstance(admin).getUserRestrictions(admin).getBoolean(restriction);
    }

    @Override
    public String app(String packageName) {
        try {
            PackageInfo p = ctx.getPackageManager().getPackageInfo(packageName, 0);
            return p.versionName == null || p.versionName.isEmpty() ? "installed" : p.versionName;
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        }
    }
}
