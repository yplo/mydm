// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.qr;

import android.content.ComponentName;
import android.content.Intent;
import android.os.PersistableBundle;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.Iterator;
import org.json.JSONObject;

/**
 * Lab tool for the QR provisioning spike (TODO.md phase 0): hands the provisioning JSON a QR code
 * carries to Android's managed provisioning exactly as the setup wizard does after scanning it,
 * as the trusted-source intent with typed extras, the admin extras as a PersistableBundle and the
 * QR trigger. Emulator images have no setup wizard with the six-tap QR scanner, so this stands in
 * for the camera; everything after the scan (Wi-Fi, the download from the local server, the
 * checksum, device owner or work profile, the agent's own enrollment) is Android's real path.
 *
 * <p>Run as root through app_process (the intent needs DISPATCH_PROVISIONING_MESSAGE, which only
 * root and system pass): {@code CLASSPATH=/data/local/tmp/qr.dex app_process /system/bin
 * net.yplo.mydm.qr.StartProvisioning /data/local/tmp/qr.json}. Never shipped in the agent.
 */
public final class StartProvisioning {
  static final String ACTION = "android.app.action.PROVISION_MANAGED_DEVICE_FROM_TRUSTED_SOURCE";
  static final String ADMIN_EXTRAS = "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE";
  static final String COMPONENT = "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME";
  static final String TRIGGER ="android.app.extra.PROVISIONING_TRIGGER";
  static final int TRIGGER_QR_CODE = 2;

  /**
   * A phone scanning a QR code is still in its setup wizard. The emulator has none and finishes
   * setup by itself at first boot; device policy keeps that in its own saved state, which putting
   * the setting back to 0 doesn't change, so provisioning would refuse with "Device already
   * provisioned". The test API forceUpdateUserSetupComplete (debuggable builds only) re-reads the
   * setting, which the test script has set to 0 first.
   */
  static void setupIncomplete() throws Exception {
    Object binder = Class.forName("android.os.ServiceManager")
        .getMethod("getService", String.class).invoke(null, "device_policy");
    Object dpm = Class.forName("android.app.admin.IDevicePolicyManager$Stub")
        .getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, binder);
    dpm.getClass().getMethod("forceUpdateUserSetupComplete", int.class).invoke(dpm, 0);
  }

  /**
   * Keeps the phone where a phone in its setup wizard is until the test script stops it: something
   * on the emulator image marks setup complete again while provisioning runs, and device policy
   * takes that up at once, so the hand-over failed with "Device already provisioned". A real setup
   * wizard leaves both flags at 0 until its own last screen.
   */
  static void hold() throws Exception {
    while (true) {
      Runtime.getRuntime().exec(new String[] {"settings", "put", "global", "device_provisioned", "0"}).waitFor();
      Runtime.getRuntime().exec(new String[] {"settings", "put", "secure", "user_setup_complete", "0"}).waitFor();
      setupIncomplete();
      Thread.sleep(1000);
    }
  }

  public static void main(String[] args) throws Exception {
    if (args.length > 0 && args[0].equals("--hold")) {
      hold();
      return;
    }
    if (args.length > 0 && args[0].equals("--finalize")) {
      finalizeProvisioning();
      return;
    }
    JSONObject qr = new JSONObject(read(args[0]));
    Intent intent = new Intent(ACTION);
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    intent.putExtra(TRIGGER, TRIGGER_QR_CODE);
    for (Iterator<String> it = qr.keys(); it.hasNext(); ) {
      String key = it.next();
      Object v = qr.get(key);
      if (key.equals(ADMIN_EXTRAS)) {
        intent.putExtra(key, bundle((JSONObject) v));
      } else if (key.equals(COMPONENT)) {
        // The QR carries "pkg/.Class"; the setup wizard hands managed provisioning a ComponentName.
        intent.putExtra(key, ComponentName.unflattenFromString(String.valueOf(v)));
      } else if (v instanceof Boolean) {
        intent.putExtra(key, (Boolean) v);
      } else if (v instanceof Integer) {
        intent.putExtra(key, (Integer) v);
      } else if (v instanceof Long) {
        intent.putExtra(key, (Long) v);
      } else {
        intent.putExtra(key, String.valueOf(v));
      }
    }
    setupIncomplete();
    System.out.println("user setup marked incomplete");
    start(intent);
  }

  /**
   * What a phone's setup wizard does at its end: mark setup complete and send
   * PROVISION_FINALIZATION, after which managed provisioning hands the admin extras to the DPC
   * (ADMIN_POLICY_COMPLIANCE, PROFILE_PROVISIONING_COMPLETE). Without it a provisioning started
   * during setup stays at "pre-finalization" and the DPC never hears of its extras.
   */
  static void finalizeProvisioning() throws Exception {
    Runtime.getRuntime().exec(new String[] {"settings", "put", "secure", "user_setup_complete", "1"}).waitFor();
    Runtime.getRuntime().exec(new String[] {"settings", "put", "global", "device_provisioned", "1"}).waitFor();
    Intent intent = new Intent("android.app.action.PROVISION_FINALIZATION");
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    start(intent);
  }

  static void start(Intent intent) throws Exception {
    Object am = Class.forName("android.app.ActivityManager").getMethod("getService").invoke(null);
    Method start = null;
    for (Method m : am.getClass().getMethods()) {
      if (m.getName().equals("startActivityAsUser") && m.getParameterTypes().length == 11) {
        start = m;
      }
    }
    if (start == null) throw new IllegalStateException("no startActivityAsUser with 11 parameters");
    Object res = null;
    for (String pkg : new String[] {"com.android.shell", "android"}) {
      try {
        res = start.invoke(am, null, pkg, intent, null, null, null, 0, 0, null, null, 0);
        break;
      } catch (java.lang.reflect.InvocationTargetException e) {
        System.err.println("as " + pkg + ": " + e.getCause());
      }
    }
    // ActivityManager.START_SUCCESS = 0; negative values are errors.
    System.out.println("start result: " + res);
  }

  static PersistableBundle bundle(JSONObject o) throws Exception {
    PersistableBundle b = new PersistableBundle();
    for (Iterator<String> it = o.keys(); it.hasNext(); ) {
      String key = it.next();
      Object v = o.get(key);
      if (v instanceof Boolean) b.putBoolean(key, (Boolean) v);
      else if (v instanceof Integer) b.putInt(key, (Integer) v);
      else if (v instanceof Long) b.putLong(key, (Long) v);
      else b.putString(key, String.valueOf(v));
    }
    return b;
  }

  static String read(String path) throws Exception {
    try (InputStream in = new FileInputStream(path)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buf = new byte[4096];
      for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
      return out.toString("UTF-8");
    }
  }
}
