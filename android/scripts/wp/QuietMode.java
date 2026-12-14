// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.wp;

import java.lang.reflect.Method;

/**
 * Lab tool for the work profile follow-ups (docs/design/android-work-profile-follow-ups.md, part 1):
 * turns a work profile's work apps off or on, as the person does from the quick settings tile. The
 * shell has no command for it, so this calls the user service's hidden requestQuietModeEnabled
 * through app_process as the shell user, which holds MODIFY_QUIET_MODE (as root the
 * package check fails): {@code CLASSPATH=/data/local/tmp/wp.dex app_process /system/bin
 * net.yplo.mydm.wp.QuietMode <user id> on|off}. Never shipped in the agent.
 */
public final class QuietMode {
  public static void main(String[] args) throws Exception {
    int user = Integer.parseInt(args[0]);
    boolean quiet = "on".equals(args[1]);
    Object binder = Class.forName("android.os.ServiceManager")
        .getMethod("getService", String.class).invoke(null, "user");
    Object um = Class.forName("android.os.IUserManager$Stub")
        .getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, binder);
    for (Method m : um.getClass().getMethods()) {
      if (!m.getName().equals("requestQuietModeEnabled")) continue;
      Class<?>[] p = m.getParameterTypes();
      Object r;
      if (p.length == 5) r = m.invoke(um, "com.android.shell", quiet, user, null, 0);
      else if (p.length == 4) r = m.invoke(um, "com.android.shell", quiet, user, null);
      else continue;
      System.out.println("quiet mode " + (quiet ? "on" : "off") + " for user " + user + ": " + r);
      return;
    }
    throw new IllegalStateException("no requestQuietModeEnabled on this Android");
  }
}
