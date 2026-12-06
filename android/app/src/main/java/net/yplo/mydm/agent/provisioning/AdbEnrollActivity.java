// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.app.Activity;
import android.os.Bundle;

/**
 * Lab enrollment after {@code adb shell dpm set-device-owner}:
 * <pre>adb shell am start -n net.yplo.mydm.agent/.provisioning.AdbEnrollActivity \
 *   --es server_url http://10.0.2.2:8081 --es enroll_token mdmenr_… [--es ca_sha256 …]</pre>
 * The manifest guards it with android.permission.DUMP, which only the shell and system hold.
 */
public final class AdbEnrollActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String url = getIntent().getStringExtra("server_url");
        String token = getIntent().getStringExtra("enroll_token");
        String pin = getIntent().getStringExtra("ca_sha256");
        String mode = getIntent().getStringExtra("management_mode");
        Enrollment.startAsync(this, url, token, pin, mode == null ? "fully_managed" : mode);
        finish();
    }
}
