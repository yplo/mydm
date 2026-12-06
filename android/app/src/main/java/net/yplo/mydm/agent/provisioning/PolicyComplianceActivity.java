// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.os.Bundle;
import android.os.PersistableBundle;

/**
 * Last provisioning step on Android 10+: switch a new work profile on, start enrollment with the
 * admin extras, then let setup finish.
 */
public final class PolicyComplianceActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        WorkProfileSetup.finishProfile(this);
        PersistableBundle extras = getIntent().getParcelableExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE);
        android.util.Log.i("mdm.enroll", "policy compliance step; admin extras " + (extras == null ? "missing" : "present"));
        if (extras != null) Enrollment.startFromExtras(this, extras);
        setResult(RESULT_OK);
        finish();
    }
}
