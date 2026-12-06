// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.PersistableBundle;

/**
 * Android 10+ provisioning asks the DPC which mode to set up. The QR's admin extras choose it
 * (docs/design/android-management-modes.md, "Build spec: work profiles"):
 * {@code m=cope_work_profile} → a work profile, which Android 11+ makes organization-owned when
 * the phone is provisioned from the QR; anything else → fully managed. Android 10 has no
 * organization-owned work profile, so a company phone is set up fully managed there instead.
 * (Personal phones start from the app's own setup screen, not here.)
 */
public final class GetProvisioningModeActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        PersistableBundle extras = getIntent().getParcelableExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE);
        String mode = extras == null ? null : extras.getString("management_mode", extras.getString("m"));
        boolean profile = "cope_work_profile".equals(mode) && Build.VERSION.SDK_INT >= 30;
        Intent result = new Intent();
        result.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_MODE,
                profile ? DevicePolicyManager.PROVISIONING_MODE_MANAGED_PROFILE
                        : DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE);
        if (extras != null) result.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        setResult(RESULT_OK, result);
        finish();
    }
}
