// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.PersistableBundle;

/**
 * Android 10+ provisioning asks the DPC which mode to set up. The QR's admin extras choose it:
 * {@code management_mode=cope_work_profile} → managed profile on a company-owned device, anything
 * else → fully managed device. (BYOD work profiles start from the company portal, not here.)
 */
public final class GetProvisioningModeActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        PersistableBundle extras = getIntent().getParcelableExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE);
        String mode = extras == null ? null : extras.getString("management_mode");
        Intent result = new Intent();
        result.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_MODE,
                "cope_work_profile".equals(mode)
                        ? DevicePolicyManager.PROVISIONING_MODE_MANAGED_PROFILE
                        : DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE);
        if (extras != null) result.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        setResult(RESULT_OK, result);
        finish();
    }
}
