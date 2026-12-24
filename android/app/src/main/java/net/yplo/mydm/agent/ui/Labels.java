// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.Context;

import net.yplo.mydm.agent.R;

import java.time.Duration;
import java.time.Instant;

/**
 * Plain-language names for setting types and states, the same words as the Windows and Linux tray
 * (mdm_core::local::setting_title, mdm-ui-core text.rs), in the agent's language (res/values*).
 */
final class Labels {
    private Labels() {}

    static String settingTitle(Context c, String type) {
        String base = type.contains("@") ? type.substring(0, type.indexOf('@')) : type;
        int id;
        switch (base) {
            case "android.password": id = R.string.setting_android_password; break;
            case "android.screen_lock": id = R.string.setting_android_screen_lock; break;
            case "android.restrictions": id = R.string.setting_android_restrictions; break;
            case "android.system_update": id = R.string.setting_android_system_update; break;
            case "android.wifi": id = R.string.setting_android_wifi; break;
            case "android.time": id = R.string.setting_android_time; break;
            case "android.usb": id = R.string.setting_android_usb; break;
            case "android.ca_certificate": id = R.string.setting_android_ca_certificate; break;
            case "android.applications": id = R.string.setting_android_applications; break;
            case "android.kiosk": id = R.string.setting_android_kiosk; break;
            case "android.kiosk_home": id = R.string.setting_android_kiosk_home; break;
            case "android.branding": id = R.string.setting_android_branding; break;
            case "mdm.kiosk_unlock": id = R.string.setting_mdm_kiosk_unlock; break;
            case "mdm.agent_config": id = R.string.setting_mdm_agent_config; break;
            case "mdm.agent_ui": id = R.string.setting_mdm_agent_ui; break;
            case "mdm.helpdesk": id = R.string.setting_mdm_helpdesk; break;
            case "mdm.content_sources": id = R.string.setting_mdm_content_sources; break;
            case "android.user_sync": id = R.string.setting_android_user_sync; break;
            case "mdm.disk_encryption": id = R.string.setting_mdm_disk_encryption; break;
            case "android.app_control": id = R.string.setting_android_app_control; break;
            case "android.play_app": id = R.string.setting_android_play_app; break;
            case "android.user_signin": id = R.string.setting_android_user_signin; break;
            case "android.web_app": id = R.string.setting_android_web_app; break;
            case "android.work_profile": id = R.string.setting_android_work_profile; break;
            case "mdm.install_plan": id = R.string.setting_mdm_install_plan; break;
            case "mdm.offline_codes": id = R.string.setting_mdm_offline_codes; break;
            case "mdm.contact_loss": id = R.string.setting_mdm_contact_loss; break;
            case "mdm.signed_time": id = R.string.setting_mdm_signed_time; break;
            case "mdm.location": id = R.string.setting_mdm_location; break;
            case "mdm.update_schedule": id = R.string.setting_mdm_update_schedule; break;
            case "mdm.device_naming": id = R.string.setting_mdm_device_naming; break;
            case "mdm.removal_request": id = R.string.setting_mdm_removal_request; break;
            case "mdm.install_prompts": id = R.string.setting_mdm_install_prompts; break;
            case "mdm.server_access": id = R.string.setting_mdm_server_access; break;
            case "mdm.network_recovery": id = R.string.setting_mdm_network_recovery; break;
            case "mdm.download_rules": id = R.string.setting_mdm_download_rules; break;
            case "android.compliance_profile": id = R.string.setting_android_compliance_profile; break;
            case "mdm.agent_storage": id = R.string.setting_mdm_agent_storage; break;
            default: return type;
        }
        return c.getString(id);
    }

    static Ui.Tone stateTone(String state) {
        switch (state) {
            case "compliant":
            case "applied": return Ui.Tone.GOOD;
            case "failed":
            case "not_allowed": return Ui.Tone.ATTENTION;
            case "pending": return Ui.Tone.BUSY;
            default: return Ui.Tone.OFF;
        }
    }

    static String stateLabel(Context c, String state) {
        switch (state) {
            case "compliant":
            case "applied": return c.getString(R.string.state_ok);
            case "failed": return c.getString(R.string.state_attention);
            case "not_allowed": return c.getString(R.string.state_not_allowed);
            case "pending": return c.getString(R.string.state_pending);
            case "unsupported": return c.getString(R.string.state_unsupported);
            default: return c.getString(R.string.state_unknown);
        }
    }

    static boolean needsAttention(String state) {
        return "failed".equals(state) || "not_allowed".equals(state);
    }

    static String ago(Context c, Instant t, Instant now) {
        long s = Math.max(0, Duration.between(t, now).getSeconds());
        if (s < 45) return c.getString(R.string.ago_now);
        if (s < 5400) return plural(c, R.plurals.ago_minutes, (s + 30) / 60);
        if (s < 129_600) return plural(c, R.plurals.ago_hours, (s + 1800) / 3600);
        return plural(c, R.plurals.ago_days, (s + 43_200) / 86_400);
    }

    static String plural(Context c, int id, long n) {
        int i = (int) Math.min(n, Integer.MAX_VALUE);
        return c.getResources().getQuantityString(id, i, i);
    }
}
