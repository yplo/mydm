// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.os.UserManager;

import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * {@code android.work_profile@1} (docs/design/android-management-modes.md, "Build spec: work
 * profiles"; contract §31): copy and paste and sharing between the work profile and the personal
 * side, work contacts on the personal side, the names Android shows for the profile, and on
 * company-owned phones how long the work profile may stay off. Only runs as profile owner. What
 * it changes is recorded with Android's value from before, so dropping the setting puts that back.
 */
final class WorkProfileManager {
    static final String STATE = "work_profile";
    private static final long DAY_MS = 24L * 3600 * 1000;

    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;

    WorkProfileManager(Context ctx, DevicePolicyManager dpm, ComponentName admin) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
    }

    PolicyBackend.Result apply(JSONObject v, JSONObject bs, boolean companyOwned) {
        if (!dpm.isProfileOwnerApp(ctx.getPackageName())) {
            return new PolicyBackend.Result("not_allowed", "needs a work profile");
        }
        JSONObject st = bs.optJSONObject(STATE);
        if (st == null) st = new JSONObject();
        JSONObject orig = st.optJSONObject("orig");
        if (orig == null) orig = new JSONObject();
        boolean changed = false;
        List<String> notes = new ArrayList<>();

        boolean noCopy = !"CROSS_PROFILE_COPY_PASTE_ALLOWED".equals(v.optString("crossProfileCopyPaste", "COPY_FROM_WORK_TO_PERSONAL_DISALLOWED"));
        changed |= restriction(UserManager.DISALLOW_CROSS_PROFILE_COPY_PASTE, noCopy, orig);

        String sharing = v.optString("crossProfileDataSharing", "CROSS_PROFILE_DATA_SHARING_ALLOWED");
        boolean noShareIn = "DATA_SHARING_FROM_PERSONAL_TO_WORK_DISALLOWED".equals(sharing) || "CROSS_PROFILE_DATA_SHARING_DISALLOWED".equals(sharing);
        changed |= restriction(UserManager.DISALLOW_SHARE_INTO_MANAGED_PROFILE, noShareIn, orig);

        boolean hideContacts = "SHOW_WORK_CONTACTS_IN_PERSONAL_PROFILE_DISALLOWED".equals(v.optString("showWorkContactsInPersonalProfile", ""));
        changed |= contacts(hideContacts, orig);

        boolean noBluetooth = v.optBoolean("bluetoothContactSharingDisabled", false);
        if (dpm.getBluetoothContactSharingDisabled(admin) != noBluetooth) {
            if (!orig.has("bluetooth")) orig.put("bluetooth", dpm.getBluetoothContactSharingDisabled(admin));
            dpm.setBluetoothContactSharingDisabled(admin, noBluetooth);
            changed = true;
        }

        String org = v.optString("organizationName", "");
        if (!org.isEmpty()) {
            CharSequence cur = dpm.getOrganizationName(admin);
            if (cur == null || !org.equals(cur.toString())) {
                if (!orig.has("organization")) orig.put("organization", cur == null ? "" : cur.toString());
                dpm.setOrganizationName(admin, org);
                changed = true;
            }
        }
        String name = v.optString("profileName", "");
        if (!name.isEmpty() && !name.equals(st.optString("profile_name"))) {
            dpm.setProfileName(admin, name);
            st.put("profile_name", name);
            changed = true;
        }

        int days = v.optInt("maxDaysWithWorkOff", 0);
        if (companyOwned && Build.VERSION.SDK_INT >= 30) {
            long want = days <= 0 ? 0 : Math.max(3, days) * DAY_MS;
            if (dpm.getManagedProfileMaximumTimeOff(admin) != want) {
                dpm.setManagedProfileMaximumTimeOff(admin, want);
                st.put("max_time_off", want > 0);
                changed = true;
            }
        } else if (days > 0) {
            notes.add("maxDaysWithWorkOff applies only to company-owned phones (Android 11+)");
        }

        st.put("orig", orig);
        bs.put(STATE, st);
        return new PolicyBackend.Result(changed ? "applied" : "compliant", notes.isEmpty() ? null : String.join("; ", notes));
    }

    /** Puts back what apply() changed when no policy asks for the setting any more. */
    void release(JSONObject bs) {
        JSONObject st = bs.optJSONObject(STATE);
        if (st == null || !dpm.isProfileOwnerApp(ctx.getPackageName())) return;
        JSONObject orig = st.optJSONObject("orig");
        if (orig != null) {
            for (String r : new String[] {UserManager.DISALLOW_CROSS_PROFILE_COPY_PASTE, UserManager.DISALLOW_SHARE_INTO_MANAGED_PROFILE}) {
                if (orig.has(r)) setRestriction(r, orig.getBoolean(r));
            }
            if (orig.has("contacts")) setContacts(orig.getBoolean("contacts"));
            if (orig.has("bluetooth")) dpm.setBluetoothContactSharingDisabled(admin, orig.getBoolean("bluetooth"));
            if (orig.has("organization")) {
                String o = orig.getString("organization");
                dpm.setOrganizationName(admin, o.isEmpty() ? null : o);
            }
        }
        if (st.optBoolean("max_time_off", false) && Build.VERSION.SDK_INT >= 30) {
            dpm.setManagedProfileMaximumTimeOff(admin, 0);
        }
        bs.remove(STATE);
    }

    private boolean restriction(String r, boolean on, JSONObject orig) {
        boolean cur = dpm.getUserRestrictions(admin).getBoolean(r);
        if (cur == on) return false;
        if (!orig.has(r)) orig.put(r, cur);
        setRestriction(r, on);
        return true;
    }

    private void setRestriction(String r, boolean on) {
        if (on) dpm.addUserRestriction(admin, r);
        else dpm.clearUserRestriction(admin, r);
    }

    @SuppressWarnings("deprecation")
    private boolean contacts(boolean hide, JSONObject orig) {
        boolean cur = dpm.getCrossProfileContactsSearchDisabled(admin) && dpm.getCrossProfileCallerIdDisabled(admin);
        if (cur == hide) return false;
        if (!orig.has("contacts")) orig.put("contacts", cur);
        setContacts(hide);
        return true;
    }

    @SuppressWarnings("deprecation")
    private void setContacts(boolean hide) {
        dpm.setCrossProfileContactsSearchDisabled(admin, hide);
        dpm.setCrossProfileCallerIdDisabled(admin, hide);
    }
}
