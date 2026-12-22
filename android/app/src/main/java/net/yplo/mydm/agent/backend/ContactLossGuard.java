// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.format.DateUtils;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.ui.Lang;
import net.yplo.mydm.agent.ui.Notifications;
import net.yplo.mydm.agent.ui.StatusActivity;
import net.yplo.mydm.core.ContactLoss;
import net.yplo.mydm.core.Helpdesk;
import net.yplo.mydm.core.LostMode;

/**
 * Notice and lock after a long time without contact ({@code mdm.contact_loss@1}, contract §57;
 * counting in core {@link ContactLoss}). {@code ContactLossJob} looks every few hours, with or
 * without a network, and a verified sync answer starts the count again. The lock is the lost-mode
 * screen without location reports, only on a fully managed phone and only when the phone holds an
 * offline secret: without one no code could open it.
 *
 * <p>Security path: a lock without an admin's command, and the ways out of it.
 */
public final class ContactLossGuard {
    private ContactLossGuard() {
    }

    private static String boot(Context ctx) {
        return String.valueOf(Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.BOOT_COUNT, -1));
    }

    private static long mono() {
        return SystemClock.elapsedRealtime() / 1000;
    }

    private static long wall() {
        return HttpClient.nowMs() / 1000;
    }

    /** The server's answer was verified: count from now on, and open the phone if this had locked it. */
    public static synchronized void contact(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        boolean told = ContactLoss.since(store.contactLoss()) >= 0;
        store.saveContactLoss(ContactLoss.contact(wall(), boot(ctx), mono(), wall()));
        if (told) Notifications.cancelNoContact(ctx);
        if (LostMode.contactLoss(store.lostMode())) LostModeManager.stop(ctx, "contact");
    }

    /** An offline code ended the lock: it stays off until the next contact. */
    static synchronized void released(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject st = store.contactLoss();
        if (st.length() > 0) store.saveContactLoss(st.put("released", true));
    }

    /** Count on, tell the person (again after a restart, which removes notifications) and lock when due. */
    public static synchronized void tick(Context ctx, boolean booted) {
        AgentStore store = AgentStore.get(ctx);
        if (!store.isEnrolled()) return;
        JSONObject st = store.contactLoss();
        if (st.length() == 0) st = ContactLoss.contact(lastSync(store), boot(ctx), mono(), wall());
        boolean told = ContactLoss.since(st) >= 0;
        ContactLoss.Stage stage = ContactLoss.step(st, boot(ctx), mono(), wall(), StatusActivity.setting(store, ContactLoss.SETTING));
        store.saveContactLoss(st);
        if (stage == ContactLoss.Stage.NONE) {
            if (told) Notifications.cancelNoContact(ctx);
            return;
        }
        if (!told || booted) Notifications.noContact(ctx, notice(ctx));
        if (stage == ContactLoss.Stage.LOCK && canUnlockOffline(store)) {
            Helpdesk desk = Helpdesk.from(StatusActivity.setting(store, "mdm.helpdesk"));
            LostModeManager.lockForLostContact(ctx, Lang.wrap(ctx).getString(R.string.contact_lock_body, date(ctx, st)),
                    desk == null ? null : desk.phone);
        }
    }

    private static long lastSync(AgentStore store) {
        try {
            return java.time.Instant.parse(store.status().getString("last_sync")).getEpochSecond();
        } catch (RuntimeException e) {
            return wall();
        }
    }

    static boolean canUnlockOffline(AgentStore store) {
        try {
            byte[] s = store.getSecret("offline_secret");
            return s != null && s.length > 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static String date(Context ctx, JSONObject st) {
        return DateUtils.formatDateTime(Lang.wrap(ctx), ContactLoss.since(st) * 1000,
                DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_YEAR);
    }

    /** What the person is told, or null while there is nothing to tell. */
    public static String notice(Context ctx) {
        JSONObject st = AgentStore.get(ctx).contactLoss();
        return ContactLoss.since(st) < 0 ? null : Lang.wrap(ctx).getString(R.string.contact_loss_body, date(ctx, st));
    }

    /** How the setting is reported: what this phone can't do is said, and never counts against it. */
    static PolicyBackend.Result result(AgentStore store, JSONObject value, boolean fullyManaged) {
        if (ContactLoss.lockAfterDays(value) < 0) return PolicyBackend.Result.of("compliant");
        if (!fullyManaged) return new PolicyBackend.Result("compliant", "notice only: locking needs a fully managed phone");
        if (!canUnlockOffline(store)) return new PolicyBackend.Result("compliant", "notice only: this phone has no offline secret, so no code could unlock it");
        return PolicyBackend.Result.of("compliant");
    }
}
