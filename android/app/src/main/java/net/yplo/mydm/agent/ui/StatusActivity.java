// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.progressindicator.LinearProgressIndicator;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.backend.RemovalManager;
import net.yplo.mydm.agent.backend.SigninManager;
import net.yplo.mydm.agent.BuildConfig;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.Helpdesk;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.RemovalRequests;
import net.yplo.mydm.core.SyncEngine;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * The agent's home screen (PLAN.md, "Optional settings view and app store"): whether the device
 * meets the organization's policy, when it last synced, each setting's state, and this device's
 * details, with "Sync now" and "App store" when the admin allows them (mdm.agent_ui@1). Read-only:
 * nothing here changes a setting, and no secret is ever shown.
 *
 * <p>Material 3 layout by window size: one column on phones (activity_status), two panes in
 * landscape and on tablets (activity_status_two_pane: status and this device beside the settings).
 */
public final class StatusActivity extends AgentActivity {
    private LinearLayout main;
    private LinearLayout side;
    private LinearLayout extra;
    private final Handler handler = new Handler(Looper.getMainLooper());
    /** Refresh every second until this time while a sync the user asked for runs. */
    private long watchUntil;
    private String attemptBefore;
    /** The round the screen shows: one that ends in the background redraws it. */
    private String shownRound;
    /** The first render after the screen comes to the front starts at the top of every pane. */
    private boolean opened;
    /** Redraws the Downloads card when the person's pause ends while the screen is open. */
    private final PauseEndWatch pauseWatch = new PauseEndWatch(this, this::render);

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContent(R.layout.activity_status, false);
        ((com.google.android.material.appbar.MaterialToolbar) findViewById(R.id.toolbar)).setTitle(R.string.brand);
        main = findViewById(R.id.pane_main);
        side = findViewById(R.id.pane_side);
        extra = findViewById(R.id.pane_extra);
    }

    @Override
    protected void onResume() {
        super.onResume();
        opened = true;
        render();
        pauseWatch.start();
        handler.postDelayed(this::watchRounds, 3000);
    }

    /** Redraw when a background round has ended, so an open screen never shows an old state. */
    private void watchRounds() {
        if (watchUntil == 0 && !java.util.Objects.equals(shownRound, AgentStore.get(this).status().optString("last_attempt", null))) render();
        handler.postDelayed(this::watchRounds, 3000);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacksAndMessages(null);
        pauseWatch.stop();
    }

    private void tick() {
        String attemptNow = AgentStore.get(this).status().optString("last_attempt", null);
        boolean done = !SyncJobService.running && !java.util.Objects.equals(attemptBefore, attemptNow);
        if (done || System.currentTimeMillis() >= watchUntil) watchUntil = 0;
        render();
        if (watchUntil > 0) handler.postDelayed(this::tick, 1000);
    }

    private void syncNow() {
        attemptBefore = AgentStore.get(this).status().optString("last_attempt", null);
        SyncJobService.syncNow(this);
        watchUntil = System.currentTimeMillis() + 60_000;
        render();
        handler.postDelayed(this::tick, 1000);
    }

    /** The person paused or resumed: redraw, and time the redraw at the new pause's end. */
    private void pauseChanged() {
        render();
        pauseWatch.start();
    }

    private void render() {
        main.removeAllViews();
        side.removeAllViews();
        extra.removeAllViews();
        AgentStore store = AgentStore.get(this);
        boolean enrolled = store.isEnrolled();
        JSONObject status = store.status();
        shownRound = status.optString("last_attempt", null);
        JSONObject ui = agentUi(store);
        boolean syncing = SyncJobService.running || watchUntil > System.currentTimeMillis();
        List<JSONObject> settings = new ArrayList<>();
        JSONArray a = status.optJSONArray("settings");
        for (int i = 0; a != null && i < a.length(); i++) {
            JSONObject x = a.getJSONObject(i);
            // The agent's own settings (schedule, this screen) mean nothing to users.
            if (x.optString("type").startsWith("mdm.agent_") && !Labels.needsAttention(x.optString("state"))) continue;
            settings.add(x);
        }

        // Status card
        int attention = 0;
        for (JSONObject s : settings) if (Labels.needsAttention(s.optString("state"))) attention++;
        Ui.Tone tone;
        String head;
        String sub;
        Instant now = Instant.now();
        DevicePolicyManager owner = getSystemService(DevicePolicyManager.class);
        boolean managesSomething = owner.isDeviceOwnerApp(getPackageName()) || owner.isProfileOwnerApp(getPackageName());
        // Personal side of a phone whose work profile holds the agent's working copy.
        boolean workCopy = !enrolled && !managesSomething && net.yplo.mydm.agent.provisioning.WorkProfileSetup.workCopy(this) != null;
        if (workCopy) {
            tone = Ui.Tone.GOOD;
            head = getString(R.string.wp_personal_head);
            sub = getString(R.string.wp_personal_sub);
        } else if (!enrolled) {
            tone = Ui.Tone.OFF;
            head = getString(R.string.status_not_managed);
            sub = store.pendingEnrollment() != null
                    ? getString(R.string.status_enroll_waiting)
                    : managesSomething ? getString(R.string.status_ask_it) : getString(R.string.wp_setup_offer);
        } else {
            // Having to enroll again says more than no contact.
            String noContact = status.has(AgentStore.REENROLL_SINCE) ? null
                    : net.yplo.mydm.agent.backend.ContactLossGuard.notice(this);
            if (syncing) {
                tone = Ui.Tone.BUSY;
                head = getString(R.string.status_syncing);
            } else if (status.has(AgentStore.REENROLL_SINCE)) {
                tone = Ui.Tone.ATTENTION;
                head = getString(R.string.reenroll_title);
            } else if (noContact != null) {
                tone = Ui.Tone.ATTENTION;
                head = getString(R.string.contact_loss_title);
            } else if (!status.has("checked_at")) {
                tone = Ui.Tone.BUSY;
                head = getString(R.string.status_checking);
            } else if (attention > 0) {
                tone = Ui.Tone.ATTENTION;
                head = Labels.plural(this, R.plurals.status_attention, attention);
            } else {
                tone = Ui.Tone.GOOD;
                head = getString(R.string.status_good);
            }
            String last = status.has("last_sync") ? Labels.ago(this, Instant.parse(status.getString("last_sync")), now) : getString(R.string.status_never);
            sub = status.has(AgentStore.REENROLL_SINCE)
                    ? getString(R.string.reenroll_body) + " " + getString(R.string.status_last_sync, last)
                    : noContact != null ? noContact
                    : status.has("last_error")
                    ? getString(R.string.status_offline, last)
                    : getString(R.string.status_last_sync, last);
        }
        LinearLayout hero = Ui.card(main);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.addView(Ui.badge(this, tone, 64));
        LinearLayout words = Ui.column(this);
        words.setPadding(Ui.dp(this, 16), 0, 0, 0);
        TextView headline = Ui.headline(this, head);
        headline.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        words.addView(headline);
        TextView subline = Ui.text(this, sub, false);
        subline.setPadding(0, Ui.dp(this, 4), 0, 0);
        words.addView(subline);
        top.addView(words, Ui.weight(1));
        hero.addView(top);
        // Location reports (contract §42.1, "show_indicator"): the person is told.
        if (enrolled && net.yplo.mydm.agent.location.LocationReporter.indicator(this)) {
            TextView loc = Ui.text(this, getString(R.string.location_indicator), false);
            loc.setPadding(0, Ui.dp(this, 12), 0, 0);
            hero.addView(loc);
        }
        // Games are what people do for fun, so the phone says when they are reported.
        if (enrolled && net.yplo.mydm.agent.sync.Inventory.reportsGames(this)) {
            TextView games = Ui.text(this, getString(R.string.games_indicator), false);
            games.setPadding(0, Ui.dp(this, 12), 0, 0);
            hero.addView(games);
        }
        if (syncing) {
            LinearProgressIndicator bar = new LinearProgressIndicator(this);
            bar.setIndeterminate(true);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.topMargin = Ui.dp(this, 16);
            hero.addView(bar, lp);
        }
        if (!enrolled && store.pendingEnrollment() == null) {
            MaterialButton b2 = null;
            if (workCopy) {
                b2 = Ui.button(this, getString(R.string.wp_open_work_app), Ui.ButtonStyle.FILLED, R.drawable.ic_work);
                b2.setOnClickListener(v -> net.yplo.mydm.agent.provisioning.WorkProfileSetup.openWorkCopy(this));
            } else if (!managesSomething) {
                b2 = Ui.button(this, getString(R.string.wp_setup_button), Ui.ButtonStyle.TONAL, R.drawable.ic_work);
                b2.setOnClickListener(v -> startActivity(new Intent(this, WorkProfileSetupActivity.class)));
            }
            if (b2 != null) {
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                lp.topMargin = Ui.dp(this, 16);
                hero.addView(b2, lp);
            }
        }
        if (enrolled) {
            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setPadding(0, Ui.dp(this, 16), 0, 0);
            if (ui.optBoolean("show_sync_button", true)) {
                MaterialButton sync = Ui.button(this, getString(syncing ? R.string.syncing : R.string.sync_now), Ui.ButtonStyle.FILLED, R.drawable.ic_refresh);
                sync.setEnabled(!syncing);
                sync.setOnClickListener(v -> syncNow());
                actions.addView(sync);
            }
            if (ui.optBoolean("show_app_store", true)) {
                MaterialButton storeBtn = Ui.button(this, getString(R.string.app_store), Ui.ButtonStyle.TONAL, R.drawable.ic_storefront);
                storeBtn.setOnClickListener(v -> startActivity(new Intent(this, StoreActivity.class)));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                lp.leftMargin = Ui.dp(this, 8);
                actions.addView(storeBtn, lp);
            }
            if (actions.getChildCount() > 0) hero.addView(actions);
            // android.user_sync@1: the person's synced logins and tokens.
            if (SyncActivity.offered(this)) {
                MaterialButton mine = Ui.button(this, getString(R.string.usersync_title), Ui.ButtonStyle.TEXT, R.drawable.ic_key);
                mine.setOnClickListener(v -> startActivity(new Intent(this, SyncActivity.class)));
                // As wide as its label, so the icon stays next to it.
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                lp.topMargin = Ui.dp(this, 8);
                hero.addView(mine, lp);
            }
            // android.user_signin@1 with offer "always": a shared device passes to the next person.
            JSONObject signin = setting(store, "android.user_signin");
            if (signin != null && signin.optBoolean("enabled", true)
                    && "always".equals(signin.optString("offer"))
                    && store.backendState().has(SigninManager.SIGNED_IN)) {
                MaterialButton other = Ui.button(this, getString(R.string.signin_switch), Ui.ButtonStyle.TEXT, R.drawable.ic_person);
                other.setOnClickListener(v -> confirmSwitchPerson());
                hero.addView(other);
            }
        }

        // Settings
        if (enrolled && !settings.isEmpty() && !"off".equals(ui.optString("show_settings", "basic"))) {
            settings.sort((x, y) -> {
                int ax = rank(x.optString("state"));
                int ay = rank(y.optString("state"));
                if (ax != ay) return ax - ay;
                return Labels.settingTitle(this, x.optString("type")).compareTo(Labels.settingTitle(this, y.optString("type")));
            });
            side.addView(Ui.section(this, getString(R.string.section_settings)));
            LinearLayout card = Ui.card(side);
            for (int i = 0; i < settings.size(); i++) {
                if (i > 0) card.addView(Ui.divider(this));
                card.addView(settingRow(settings.get(i)));
            }
        }

        // This device
        extra.addView(Ui.section(this, getString(R.string.section_device)));
        LinearLayout dev = Ui.card(extra);
        JSONObject cfg = store.config();
        DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
        String mode = net.yplo.mydm.agent.backend.DpcBackend.currentMode(this);
        String role = getString(dpm.isDeviceOwnerApp(getPackageName()) ? R.string.role_fully_managed
                : !dpm.isProfileOwnerApp(getPackageName()) ? R.string.role_not_managed
                : net.yplo.mydm.core.ManagementMode.COPE.equals(mode) ? R.string.role_work_profile_company
                : R.string.role_work_profile);
        dev.addView(Ui.keyValue(this, R.drawable.ic_smartphone, getString(R.string.key_management), role));
        if (enrolled) {
            dev.addView(Ui.keyValue(this, R.drawable.ic_shield, getString(R.string.key_managed_by), host(cfg.optString("server_url"))));
            dev.addView(Ui.keyValue(this, R.drawable.ic_key, getString(R.string.key_device_id), cfg.optString("device_id")));
            SyncEngine.State st = store.loadState();
            if (st != null && st.mergedSha256 != null) {
                dev.addView(Ui.keyValue(this, R.drawable.ic_sync, getString(R.string.key_policy_revision),
                        st.mergedSha256.substring(0, Math.min(12, st.mergedSha256.length()))));
            }
        }
        dev.addView(Ui.keyValue(this, R.drawable.ic_info, getString(R.string.key_agent_version), BuildConfig.VERSION_NAME));
        // Attribution and licence: NOTICE's GPL-3.0 section 7(b) terms ask legal notices to say
        // "Based on MyDM" with the project's link.
        dev.addView(action(Ui.keyValue(this, R.drawable.ic_open_in_new, getString(R.string.key_based_on), getString(R.string.project_attribution)),
                getString(R.string.based_on_open), new Intent(Intent.ACTION_VIEW, Uri.parse(getString(R.string.project_url)))));
        dev.addView(Ui.keyValue(this, R.drawable.ic_info, getString(R.string.key_copyright), getString(R.string.copyright_value)));
        LinearLayout lic = Ui.keyValue(this, R.drawable.ic_info, getString(R.string.key_licence), getString(R.string.licence_value));
        dev.addView(tappable(lic, getString(R.string.licence_title), v -> showNotices()));
        LinearLayout lang = Ui.keyValue(this, R.drawable.ic_language, getString(R.string.key_language), languageName(Lang.choice(this)));
        dev.addView(tappable(lang, getString(R.string.language_title), v -> pickLanguage()));

        // Removal requests (mdm.removal_request@1): ask, the answer, or the time left.
        if (enrolled) addRemoval(dev);

        // Downloads (mdm.download_rules@1, contract §45): what waits, and the person's pause.
        if (enrolled && net.yplo.mydm.agent.backend.DownloadGate.currentRules(this) != null) {
            extra.addView(Ui.section(this, getString(R.string.section_downloads)));
            LinearLayout dl = Ui.card(extra);
            dl.addView(Ui.keyValue(this, R.drawable.ic_sync, getString(R.string.key_downloads), downloadsText()));
            long until = net.yplo.mydm.agent.backend.DownloadGate.pausedUntil(this);
            if (until > 0) {
                LinearLayout row = Ui.keyValue(this, R.drawable.ic_schedule, getString(R.string.downloads_resume), "");
                dl.addView(tappable(row, getString(R.string.downloads_resume), v -> PausePicker.resume(this, this::pauseChanged)));
            } else {
                // In a kiosk (its Device settings button) the pause is offered only with in_kiosk.
                boolean kiosk = net.yplo.mydm.agent.backend.DownloadGate.inKiosk(this);
                String c = net.yplo.mydm.agent.backend.DownloadGate.pauseControl(this, kiosk);
                if (net.yplo.mydm.core.DownloadRules.CONTROL_PAUSE.equals(c)) {
                    LinearLayout row = Ui.keyValue(this, R.drawable.ic_schedule, getString(R.string.downloads_pause), getString(R.string.downloads_pause_hint));
                    dl.addView(tappable(row, getString(R.string.downloads_pause), v -> PausePicker.show(this, kiosk, this::pauseChanged)));
                } else if (net.yplo.mydm.core.DownloadRules.CONTROL_LIMIT.equals(c)) {
                    dl.addView(Ui.keyValue(this, R.drawable.ic_schedule, getString(R.string.downloads_pause), getString(R.string.downloads_pause_limit)));
                }
            }
        }

        // Passwords: the screen lock through Android's own screen, and the MyDM password of the
        // person who signed in with a MyDM account (PasswordChange).
        if (enrolled) {
            extra.addView(Ui.section(this, getString(R.string.section_passwords)));
            LinearLayout pw = Ui.card(extra);
            pw.addView(action(Ui.keyValue(this, R.drawable.ic_lock_open, getString(R.string.key_screen_lock), getString(R.string.screen_lock_change)),
                    getString(R.string.screen_lock_change), PasswordChange.screenLock()));
            JSONObject person = PasswordChange.signedIn(store);
            String username = person != null ? person.optString("username", "") : "";
            if (!username.isEmpty()) {
                LinearLayout row = Ui.keyValue(this, R.drawable.ic_key, getString(R.string.key_mydm_password), username);
                pw.addView(tappable(row, getString(R.string.password_title), v -> PasswordChange.show(this, username)));
            }
        }

        // Help: the helpdesk details (mdm.helpdesk@1) when the admin set them, else the free-text
        // support contact from mdm.agent_ui@1.
        Helpdesk desk = Helpdesk.from(setting(store, "mdm.helpdesk"));
        String support = ui.optString("support_contact", "");
        if (desk != null) {
            extra.addView(Ui.section(this, getString(R.string.section_help)));
            LinearLayout help = Ui.card(extra);
            TextView name = Ui.title(this, desk.name != null ? desk.name : getString(R.string.it_support));
            name.setPadding(0, 0, 0, Ui.dp(this, 4));
            help.addView(name);
            if (desk.phone != null && desk.telUri() != null) {
                help.addView(action(Ui.keyValue(this, R.drawable.ic_call, getString(R.string.key_helpdesk_phone), desk.phone),
                        getString(R.string.helpdesk_call, desk.phone), new Intent(Intent.ACTION_DIAL, Uri.parse(desk.telUri()))));
            }
            if (desk.email != null) {
                help.addView(action(Ui.keyValue(this, R.drawable.ic_mail, getString(R.string.key_helpdesk_email), desk.email),
                        getString(R.string.helpdesk_email, desk.email), new Intent(Intent.ACTION_SENDTO, Uri.parse(desk.mailtoUri()))));
            }
            if (desk.website != null) {
                help.addView(action(Ui.keyValue(this, R.drawable.ic_open_in_new, getString(R.string.key_helpdesk_website), desk.website),
                        getString(R.string.helpdesk_open), new Intent(Intent.ACTION_VIEW, Uri.parse(desk.website))));
            }
            if (desk.hours != null) {
                help.addView(Ui.keyValue(this, R.drawable.ic_schedule, getString(R.string.key_helpdesk_hours), desk.hours));
            }
        } else if (!support.isEmpty()) {
            extra.addView(Ui.section(this, getString(R.string.section_help)));
            LinearLayout help = Ui.card(extra);
            LinearLayout row = Ui.keyValue(this, R.drawable.ic_support_agent, getString(R.string.it_support), support);
            TextView c = value(row);
            c.setAutoLinkMask(android.text.util.Linkify.EMAIL_ADDRESSES | android.text.util.Linkify.PHONE_NUMBERS | android.text.util.Linkify.WEB_URLS);
            c.setText(support);
            help.addView(row);
        }
        if (enrolled) {
            MaterialButton unlock = Ui.button(this, getString(R.string.admin_unlock_button), Ui.ButtonStyle.TEXT, R.drawable.ic_lock_open);
            unlock.setOnClickListener(v -> startActivity(new Intent(this, UnlockActivity.class)));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.gravity = Gravity.CENTER_HORIZONTAL;
            extra.addView(unlock, lp);
        }
        if (opened) {
            // Rebuilding the panes moves focus to a view further down, which scrolls the page;
            // a screen that has just opened starts at the top instead.
            opened = false;
            for (int id : new int[]{R.id.scroll, R.id.scroll_side}) {
                View sv = findViewById(id);
                if (sv != null) sv.post(() -> sv.scrollTo(0, 0));
            }
        }
    }

    private static int rank(String state) {
        if (Labels.needsAttention(state)) return 0;
        return "unsupported".equals(state) ? 2 : 1;
    }

    private View settingRow(JSONObject s) {
        String state = s.optString("state");
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(Ui.dp(this, 56));
        LinearLayout words = Ui.column(this);
        String id = s.optString("id", "default");
        String type = s.optString("type");
        String title = Labels.settingTitle(this, type);
        String sub = "default".equals(id) ? null : id;
        if (type.startsWith("android.web_app@")) {
            JSONObject names = AgentStore.get(this).backendState().optJSONObject("app_names");
            String n = names == null ? "" : names.optString(id, "");
            sub = n.isEmpty() ? null : title;
            if (!n.isEmpty()) title = n;
        } else if (type.startsWith("android.applications@") || type.startsWith("android.play_app@")) {
            try {
                android.content.pm.PackageManager pm = getPackageManager();
                title = pm.getApplicationLabel(pm.getApplicationInfo(id, 0)).toString();
                sub = getString(R.string.managed_app);
            } catch (android.content.pm.PackageManager.NameNotFoundException e) {
                // Not installed (yet): the name from the policy, else "Managed app" and the package name.
                JSONObject names = AgentStore.get(this).backendState().optJSONObject("app_names");
                String n = names == null ? "" : names.optString(id, "");
                if (!n.isEmpty()) {
                    title = n;
                    sub = getString(R.string.managed_app);
                }
            }
        }
        words.addView(Ui.title(this, title));
        if (sub != null) words.addView(Ui.text(this, sub, false));
        if (Labels.needsAttention(state) && s.has("detail")) {
            String d = s.optString("detail");
            TextView t = Ui.text(this, d.length() > 160 ? d.substring(0, 160) + "…" : d, false);
            t.setPadding(0, Ui.dp(this, 2), 0, 0);
            words.addView(t);
        }
        words.setPadding(0, 0, Ui.dp(this, 12), 0);
        row.addView(words, Ui.weight(1));
        row.addView(Ui.stateChip(this, Labels.stateLabel(this, state), Labels.stateTone(state)));
        return row;
    }

    private String languageName(String tag) {
        return tag.isEmpty() ? getString(R.string.language_system) : Lang.nativeName(tag);
    }

    /** The system language or one the agent ships (PLAN.md, "Languages and translations"). */
    /** The downloads line: paused until, what waits and why, or as usual. */
    private String downloadsText() {
        long until = net.yplo.mydm.agent.backend.DownloadGate.pausedUntil(this);
        if (until > 0) {
            return getString(R.string.downloads_paused_until, android.text.format.DateUtils.formatDateTime(this, until,
                    android.text.format.DateUtils.FORMAT_SHOW_DATE | android.text.format.DateUtils.FORMAT_SHOW_TIME));
        }
        int n = net.yplo.mydm.agent.backend.DownloadGate.held(this).length();
        if (n == 0) return getString(R.string.downloads_normal);
        net.yplo.mydm.core.DownloadRules.Network nw = net.yplo.mydm.agent.backend.DownloadGate.network(this);
        return getString(nw.roaming ? R.string.downloads_waiting_roaming : R.string.downloads_waiting_metered, n);
    }

    private void addRemoval(LinearLayout card) {
        JSONObject s = RemovalManager.state(this);
        String title = getString(R.string.key_removal);
        long leaving = RemovalManager.leavingSecs(this);
        if (leaving > 0) {
            card.addView(Ui.keyValue(this, R.drawable.ic_schedule, title, getString(R.string.removal_leaving, (leaving + 59) / 60)));
            return;
        }
        String state = RemovalRequests.requestState(s);
        if ("pending".equals(state)) {
            card.addView(tappable(Ui.keyValue(this, R.drawable.ic_schedule, title, getString(R.string.removal_waiting)),
                    getString(R.string.removal_withdraw), v -> new MaterialAlertDialogBuilder(this)
                            .setTitle(R.string.removal_withdraw)
                            .setMessage(R.string.removal_waiting)
                            .setNegativeButton(R.string.signin_switch_cancel, null)
                            .setPositiveButton(R.string.removal_withdraw, (d, w) -> sendRemoval(null))
                            .show()));
            return;
        }
        if ("approved".equals(state)) {
            card.addView(Ui.keyValue(this, R.drawable.ic_schedule, title, getString(R.string.removal_approved)));
            return;
        }
        long now = System.currentTimeMillis();
        long wait = RemovalRequests.askAgainAt(s, now);
        if (RemovalRequests.canRequest(s, now)) {
            card.addView(tappable(Ui.keyValue(this, R.drawable.ic_mail, title, getString(R.string.removal_ask)),
                    getString(R.string.removal_ask), v -> askRemoval(s.optJSONObject("rules"))));
        } else if (wait > 0 && RemovalRequests.allowed(s.optJSONObject("rules"))) {
            card.addView(Ui.keyValue(this, R.drawable.ic_schedule, title, getString(R.string.removal_wait,
                    android.text.format.DateUtils.formatDateTime(this, wait,
                            android.text.format.DateUtils.FORMAT_SHOW_DATE | android.text.format.DateUtils.FORMAT_SHOW_TIME))));
        }
    }

    /** The admin's instructions and the reason, which is required. */
    private void askRemoval(JSONObject rules) {
        LinearLayout box = Ui.column(this);
        int pad = Ui.dp(this, 24);
        box.setPadding(pad, Ui.dp(this, 8), pad, 0);
        String instructions = rules == null ? "" : rules.optString("instructions", "");
        if (!instructions.isEmpty()) box.addView(Ui.text(this, instructions, true));
        android.widget.EditText reason = new android.widget.EditText(this);
        reason.setHint(R.string.removal_reason);
        reason.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | android.text.InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        reason.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(RemovalRequests.MAX_REASON)});
        box.addView(reason);
        androidx.appcompat.app.AlertDialog d = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.key_removal)
                .setView(box)
                .setNegativeButton(R.string.signin_switch_cancel, null)
                .setPositiveButton(R.string.removal_send, null)
                .show();
        d.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener(v -> {
            String text = reason.getText().toString().trim();
            if (text.isEmpty()) {
                reason.setError(getString(R.string.removal_needs_reason));
                return;
            }
            d.dismiss();
            sendRemoval(text);
        });
    }

    /** Sends the request, or takes it back when {@code reason} is null. */
    private void sendRemoval(String reason) {
        new Thread(() -> {
            boolean ok = RemovalManager.send(getApplicationContext(), reason);
            runOnUiThread(() -> {
                if (!ok || reason != null) {
                    android.widget.Toast.makeText(this, ok ? R.string.removal_sent : R.string.removal_failed,
                            android.widget.Toast.LENGTH_LONG).show();
                }
                if (!isDestroyed()) render();
            });
        }, "mdm-removal").start();
    }

    private void pickLanguage() {
        String[] tags = new String[Lang.SUPPORTED.length + 1];
        String[] names = new String[tags.length];
        tags[0] = "";
        names[0] = getString(R.string.language_system);
        for (int i = 0; i < Lang.SUPPORTED.length; i++) {
            tags[i + 1] = Lang.SUPPORTED[i];
            names[i + 1] = Lang.nativeName(Lang.SUPPORTED[i]);
        }
        String now = Lang.choice(this);
        int sel = 0;
        for (int i = 1; i < tags.length; i++) if (now.startsWith(tags[i])) sel = i;
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.language_title)
                .setSingleChoiceItems(names, sel, (d, which) -> {
                    d.dismiss();
                    Lang.choose(this, tags[which]);
                })
                .show();
    }

    /** NOTICE and the licence texts, packaged as assets from the repository root (build.gradle). */
    private void showNotices() {
        StringBuilder text = new StringBuilder();
        for (String f : new String[]{"NOTICE", "LICENSE", "LICENSE.GPL-3.0"}) {
            try (java.io.InputStream in = getAssets().open("legal/" + f)) {
                if (text.length() > 0) text.append("\n\n");
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
                text.append(new String(out.toByteArray(), java.nio.charset.StandardCharsets.UTF_8));
            } catch (java.io.IOException e) {
                // Not packaged (a build without the copy step): the attribution row still shows.
            }
        }
        TextView body = Ui.text(this, text, true);
        body.setTextIsSelectable(true);
        body.setTypeface(android.graphics.Typeface.MONOSPACE);
        body.setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 11);
        int pad = Ui.dp(this, 24);
        body.setPadding(pad, Ui.dp(this, 8), pad, 0);
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.addView(body);
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.licence_title)
                .setView(scroll)
                .setPositiveButton(R.string.licence_close, null)
                .show();
    }

    private static String host(String url) {
        try {
            String h = java.net.URI.create(url).getHost();
            return h == null ? url : net.yplo.mydm.core.DeviceAddress.shown(h);
        } catch (RuntimeException e) {
            return url;
        }
    }

    /**
     * Hands the device to the next person (android.user_signin@1 offer "always"): forgets the
     * signed-in person, so the next round shows the sign-in screen again in lock task.
     */
    private void confirmSwitchPerson() {
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.signin_switch)
                .setMessage(R.string.signin_switch_message)
                .setNegativeButton(R.string.signin_switch_cancel, null)
                .setPositiveButton(R.string.signin_switch_continue, (d, w) -> {
                    AgentStore store = AgentStore.get(this);
                    JSONObject bs = store.backendState();
                    bs.remove(SigninManager.SIGNED_IN);
                    store.saveBackendState(bs);
                    SyncJobService.syncNow(this);
                })
                .show();
    }

    /** mdm.agent_ui@1 from the held, verified policy (defaults when absent). */
    static JSONObject agentUi(AgentStore store) {
        JSONObject v = setting(store, "mdm.agent_ui");
        return v != null ? v : new JSONObject();
    }

    /** The value of a @1 object setting from the held, verified policy, or null. */
    public static JSONObject setting(AgentStore store, String type) {
        PolicyMerge.Result m = held(store);
        if (m != null) {
            for (PolicyMerge.Merged x : m.settings) {
                if (type.equals(x.setting.typeName()) && x.setting.major() == 1 && x.setting.value instanceof JSONObject) {
                    return (JSONObject) x.setting.value;
                }
            }
        }
        return null;
    }

    /** The value text of a {@link Ui#keyValue} row. */
    private static TextView value(LinearLayout row) {
        LinearLayout words = (LinearLayout) row.getChildAt(row.getChildCount() - 1);
        return (TextView) words.getChildAt(1);
    }

    /** Makes a key/value row a touch target with ripple that runs {@code onClick}. */
    private LinearLayout tappable(LinearLayout row, String description, View.OnClickListener onClick) {
        row.setClickable(true);
        row.setFocusable(true);
        row.setContentDescription(description);
        android.util.TypedValue tv = new android.util.TypedValue();
        if (getTheme().resolveAttribute(android.R.attr.selectableItemBackground, tv, true)) {
            row.setBackgroundResource(tv.resourceId);
        }
        // A tap anywhere on the row acts, so the value isn't text-selectable here.
        value(row).setTextIsSelectable(false);
        row.setOnClickListener(onClick);
        return row;
    }

    /**
     * Makes a key/value row open {@code intent} when tapped (the dialler, the mail app, the
     * browser). A toast says so when no app can handle it, e.g. a tablet without a phone app.
     */
    private LinearLayout action(LinearLayout row, String description, Intent intent) {
        return tappable(row, description, v -> {
            try {
                startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            } catch (android.content.ActivityNotFoundException e) {
                android.widget.Toast.makeText(this, R.string.helpdesk_no_app, android.widget.Toast.LENGTH_SHORT).show();
            }
        });
    }

    /** The merged policy from everything the agent holds (verified policies only). */
    public static PolicyMerge.Result held(AgentStore store) {
        SyncEngine.State st = store.loadState();
        if (st == null) return null;
        List<JSONObject> refs = new ArrayList<>();
        for (JSONObject gm : st.groupManifests.values()) {
            JSONArray a = gm.optJSONArray("policies");
            if (a != null) for (int i = 0; i < a.length(); i++) refs.add(a.getJSONObject(i));
        }
        return PolicyMerge.merge(refs, new ArrayList<>(st.policies.values()), "android");
    }
}
