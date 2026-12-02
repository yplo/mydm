package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.BuildConfig;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.SyncEngine;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * The agent's home screen (PLAN.md, "Optional settings view and app store"): whether the device
 * meets the organization's policy, when it last synced, each setting's state, and this device's
 * details, with "Sync now" and "App store" when the admin allows them (mdm.agent_ui@1). Read-only:
 * nothing here changes a setting, and no secret is ever shown.
 */
public final class StatusActivity extends Activity {

    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Lang.wrap(base));
    }
    private LinearLayout page;
    private final Handler handler = new Handler(Looper.getMainLooper());
    /** Refresh every second until this time while a sync the user asked for runs. */
    private long watchUntil;
    private String attemptBefore;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        page = Ui.column(this);
        int p = Ui.dp(this, 16);
        page.setPadding(p, Ui.dp(this, 20), p, Ui.dp(this, 24));
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.addView(page);
        setContentView(sv);
    }

    @Override
    protected void onResume() {
        super.onResume();
        render();
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacksAndMessages(null);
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

    private void render() {
        page.removeAllViews();
        AgentStore store = AgentStore.get(this);
        boolean enrolled = store.isEnrolled();
        JSONObject status = store.status();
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

        TextView brand = Ui.text(this, getString(R.string.brand), 15, false);
        brand.setTypeface(android.graphics.Typeface.create("sans-serif-medium", android.graphics.Typeface.NORMAL));
        brand.setPadding(Ui.dp(this, 6), 0, 0, Ui.dp(this, 12));
        page.addView(brand);

        // Status card
        int attention = 0;
        for (JSONObject s : settings) if (Labels.needsAttention(s.optString("state"))) attention++;
        Ui.Tone tone;
        String head;
        String sub;
        Instant now = Instant.now();
        if (!enrolled) {
            tone = Ui.Tone.OFF;
            head = getString(R.string.status_not_managed);
            sub = store.pendingEnrollment() != null
                    ? getString(R.string.status_enroll_waiting)
                    : getString(R.string.status_ask_it);
        } else {
            if (syncing) {
                tone = Ui.Tone.BUSY;
                head = getString(R.string.status_syncing);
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
            sub = status.has("last_error")
                    ? getString(R.string.status_offline, last)
                    : getString(R.string.status_last_sync, last);
        }
        LinearLayout hero = Ui.card(this);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.addView(Ui.shield(this, tone, 56));
        LinearLayout words = Ui.column(this);
        words.setPadding(Ui.dp(this, 14), 0, 0, 0);
        words.addView(Ui.headline(this, head));
        TextView subline = Ui.text(this, sub, 14, false);
        subline.setPadding(0, Ui.dp(this, 4), 0, 0);
        words.addView(subline);
        top.addView(words, Ui.weight(1));
        hero.addView(top);
        if (syncing) {
            ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            bar.setIndeterminate(true);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.topMargin = Ui.dp(this, 12);
            hero.addView(bar, lp);
        }
        if (enrolled) {
            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setPadding(0, Ui.dp(this, 16), 0, 0);
            if (ui.optBoolean("show_sync_button", true)) {
                Button sync = Ui.button(this, getString(syncing ? R.string.syncing : R.string.sync_now), true);
                sync.setEnabled(!syncing);
                sync.setOnClickListener(v -> syncNow());
                actions.addView(sync);
            }
            if (ui.optBoolean("show_app_store", true)) {
                Button storeBtn = Ui.button(this, getString(R.string.app_store), false);
                storeBtn.setOnClickListener(v -> startActivity(new Intent(this, StoreActivity.class)));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                lp.leftMargin = Ui.dp(this, 10);
                actions.addView(storeBtn, lp);
            }
            if (actions.getChildCount() > 0) hero.addView(actions);
        }
        page.addView(hero);

        // Settings
        if (enrolled && !settings.isEmpty() && !"off".equals(ui.optString("show_settings", "basic"))) {
            settings.sort((x, y) -> {
                int ax = rank(x.optString("state"));
                int ay = rank(y.optString("state"));
                if (ax != ay) return ax - ay;
                return Labels.settingTitle(this, x.optString("type")).compareTo(Labels.settingTitle(this, y.optString("type")));
            });
            page.addView(Ui.section(this, getString(R.string.section_settings)));
            LinearLayout card = Ui.card(this);
            for (int i = 0; i < settings.size(); i++) {
                if (i > 0) card.addView(Ui.divider(this));
                card.addView(settingRow(settings.get(i)));
            }
            page.addView(card);
        }

        // This device
        page.addView(Ui.section(this, getString(R.string.section_device)));
        LinearLayout dev = Ui.card(this);
        JSONObject cfg = store.config();
        DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
        String role = getString(dpm.isDeviceOwnerApp(getPackageName()) ? R.string.role_fully_managed
                : dpm.isProfileOwnerApp(getPackageName()) ? R.string.role_work_profile : R.string.role_not_managed);
        dev.addView(Ui.keyValue(this, getString(R.string.key_management), role));
        if (enrolled) {
            dev.addView(Ui.keyValue(this, getString(R.string.key_managed_by), host(cfg.optString("server_url"))));
            dev.addView(Ui.keyValue(this, getString(R.string.key_device_id), cfg.optString("device_id")));
            SyncEngine.State st = store.loadState();
            if (st != null && st.mergedSha256 != null) {
                dev.addView(Ui.keyValue(this, getString(R.string.key_policy_revision), st.mergedSha256.substring(0, Math.min(12, st.mergedSha256.length()))));
            }
        }
        dev.addView(Ui.keyValue(this, getString(R.string.key_agent_version), BuildConfig.VERSION_NAME));
        View lang = Ui.keyValue(this, getString(R.string.key_language), languageName(Lang.choice(this)));
        lang.setOnClickListener(v -> pickLanguage());
        lang.setClickable(true);
        dev.addView(lang);
        page.addView(dev);

        // Help
        String support = ui.optString("support_contact", "");
        if (!support.isEmpty()) {
            page.addView(Ui.section(this, getString(R.string.section_help)));
            LinearLayout help = Ui.card(this);
            help.addView(Ui.text(this, getString(R.string.it_support), 14, false));
            TextView c = Ui.text(this, support, 16, true);
            c.setAutoLinkMask(android.text.util.Linkify.EMAIL_ADDRESSES | android.text.util.Linkify.PHONE_NUMBERS | android.text.util.Linkify.WEB_URLS);
            c.setText(support);
            help.addView(c);
            page.addView(help);
        }
        if (enrolled) {
            Button unlock = Ui.button(this, getString(R.string.admin_unlock_button), false);
            unlock.setOnClickListener(v -> startActivity(new Intent(this, UnlockActivity.class)));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.gravity = Gravity.CENTER_HORIZONTAL;
            lp.topMargin = Ui.dp(this, 4);
            page.addView(unlock, lp);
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
        LinearLayout words = Ui.column(this);
        String id = s.optString("id", "default");
        String type = s.optString("type");
        String title = Labels.settingTitle(this, type);
        String sub = "default".equals(id) ? null : id;
        if (type.startsWith("android.applications@") || type.startsWith("android.play_app@")) {
            try {
                android.content.pm.PackageManager pm = getPackageManager();
                title = pm.getApplicationLabel(pm.getApplicationInfo(id, 0)).toString();
                sub = getString(R.string.managed_app);
            } catch (android.content.pm.PackageManager.NameNotFoundException e) {
                // Not installed (yet): the name from the policy, else "Managed app" and the package name.
                JSONObject names = net.yplo.mydm.agent.AgentStore.get(this).backendState().optJSONObject("app_names");
                String n = names == null ? "" : names.optString(id, "");
                if (!n.isEmpty()) {
                    title = n;
                    sub = getString(R.string.managed_app);
                }
            }
        }
        words.addView(Ui.text(this, title, 16, true));
        if (sub != null) words.addView(Ui.text(this, sub, 13, false));
        if (Labels.needsAttention(state) && s.has("detail")) {
            String d = s.optString("detail");
            TextView t = Ui.text(this, d.length() > 160 ? d.substring(0, 160) + "…" : d, 13, false);
            t.setPadding(0, Ui.dp(this, 2), 0, 0);
            words.addView(t);
        }
        words.setPadding(0, 0, Ui.dp(this, 10), 0);
        row.addView(words, Ui.weight(1));
        row.addView(Ui.pill(this, Labels.stateLabel(this, state), Labels.stateTone(state)));
        return row;
    }

    private String languageName(String tag) {
        return tag.isEmpty() ? getString(R.string.language_system) : Lang.nativeName(tag);
    }

    /** The system language or one the agent ships (PLAN.md, "Languages and translations"). */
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
        new android.app.AlertDialog.Builder(this)
                .setTitle(R.string.language_title)
                .setSingleChoiceItems(names, sel, (d, which) -> {
                    d.dismiss();
                    Lang.choose(this, tags[which]);
                })
                .show();
    }

    private static String host(String url) {
        try {
            String h = java.net.URI.create(url).getHost();
            return h == null ? url : h;
        } catch (RuntimeException e) {
            return url;
        }
    }

    /** mdm.agent_ui@1 from the held, verified policy (defaults when absent). */
    static JSONObject agentUi(AgentStore store) {
        PolicyMerge.Result m = held(store);
        if (m != null) {
            for (PolicyMerge.Merged x : m.settings) {
                if ("mdm.agent_ui".equals(x.setting.typeName()) && x.setting.major() == 1 && x.setting.value instanceof JSONObject) {
                    return (JSONObject) x.setting.value;
                }
            }
        }
        return new JSONObject();
    }

    /** The merged policy from everything the agent holds (verified policies only). */
    static PolicyMerge.Result held(AgentStore store) {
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
