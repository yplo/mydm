package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.ImageView;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.AppInstaller;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.SyncEngine;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Internal app store (PLAN.md, "App lifecycle and internal app store"): the apps the merged policy
 * makes AVAILABLE, installed when the user asks, from the content store and with the same checks
 * as required installs. In kiosk mode only apps that are also in the kiosk allow list are shown.
 * Apps whose APK has native code only for other processors ({@code mdm.abis}) are left out.
 */
public final class StoreActivity extends Activity {

    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Lang.wrap(base));
    }
    private LinearLayout list;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        list = Ui.column(this);
        int pad = Ui.dp(this, 16);
        list.setPadding(pad, Ui.dp(this, 20), pad, Ui.dp(this, 24));
        ScrollView sv = new ScrollView(this);
        sv.addView(list);
        setContentView(sv);
    }

    @Override
    protected void onResume() {
        super.onResume();
        render();
    }

    /** Marks an {@code android.play_app@1} entry in the list (installed by the Play Store). */
    private static final String FROM_PLAY = "_from_play";

    /** AVAILABLE apps from everything the agent holds (verified policies only). */
    private List<JSONObject> available() {
        List<JSONObject> out = new ArrayList<>();
        AgentStore store = AgentStore.get(this);
        SyncEngine.State st = store.loadState();
        if (st == null) return out;
        List<JSONObject> refs = new ArrayList<>();
        for (JSONObject gm : st.groupManifests.values()) {
            com.github.openjson.JSONArray a = gm.optJSONArray("policies");
            if (a != null) for (int i = 0; i < a.length(); i++) refs.add(a.getJSONObject(i));
        }
        PolicyMerge.Result m = PolicyMerge.merge(refs, new ArrayList<>(st.policies.values()), "android");
        JSONObject kiosk = store.backendState().optJSONObject("kiosk");
        boolean play = net.yplo.mydm.agent.backend.PlayApps.hasPlayStore(this);
        for (PolicyMerge.Merged x : m.settings) {
            boolean fromPlay = "android.play_app".equals(x.setting.typeName());
            if (fromPlay && !play) continue;
            if (!(fromPlay || "android.applications".equals(x.setting.typeName())) || x.setting.major() != 1) continue;
            JSONObject v = (JSONObject) x.setting.value;
            if (!"AVAILABLE".equals(v.optString("installType"))) continue;
            // Apps built for another processor aren't shown: they can't run here.
            if (!fromPlay && !net.yplo.mydm.core.Abis.runsOn(android.os.Build.SUPPORTED_ABIS, net.yplo.mydm.core.Abis.of(v))) continue;
            if (kiosk != null && !kiosk.optBoolean("suspended") && !contains(kiosk.optJSONArray("apps"), v.optString("packageName"))) continue;
            out.add(fromPlay ? new JSONObject(v.toString()).put(FROM_PLAY, true) : v);
        }
        return out;
    }

    private static boolean contains(com.github.openjson.JSONArray a, String s) {
        for (int i = 0; a != null && i < a.length(); i++) if (s.equals(a.optString(i))) return true;
        return false;
    }

    private void render() {
        list.removeAllViews();
        list.addView(Ui.headline(this, getString(R.string.app_store)));
        TextView intro = Ui.text(this, getString(R.string.store_intro), 14, false);
        intro.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 16));
        list.addView(intro);
        List<JSONObject> apps = available();
        if (apps.isEmpty()) {
            LinearLayout card = Ui.card(this);
            card.addView(Ui.text(this, getString(R.string.store_none), 15, true));
            list.addView(card);
            return;
        }
        PackageManager pm = getPackageManager();
        AgentStore store = AgentStore.get(this);
        LinearLayout card = Ui.card(this);
        boolean first = true;
        for (JSONObject v : apps) {
            String pkg = v.getString("packageName");
            if (!first) card.addView(Ui.divider(this));
            first = false;
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            ImageView icon = new ImageView(this);
            boolean fromPlay = v.optBoolean(FROM_PLAY, false);
            // Installed label, else the policy's name, else the package name.
            CharSequence label = AppInstaller.displayName(this, v);
            try {
                icon.setImageDrawable(pm.getApplicationIcon(pkg));
            } catch (PackageManager.NameNotFoundException e) {
                icon.setImageResource(android.R.drawable.sym_def_app_icon);
            }
            int size = Ui.dp(this, 44);
            LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(size, size);
            ip.rightMargin = Ui.dp(this, 14);
            row.addView(icon, ip);
            LinearLayout words = Ui.column(this);
            words.addView(Ui.text(this, label, 16, true));
            if (!pkg.contentEquals(label)) words.addView(Ui.text(this, pkg, 13, false));
            if (fromPlay) words.addView(Ui.text(this, getString(R.string.store_from_play), 13, false));
            row.addView(words, Ui.weight(1));
            Intent launch = pm.getLaunchIntentForPackage(pkg);
            Button act;
            if (launch != null) {
                act = Ui.button(this, getString(R.string.store_open), false);
                act.setOnClickListener(x -> startActivity(launch));
            } else if (fromPlay) {
                // Google Play installs it; the agent only opens the app's page.
                act = Ui.button(this, getString(R.string.store_install), true);
                act.setOnClickListener(x -> startActivity(net.yplo.mydm.agent.backend.PlayApps.playPage(pkg)));
            } else {
                act = Ui.button(this, getString(R.string.store_install), true);
                act.setOnClickListener(x -> {
                    act.setEnabled(false);
                    act.setText(R.string.store_installing);
                    new Thread(() -> {
                        String err = null;
                        try {
                            JSONObject cfg = store.config();
                            String cred = new String(store.getSecret("credential"), StandardCharsets.UTF_8);
                            HttpClient http = new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), cred);
                            DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
                            new AppInstaller(this, dpm, AdminReceiver.component(this), http).installAvailable(v);
                            store.queueEvent("app.install_requested", java.time.Instant.now(), new JSONObject().put("package", pkg));
                        } catch (Exception e) {
                            err = e.getMessage();
                        }
                        String e2 = err;
                        runOnUiThread(() -> {
                            act.setText(e2 == null ? R.string.store_installing : R.string.store_try_again);
                            act.setEnabled(e2 != null);
                            if (e2 != null) words.addView(Ui.text(this, getString(R.string.store_not_installed, e2), 13, false));
                        });
                    }).start();
                });
            }
            row.addView(act);
            card.addView(row);
        }
        list.addView(card);
    }
}
