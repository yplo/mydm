package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.AppInstaller;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.StoreList;
import net.yplo.mydm.core.SyncEngine;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The app store (PLAN.md, "App lifecycle and internal app store": full-screen store): every app the
 * merged policy makes AVAILABLE, installed or not, with a search box, state filters with counts,
 * categories ({@code mdm.category}) and a list that only draws what is on screen, so thousands of
 * apps stay quick. Installs come from the content store with the same checks as required
 * installs. In kiosk mode only apps that are also in the kiosk allow list are shown, and apps whose
 * APK has native code only for other processors ({@code mdm.abis}) are left out.
 *
 * <p>Where {@code mdm.agent_ui@1 store_show_unapproved} is on, a switch lists unapproved apps from
 * the server's feed catalogues ({@code GET /device/v1/store/catalog}, F-Droid for Android), a page
 * at a time; they can only be requested ({@code POST /device/v1/store/requests}).
 */
public final class StoreActivity extends Activity {

    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Lang.wrap(base));
    }

    /** Marks an {@code android.play_app@1} entry in the list (installed by the Play Store). */
    private static final String FROM_PLAY = "_from_play";
    private static final int CATALOG_PAGE = 50;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final List<Object> rows = new ArrayList<>();
    private final Set<String> installing = new HashSet<>();
    private EditText search;
    private LinearLayout filters;
    private Spinner categories;
    private Switch unapproved;
    private TextView note;
    private TextView empty;
    private Button more;
    private Adapter adapter;
    private List<StoreList.Item> all = new ArrayList<>();
    private StoreList.Filter filter = StoreList.Filter.ALL;
    private String category;
    private boolean showUnapproved;
    private int catalogTotal;
    private int catalogGen;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = Ui.column(this);
        int pad = Ui.dp(this, 16);
        root.setPadding(pad, Ui.dp(this, 20), pad, 0);
        root.addView(Ui.headline(this, getString(R.string.app_store)));
        search = new EditText(this);
        search.setHint(R.string.store_search);
        search.setSingleLine(true);
        search.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_FILTER);
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b2, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b2, int c) {}
            @Override public void afterTextChanged(Editable e) {
                ui.removeCallbacks(refreshSoon);
                ui.postDelayed(refreshSoon, 250);
            }
        });
        root.addView(search);
        HorizontalScrollView hs = new HorizontalScrollView(this);
        hs.setHorizontalScrollBarEnabled(false);
        filters = new LinearLayout(this);
        filters.setOrientation(LinearLayout.HORIZONTAL);
        hs.addView(filters);
        root.addView(hs);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        categories = new Spinner(this);
        row.addView(categories, Ui.weight(1));
        unapproved = new Switch(this);
        unapproved.setText(R.string.store_show_unapproved);
        unapproved.setTextColor(Ui.color(this, R.color.text_primary));
        unapproved.setOnCheckedChangeListener((v, on) -> {
            if (on == showUnapproved) return;
            showUnapproved = on;
            refresh();
        });
        row.addView(unapproved);
        root.addView(row);
        note = Ui.text(this, "", 13, false);
        note.setPadding(0, Ui.dp(this, 6), 0, Ui.dp(this, 6));
        root.addView(note);
        empty = Ui.text(this, "", 15, false);
        empty.setGravity(Gravity.CENTER);
        empty.setPadding(0, Ui.dp(this, 40), 0, 0);
        root.addView(empty);
        ListView list = new ListView(this);
        list.setDivider(null);
        adapter = new Adapter();
        more = Ui.button(this, getString(R.string.store_load_more), false);
        more.setOnClickListener(v -> loadCatalog(false));
        LinearLayout foot = new LinearLayout(this);
        foot.setGravity(Gravity.CENTER);
        foot.setPadding(0, Ui.dp(this, 8), 0, Ui.dp(this, 24));
        foot.addView(more);
        list.addFooterView(foot, null, false);
        list.setAdapter(adapter);
        root.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(root);
        // Lab screenshots and links: --es query, --es filter, --ez unapproved.
        String q = getIntent().getStringExtra("query");
        if (q != null) search.setText(q);
        String f = getIntent().getStringExtra("filter");
        if (f != null) {
            try {
                filter = StoreList.Filter.valueOf(f.toUpperCase(java.util.Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
                // keep All
            }
        }
        showUnapproved = getIntent().getBooleanExtra("unapproved", false);
    }

    private final Runnable refreshSoon = this::refresh;

    @Override
    protected void onResume() {
        super.onResume();
        all = available();
        JSONObject agentUi = StatusActivity.agentUi(AgentStore.get(this));
        boolean allowed = agentUi.optBoolean("store_show_unapproved", false);
        unapproved.setVisibility(allowed ? View.VISIBLE : View.GONE);
        if (!allowed) showUnapproved = false;
        unapproved.setChecked(showUnapproved);
        refresh();
        // An install from the store finishes after the installer returns: redraw when it lands.
        android.content.IntentFilter f = new android.content.IntentFilter();
        f.addAction(Intent.ACTION_PACKAGE_ADDED);
        f.addAction(Intent.ACTION_PACKAGE_REPLACED);
        f.addAction(Intent.ACTION_PACKAGE_REMOVED);
        f.addDataScheme("package");
        registerReceiver(packages, f);
    }

    @Override
    protected void onPause() {
        super.onPause();
        unregisterReceiver(packages);
    }

    private final android.content.BroadcastReceiver packages = new android.content.BroadcastReceiver() {
        @Override
        public void onReceive(android.content.Context c, Intent i) {
            all = available();
            if (!showUnapproved) refresh();
        }
    };

    /** AVAILABLE apps from everything the agent holds (verified policies only), as store items. */
    private List<StoreList.Item> available() {
        List<StoreList.Item> out = new ArrayList<>();
        AgentStore store = AgentStore.get(this);
        PolicyMerge.Result m = StatusActivity.held(store);
        if (m == null) return out;
        JSONObject kiosk = store.backendState().optJSONObject("kiosk");
        boolean play = net.yplo.mydm.agent.backend.PlayApps.hasPlayStore(this);
        PackageManager pm = getPackageManager();
        for (PolicyMerge.Merged x : m.settings) {
            boolean fromPlay = "android.play_app".equals(x.setting.typeName());
            if (fromPlay && !play) continue;
            if (!(fromPlay || "android.applications".equals(x.setting.typeName())) || x.setting.major() != 1) continue;
            JSONObject v = (JSONObject) x.setting.value;
            if (!"AVAILABLE".equals(v.optString("installType"))) continue;
            // Apps built for another processor aren't shown: they can't run here.
            if (!fromPlay && !net.yplo.mydm.core.Abis.runsOn(android.os.Build.SUPPORTED_ABIS, net.yplo.mydm.core.Abis.of(v))) continue;
            if (kiosk != null && !kiosk.optBoolean("suspended") && !contains(kiosk.optJSONArray("apps"), v.optString("packageName"))) continue;
            JSONObject d = fromPlay ? new JSONObject(v.toString()).put(FROM_PLAY, true) : v;
            String pkg = v.optString("packageName");
            long have = -1;
            try {
                PackageInfo pi = pm.getPackageInfo(pkg, 0);
                have = android.os.Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
            } catch (PackageManager.NameNotFoundException ignored) {
                // not installed
            }
            JSONObject mdm = v.optJSONObject("mdm");
            long offered = mdm == null ? -1 : mdm.optLong("versionCode", -1);
            boolean installed = have >= 0;
            boolean update = installed && !fromPlay && offered > have;
            String category = mdm == null ? null : mdm.optString("category", null);
            out.add(new StoreList.Item(pkg, AppInstaller.displayName(this, v).toString(), category, installed, update, d, pkg));
        }
        return out;
    }

    private static boolean contains(JSONArray a, String s) {
        for (int i = 0; a != null && i < a.length(); i++) if (s.equals(a.optString(i))) return true;
        return false;
    }

    private void refresh() {
        String q = search.getText().toString();
        StoreList.Page p = StoreList.page(all, q, category, filter, 0, Integer.MAX_VALUE);
        drawFilters(p);
        drawCategories(p);
        if (showUnapproved) {
            note.setVisibility(View.VISIBLE);
            note.setText(R.string.store_unapproved_note);
            loadCatalog(true);
            return;
        }
        note.setVisibility(View.GONE);
        more.setVisibility(View.GONE);
        rows.clear();
        rows.addAll(p.items);
        adapter.notifyDataSetChanged();
        empty.setVisibility(rows.isEmpty() ? View.VISIBLE : View.GONE);
        empty.setText(all.isEmpty() ? R.string.store_none : R.string.store_no_match);
    }

    private void drawFilters(StoreList.Page p) {
        filters.removeAllViews();
        Object[][] f = {
            {StoreList.Filter.ALL, getString(R.string.store_filter_all, p.all)},
            {StoreList.Filter.INSTALLED, getString(R.string.store_filter_installed, p.installed)},
            {StoreList.Filter.AVAILABLE, getString(R.string.store_filter_available, p.available)},
            {StoreList.Filter.UPDATES, getString(R.string.store_filter_updates, p.updates)},
        };
        for (Object[] x : f) {
            StoreList.Filter which = (StoreList.Filter) x[0];
            Button b = Ui.button(this, (String) x[1], !showUnapproved && which == filter);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.rightMargin = Ui.dp(this, 8);
            lp.topMargin = Ui.dp(this, 8);
            b.setOnClickListener(v -> {
                filter = which;
                showUnapproved = false;
                unapproved.setChecked(false);
                refresh();
            });
            filters.addView(b, lp);
        }
    }

    private void drawCategories(StoreList.Page p) {
        if (p.categories.isEmpty() && category == null) {
            categories.setVisibility(View.INVISIBLE);
            return;
        }
        categories.setVisibility(View.VISIBLE);
        List<String> names = new ArrayList<>();
        List<String> keys = new ArrayList<>();
        names.add(getString(R.string.store_all_categories));
        keys.add(null);
        int sel = 0;
        for (Map.Entry<String, Integer> e : p.categories.entrySet()) {
            if (category != null && e.getKey().equalsIgnoreCase(category)) sel = names.size();
            names.add(e.getKey() + " (" + e.getValue() + ")");
            keys.add(e.getKey());
        }
        categories.setOnItemSelectedListener(null);
        categories.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, names));
        categories.setSelection(sel, false);
        categories.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> a, View v, int pos, long id) {
                String want = keys.get(pos);
                if (want == null ? category != null : !want.equalsIgnoreCase(category)) {
                    category = want;
                    refresh();
                }
            }
            @Override public void onNothingSelected(AdapterView<?> a) {}
        });
    }

    private HttpClient http() throws Exception {
        AgentStore store = AgentStore.get(this);
        JSONObject cfg = store.config();
        String cred = new String(store.getSecret("credential"), StandardCharsets.UTF_8);
        return new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), cred);
    }

    /** One page of unapproved apps from the server; {@code fresh} starts again at the top. */
    private void loadCatalog(boolean fresh) {
        int gen = fresh ? ++catalogGen : catalogGen;
        int offset = fresh ? 0 : catalogRows();
        String q = search.getText().toString().trim();
        if (fresh) {
            rows.clear();
            adapter.notifyDataSetChanged();
            more.setVisibility(View.GONE);
        }
        Set<String> offered = new HashSet<>();
        for (StoreList.Item it : all) offered.add(it.id);
        new Thread(() -> {
            String err = null;
            List<JSONObject> got = new ArrayList<>();
            int total = 0;
            try {
                SyncEngine.Response r = http().get("/device/v1/store/catalog?q=" + URLEncoder.encode(q, "UTF-8")
                        + "&offset=" + offset + "&limit=" + CATALOG_PAGE, null);
                if (r.status / 100 != 2 && r.status != 404) {
                    err = errorOf(r);
                } else if (r.status != 404) {
                    JSONObject page = new JSONObject(r.body);
                    total = page.optInt("total");
                    JSONArray items = page.optJSONArray("items");
                    for (int i = 0; items != null && i < items.length(); i++) {
                        JSONObject it = items.getJSONObject(i);
                        // Apps the store already offers here aren't listed again.
                        if (!offered.contains(it.optString("package_id"))) got.add(it);
                    }
                }
            } catch (Exception e) {
                err = String.valueOf(e.getMessage());
            }
            String e2 = err;
            int t2 = total;
            ui.post(() -> {
                if (gen != catalogGen || !showUnapproved) return;
                if (e2 != null) {
                    empty.setVisibility(View.VISIBLE);
                    empty.setText(getString(R.string.store_catalog_failed, e2));
                    more.setVisibility(View.GONE);
                    return;
                }
                catalogTotal = t2;
                rows.addAll(got);
                adapter.notifyDataSetChanged();
                empty.setVisibility(rows.isEmpty() ? View.VISIBLE : View.GONE);
                empty.setText(R.string.store_no_match);
                more.setVisibility(offset + CATALOG_PAGE < catalogTotal ? View.VISIBLE : View.GONE);
            });
        }).start();
    }

    private int catalogRows() {
        int n = 0;
        for (Object o : rows) if (o instanceof JSONObject) n++;
        return n;
    }

    private static String errorOf(SyncEngine.Response r) {
        try {
            return new JSONObject(r.body).getJSONObject("error").getString("message");
        } catch (Exception e) {
            return "HTTP " + r.status;
        }
    }

    private final class Adapter extends BaseAdapter {
        @Override public int getCount() { return rows.size(); }
        @Override public Object getItem(int i) { return rows.get(i); }
        @Override public long getItemId(int i) { return i; }
        @Override public boolean isEnabled(int i) { return false; }

        @Override
        public View getView(int i, View convert, ViewGroup parent) {
            Object o = rows.get(i);
            return o instanceof StoreList.Item ? appRow((StoreList.Item) o) : catalogRow((JSONObject) o);
        }
    }

    private View rowShell(LinearLayout words, View icon, View action) {
        LinearLayout card = Ui.card(this);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        int size = Ui.dp(this, 44);
        LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(size, size);
        ip.rightMargin = Ui.dp(this, 14);
        row.addView(icon, ip);
        row.addView(words, Ui.weight(1));
        if (action != null) row.addView(action);
        card.addView(row);
        // ListView items need AbsListView parameters; the card keeps its own margins inside.
        LinearLayout wrap = new LinearLayout(this);
        wrap.addView(card);
        return wrap;
    }

    private View appRow(StoreList.Item it) {
        JSONObject v = (JSONObject) it.data;
        String pkg = it.id;
        PackageManager pm = getPackageManager();
        ImageView icon = new ImageView(this);
        try {
            icon.setImageDrawable(pm.getApplicationIcon(pkg));
        } catch (PackageManager.NameNotFoundException e) {
            icon.setImageResource(android.R.drawable.sym_def_app_icon);
        }
        boolean fromPlay = v.optBoolean(FROM_PLAY, false);
        LinearLayout words = Ui.column(this);
        words.addView(Ui.text(this, it.name, 16, true));
        String sub = it.category != null ? pkg + " · " + it.category : pkg;
        if (!pkg.contentEquals(it.name) || it.category != null) words.addView(Ui.text(this, sub, 13, false));
        if (fromPlay) words.addView(Ui.text(this, getString(R.string.store_from_play), 13, false));
        if (it.update) words.addView(Ui.pill(this, getString(R.string.store_update_available), Ui.Tone.ATTENTION));
        Intent launch = pm.getLaunchIntentForPackage(pkg);
        Button act;
        if (installing.contains(pkg)) {
            act = Ui.button(this, getString(R.string.store_installing), true);
            act.setEnabled(false);
        } else if (it.installed && !it.update) {
            act = Ui.button(this, getString(R.string.store_open), false);
            act.setEnabled(launch != null);
            if (launch != null) act.setOnClickListener(x -> startActivity(launch));
        } else if (fromPlay) {
            // Google Play installs it; the agent only opens the app's page.
            act = Ui.button(this, getString(R.string.store_install), true);
            act.setOnClickListener(x -> startActivity(net.yplo.mydm.agent.backend.PlayApps.playPage(pkg)));
        } else {
            act = Ui.button(this, getString(it.update ? R.string.store_update : R.string.store_install), true);
            act.setOnClickListener(x -> install(v, pkg, act, words));
        }
        return rowShell(words, icon, act);
    }

    private void install(JSONObject v, String pkg, Button act, LinearLayout words) {
        AgentStore store = AgentStore.get(this);
        installing.add(pkg);
        act.setEnabled(false);
        act.setText(R.string.store_installing);
        new Thread(() -> {
            String err = null;
            try {
                DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
                new AppInstaller(this, dpm, AdminReceiver.component(this), http()).installAvailable(v);
                store.queueEvent("app.install_requested", java.time.Instant.now(), new JSONObject().put("package", pkg));
            } catch (Exception e) {
                err = e.getMessage();
            }
            String e2 = err;
            runOnUiThread(() -> {
                installing.remove(pkg);
                if (e2 != null) {
                    act.setText(R.string.store_try_again);
                    act.setEnabled(true);
                    words.addView(Ui.text(this, getString(R.string.store_not_installed, e2), 13, false));
                } else {
                    all = available();
                    refresh();
                }
            });
        }).start();
    }

    private View catalogRow(JSONObject c) {
        String name = c.optString("name", c.optString("package_id"));
        LinearLayout words = Ui.column(this);
        words.addView(Ui.text(this, name, 16, true));
        List<String> meta = new ArrayList<>();
        for (String k : new String[] {"publisher", "version"}) if (!c.optString(k).isEmpty()) meta.add(c.optString(k));
        if (!c.optString("source").isEmpty()) meta.add(getString(R.string.store_from_source, c.optString("source")));
        if (!meta.isEmpty()) words.addView(Ui.text(this, android.text.TextUtils.join(" · ", meta), 13, false));
        String desc = c.optString("description");
        if (!desc.isEmpty()) {
            TextView d = Ui.text(this, desc, 13, false);
            d.setMaxLines(2);
            d.setEllipsize(android.text.TextUtils.TruncateAt.END);
            words.addView(d);
        }
        JSONObject r = c.optJSONObject("request");
        String state = r == null ? null : r.optString("state");
        if (state != null) {
            int label = "approved".equals(state) ? R.string.store_approved : "denied".equals(state) ? R.string.store_denied : R.string.store_requested;
            Ui.Tone tone = "approved".equals(state) ? Ui.Tone.GOOD : "denied".equals(state) ? Ui.Tone.OFF : Ui.Tone.ATTENTION;
            words.addView(Ui.pill(this, getString(label), tone));
            if (!r.optString("note").isEmpty()) words.addView(Ui.text(this, getString(R.string.store_note_from_it, r.optString("note")), 13, false));
        }
        Button act = null;
        if (state == null || "denied".equals(state)) {
            act = Ui.button(this, getString(R.string.store_request), false);
            act.setOnClickListener(x -> ask(c, name));
        }
        ImageView icon = new ImageView(this);
        icon.setImageResource(android.R.drawable.sym_def_app_icon);
        return rowShell(words, icon, act);
    }

    private void ask(JSONObject c, String name) {
        EditText reason = new EditText(this);
        reason.setHint(R.string.store_reason_hint);
        reason.setMinLines(3);
        reason.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        int pad = Ui.dp(this, 20);
        LinearLayout box = new LinearLayout(this);
        box.setPadding(pad, Ui.dp(this, 8), pad, 0);
        box.addView(reason, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(this)
                .setTitle(getString(R.string.store_request_title, name))
                .setView(box)
                .setNegativeButton(R.string.store_cancel, null)
                .setPositiveButton(R.string.store_send, (d, w) -> send(c, reason.getText().toString()))
                .show();
    }

    private void send(JSONObject c, String reason) {
        new Thread(() -> {
            String err = null;
            try {
                JSONObject body = new JSONObject()
                        .put("feed_id", c.optString("feed_id"))
                        .put("package_id", c.optString("package_id"));
                String r = reason.trim();
                if (!r.isEmpty()) body.put("reason", r.length() > 500 ? r.substring(0, 500) : r);
                SyncEngine.Response resp = http().post("/device/v1/store/requests", body);
                if (resp.status / 100 != 2) err = errorOf(resp);
            } catch (Exception e) {
                err = String.valueOf(e.getMessage());
            }
            String e2 = err;
            runOnUiThread(() -> {
                android.widget.Toast.makeText(this, e2 == null ? getString(R.string.store_request_sent)
                        : getString(R.string.store_request_failed, e2), android.widget.Toast.LENGTH_LONG).show();
                loadCatalog(true);
            });
        }).start();
    }
}
