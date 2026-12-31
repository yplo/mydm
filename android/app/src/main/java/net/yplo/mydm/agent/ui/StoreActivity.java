// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.text.InputType;
import android.widget.EditText;
import android.widget.GridView;
import android.widget.ImageView;
import android.widget.PopupMenu;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.snackbar.Snackbar;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.AppInstaller;
import net.yplo.mydm.agent.backend.StoreAppDetails;
import net.yplo.mydm.agent.backend.StoreHistory;
import net.yplo.mydm.agent.backend.WebAppShortcuts;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.AppDetails;
import net.yplo.mydm.core.InstallHistory;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.StoreIcons;
import net.yplo.mydm.core.StoreList;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.WebApps;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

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
 *
 * <p>Material 3: search field, filter chips, a category chip and one card per app in a grid whose
 * column count follows the window size ({@code @integer/store_columns}). A card shows two lines of the
 * app's description; tapping it opens the whole text in a sheet, with the same button.
 */
public final class StoreActivity extends AgentActivity {
    /** Extra: the web app to ask the launcher for as soon as the screen is in front. */
    private static final String ADD_WEB_APP = "add_web_app";

    /** Marks an {@code android.play_app@1} entry in the list (installed by the Play Store). */
    private static final String FROM_PLAY = "_from_play";
    private static final int CATALOG_PAGE = 50;

    /** Opens the store and asks for this web app's home screen shortcut (from its notification). */
    public static Intent addWebApp(android.content.Context ctx, String id) {
        return new Intent(ctx, StoreActivity.class).putExtra(ADD_WEB_APP, id)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
    }

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final List<Object> rows = new ArrayList<>();
    private final Set<String> installing = new HashSet<>();
    /** The buttons that say what an install does now, by package. */
    private final Map<MaterialButton, String> steps = new WeakHashMap<>();
    private TextInputEditText search;
    private ChipGroup filters;
    private Chip categories;
    private MaterialSwitch unapproved;
    private TextView note;
    /** How Refresh goes, and its entry in the top bar. */
    private CheckLine check;
    private android.view.MenuItem refreshItem;
    private TextView empty;
    private MaterialButton more;
    /** Install all updates (contract §85), over the list on All apps and Updates. */
    private MaterialButton updateAll;
    private GridView grid;
    private Adapter adapter;
    private List<StoreList.Item> all = new ArrayList<>();
    private StoreList.Filter filter = StoreList.Filter.ALL;
    private String category;
    private boolean showUnapproved;
    private boolean showHistory;
    private int catalogTotal;
    private int catalogGen;
    /** The descriptions the phone holds ({@link AppDetails}). */
    private JSONObject described = new JSONObject();
    /** The open details of an app, and how to draw them again. */
    private BottomSheetDialog sheet;
    private Runnable drawSheet;
    /** The kept icon of each app the history may tell of: package to SHA-256. */
    private java.util.Map<String, String> historyIcons = java.util.Collections.emptyMap();
    /** Decoded icons of offered apps by SHA-256: rows are made again on every scroll. */
    private final android.util.LruCache<String, android.graphics.Bitmap> icons = new android.util.LruCache<>(64);

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        StoreLauncher.dropForeignExtras(getIntent());
        setContent(R.layout.activity_store, true);
        ((MaterialToolbar) findViewById(R.id.toolbar)).setTitle(R.string.app_store);
        search = findViewById(R.id.search);
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b2, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b2, int c) {}
            @Override public void afterTextChanged(Editable e) {
                ui.removeCallbacks(refreshSoon);
                ui.postDelayed(refreshSoon, StoreList.typingPause(e.toString(), showUnapproved));
            }
        });
        filters = findViewById(R.id.filters);
        categories = findViewById(R.id.category);
        categories.setChipIconResource(R.drawable.ic_apps);
        categories.setChipIconVisible(true);
        unapproved = findViewById(R.id.unapproved);
        unapproved.setOnCheckedChangeListener((v, on) -> {
            if (on == showUnapproved) return;
            showUnapproved = on;
            if (on) showHistory = false;
            refresh();
        });
        note = findViewById(R.id.note);
        check = new CheckLine(this, this::checked);
        ((LinearLayout) note.getParent()).addView(check, ((LinearLayout) note.getParent()).indexOfChild(note));
        LinearLayout top = (LinearLayout) note.getParent();
        updateAll = Ui.button(this, "", Ui.ButtonStyle.FILLED, R.drawable.ic_download);
        updateAll.setVisibility(View.GONE);
        updateAll.setOnClickListener(v -> installAllUpdates());
        LinearLayout.LayoutParams up = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        up.topMargin = Ui.dp(this, 4);
        top.addView(updateAll, top.indexOfChild(note) + 1, up);
        empty = findViewById(R.id.empty);
        more = findViewById(R.id.more);
        more.setOnClickListener(v -> loadCatalog(false));
        grid = findViewById(R.id.apps);
        adapter = new Adapter();
        grid.setAdapter(adapter);
        // Lab screenshots and links: --es query, --es filter, --ez unapproved, --ez history.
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
        showHistory = !showUnapproved && getIntent().getBooleanExtra("history", false);
    }

    private final Runnable refreshSoon = this::refresh;
    /** Redraws the menu when the person's pause ends while the store is open. */
    private final PauseEndWatch pauseWatch = new PauseEndWatch(this, this::drawPause);

    /**
     * Pause downloads or Resume in the top bar's menu (contract §45.3: "on the status screen and in
     * the store"). In a kiosk the pause is offered only with {@code user_pause.in_kiosk}; Resume
     * always, since it only lets downloads go again.
     */
    private void drawPause() {
        MaterialToolbar bar = findViewById(R.id.toolbar);
        bar.getMenu().clear();
        refreshItem = bar.getMenu().add(R.string.store_refresh).setIcon(R.drawable.ic_refresh).setEnabled(!check.busy());
        refreshItem.setShowAsAction(android.view.MenuItem.SHOW_AS_ACTION_ALWAYS);
        refreshItem.setOnMenuItemClickListener(i -> {
            check.press();
            return true;
        });
        boolean kiosk = net.yplo.mydm.agent.backend.DownloadGate.inKiosk(this);
        String c = net.yplo.mydm.agent.backend.DownloadGate.pauseControl(this, kiosk);
        if (net.yplo.mydm.core.DownloadRules.CONTROL_RESUME.equals(c)) {
            bar.getMenu().add(R.string.downloads_resume).setOnMenuItemClickListener(i -> {
                PausePicker.resume(this, this::pauseChanged);
                return true;
            });
        } else if (net.yplo.mydm.core.DownloadRules.CONTROL_PAUSE.equals(c)) {
            bar.getMenu().add(R.string.downloads_pause).setOnMenuItemClickListener(i -> {
                PausePicker.show(this, kiosk, this::pauseChanged);
                return true;
            });
        }
    }

    /** The check for changes began or ended: once the policy is read, the list comes again. */
    private void checked() {
        if (refreshItem != null) refreshItem.setEnabled(!check.busy());
        if (check.busy()) return;
        all = available();
        fetchIcons();
        fetchDetails();
        refresh();
    }

    /** The person paused or resumed: redraw, and time the redraw at the new pause's end. */
    private void pauseChanged() {
        drawPause();
        pauseWatch.start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        InstallNotifications.watch(() -> runOnUiThread(this::stepsChanged));
        all = available();
        fetchIcons();
        fetchDetails();
        drawPause();
        pauseWatch.start();
        JSONObject agentUi = StatusActivity.agentUi(AgentStore.get(this));
        boolean allowed = agentUi.optBoolean("store_show_unapproved", false);
        unapproved.setVisibility(allowed ? View.VISIBLE : View.GONE);
        if (!allowed) showUnapproved = false;
        unapproved.setChecked(showUnapproved);
        refresh();
        check.resume();
        String add = getIntent().getStringExtra(ADD_WEB_APP);
        if (add != null) {
            getIntent().removeExtra(ADD_WEB_APP);
            WebApps.App app = WebAppActivity.find(this, add);
            if (app != null) addToHome(app);
        }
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
        InstallNotifications.watch(null);
        unregisterReceiver(packages);
        check.pause();
        pauseWatch.stop();
    }

    private final android.content.BroadcastReceiver packages = new android.content.BroadcastReceiver() {
        @Override
        public void onReceive(android.content.Context c, Intent i) {
            all = available();
            if (!showUnapproved) refresh();
        }
    };

    /** Install types the agent carries out by itself: listed without a button to install. */
    private static boolean required(JSONObject v) {
        return net.yplo.mydm.core.AppIcons.required(v.optString("installType"));
    }

    /**
     * The apps of everything the agent holds (verified policies only), as store items: those
     * offered (AVAILABLE) and those the organization installs by itself.
     */
    private List<StoreList.Item> available() {
        List<StoreList.Item> out = new ArrayList<>();
        described = StoreAppDetails.held(this);
        AgentStore store = AgentStore.get(this);
        PolicyMerge.Result m = StatusActivity.held(store);
        if (m == null) return out;
        StoreHistory.look(this, m.settings);
        JSONObject kiosk = store.backendState().optJSONObject("kiosk");
        boolean play = net.yplo.mydm.agent.backend.PlayApps.hasPlayStore(this);
        PackageManager pm = getPackageManager();
        boolean inKiosk = kiosk != null && !kiosk.optBoolean("suspended");
        for (PolicyMerge.Merged x : m.settings) {
            // Web apps, required ones too: this is where a person adds one to the home screen.
            if ("android.web_app".equals(x.setting.typeName()) && x.setting.major() == 1) {
                WebApps.App w = WebApps.of((JSONObject) x.setting.value);
                if (w.usable() && !inKiosk) {
                    out.add(new StoreList.Item(w.id, w.title, null, WebAppShortcuts.isPinned(this, w.id), false, w, w.startUrl));
                }
                continue;
            }
            boolean fromPlay = "android.play_app".equals(x.setting.typeName());
            if (fromPlay && !play) continue;
            if (!(fromPlay || "android.applications".equals(x.setting.typeName())) || x.setting.major() != 1) continue;
            JSONObject v = (JSONObject) x.setting.value;
            if (!"AVAILABLE".equals(v.optString("installType")) && !required(v)) continue;
            // The agent updates itself; it isn't an app of the store.
            if (getPackageName().equals(v.optString("packageName"))) continue;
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
            // "Do nothing" where the app isn't there (contract §81).
            if (!installed && net.yplo.mydm.core.AppChoices.hiddenWhenMissing(v)) continue;
            // An update people start themselves gets its button, also for an app the organization installs.
            boolean managed = required(v) && !(update && net.yplo.mydm.core.AppChoices.step(v, have) == net.yplo.mydm.core.AppChoices.Step.PEOPLE_UPDATE);
            String category = mdm == null ? null : mdm.optString("category", null);
            AppDetails about = about(v);
            if (category == null || category.trim().isEmpty()) category = about.category;
            // Its update waits for the person: Install all updates asks for it (contract §85).
            boolean policyUpdate = !fromPlay && update && net.yplo.mydm.core.AppChoices.policyUpdate(v, have, required(v));
            out.add(new StoreList.Item(pkg, AppInstaller.displayName(this, v).toString(), category, installed, update, d,
                    pkg, about.publisher, about.description).required(managed).policyUpdate(policyUpdate));
        }
        return out;
    }

    private AppDetails about(JSONObject setting) {
        JSONObject mdm = setting.optJSONObject("mdm");
        return AppDetails.of(described, mdm == null ? null : mdm.optString("app_id", null));
    }

    /** Asks for the descriptions of the listed apps when it is time, and draws them once they are here. */
    private void fetchDetails() {
        Set<String> wanted = new java.util.TreeSet<>();
        for (StoreList.Item it : all) {
            JSONObject mdm = it.data instanceof JSONObject ? ((JSONObject) it.data).optJSONObject("mdm") : null;
            String id = mdm == null ? "" : mdm.optString("app_id");
            if (!id.isEmpty()) wanted.add(id);
        }
        android.content.Context app = getApplicationContext();
        new Thread(() -> {
            try {
                if (!StoreAppDetails.refresh(app, http(), wanted)) return;
                ui.post(() -> {
                    all = available();
                    if (!showUnapproved && !showHistory) refresh();
                });
            } catch (Exception e) {
                // Not enrolled any more: the store shows what the policy says.
            }
        }).start();
    }

    private static boolean contains(JSONArray a, String s) {
        for (int i = 0; a != null && i < a.length(); i++) if (s.equals(a.optString(i))) return true;
        return false;
    }

    private void refresh() {
        String q = search.getText().toString();
        for (StoreList.Item it : all) it.busy = installing.contains(it.id) || InstallNotifications.step(it.id) != null;
        StoreList.Page p = StoreList.page(all, q, category, filter, 0, Integer.MAX_VALUE);
        if (StoreList.gone(p, category)) {
            category = null;
            p = StoreList.page(all, q, null, filter, 0, Integer.MAX_VALUE);
        }
        drawFilters(p);
        drawCategories(p);
        boolean listed = !showHistory && !showUnapproved
                && (filter == StoreList.Filter.ALL || filter == StoreList.Filter.UPDATES);
        updateAll.setVisibility(listed && p.policyUpdates >= 1 ? View.VISIBLE : View.GONE);
        if (p.policyUpdates >= 1) updateAll.setText(getString(R.string.store_install_all_updates, p.policyUpdates));
        if (showHistory) {
            drawHistory(q);
            return;
        }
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
        if (sheet != null && drawSheet != null) drawSheet.run();
    }

    /** What was installed, updated and removed in the last year (contract §72), newest first. */
    private void drawHistory(String q) {
        catalogGen++; // an answer still on its way isn't for this page
        categories.setVisibility(View.GONE);
        more.setVisibility(View.GONE);
        note.setVisibility(View.VISIBLE);
        note.setText(R.string.store_history_note);
        AgentStore store = AgentStore.get(this);
        // Required apps are in the list where the policy lets people see the settings at all.
        boolean required = !"off".equals(StatusActivity.agentUi(store).optString("show_settings", "basic"));
        JSONObject kiosk = store.backendState().optJSONObject("kiosk");
        boolean inKiosk = kiosk != null && !kiosk.optBoolean("suspended");
        historyIcons = net.yplo.mydm.agent.backend.StoreAppIcons.byPackage(this);
        rows.clear();
        for (InstallHistory.Entry e : StoreHistory.list(this, q, required)) {
            if (!inKiosk || contains(kiosk.optJSONArray("apps"), e.pkg)) rows.add(e);
        }
        adapter.notifyDataSetChanged();
        empty.setVisibility(rows.isEmpty() ? View.VISIBLE : View.GONE);
        empty.setText(q.trim().isEmpty() ? R.string.store_history_none : R.string.store_no_match);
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
            Chip chip = new Chip(this, null, com.google.android.material.R.attr.chipStyle);
            chip.setText((String) x[1]);
            chip.setCheckable(true);
            chip.setCheckedIconVisible(true);
            chip.setChecked(!showUnapproved && !showHistory && which == filter);
            chip.setOnClickListener(v -> {
                filter = which;
                showHistory = false;
                showUnapproved = false;
                unapproved.setChecked(false);
                refresh();
            });
            filters.addView(chip);
        }
        Chip history = new Chip(this, null, com.google.android.material.R.attr.chipStyle);
        history.setText(R.string.store_history);
        history.setCheckable(true);
        history.setCheckedIconVisible(true);
        history.setChecked(showHistory);
        history.setOnClickListener(v -> {
            showHistory = true;
            showUnapproved = false;
            unapproved.setChecked(false);
            refresh();
        });
        filters.addView(history);
    }

    private void drawCategories(StoreList.Page p) {
        if (p.categories.isEmpty() && category == null) {
            categories.setVisibility(View.GONE);
            return;
        }
        categories.setVisibility(View.VISIBLE);
        categories.setText(category == null ? getString(R.string.store_all_categories)
                : StoreList.NO_CATEGORY.equals(category) ? getString(R.string.store_no_category) : category);
        categories.setOnClickListener(v -> {
            PopupMenu menu = new PopupMenu(this, categories);
            List<String> keys = new ArrayList<>();
            menu.getMenu().add(0, 0, 0, getString(R.string.store_all_categories));
            keys.add(null);
            for (Map.Entry<String, Integer> e : p.categories.entrySet()) {
                menu.getMenu().add(0, keys.size(), keys.size(), e.getKey() + " (" + e.getValue() + ")");
                keys.add(e.getKey());
            }
            // Last: the apps without a category, so that the numbers add up.
            if (p.uncategorized >= 0) {
                menu.getMenu().add(0, keys.size(), keys.size(), getString(R.string.store_no_category) + " (" + p.uncategorized + ")");
                keys.add(StoreList.NO_CATEGORY);
            }
            menu.setOnMenuItemClickListener(item -> {
                String want = keys.get(item.getItemId());
                if (want == null ? category != null : !want.equalsIgnoreCase(category)) {
                    category = want;
                    refresh();
                }
                return true;
            });
            menu.show();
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
                err = net.yplo.mydm.core.DeviceAddress.shownIn(String.valueOf(e.getMessage()));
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
        @Override public boolean areAllItemsEnabled() { return false; }

        @Override
        public View getView(int i, View convert, ViewGroup parent) {
            Object o = rows.get(i);
            if (o instanceof InstallHistory.Entry) return historyRow((InstallHistory.Entry) o);
            return o instanceof StoreList.Item ? appRow((StoreList.Item) o) : catalogRow((JSONObject) o);
        }
    }

    /**
     * One app as a Material card: icon, name and details, then the action button. Cards share a row
     * in the grid, so each fills its cell.
     */
    private View rowShell(LinearLayout words, View icon, View action) {
        MaterialCardView card = Ui.cardView(this);
        LinearLayout inner = (LinearLayout) card.getChildAt(0);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(Ui.dp(this, 56));
        int size = Ui.dp(this, 48);
        LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(size, size);
        ip.rightMargin = Ui.dp(this, 16);
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        row.addView(icon, ip);
        row.addView(words, Ui.weight(1));
        if (action != null) {
            LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            bp.leftMargin = Ui.dp(this, 8);
            row.addView(action, bp);
        }
        inner.addView(row);
        card.setLayoutParams(new android.widget.AbsListView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return card;
    }

    private static TextView oneLine(TextView t) {
        t.setSingleLine(true);
        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        return t;
    }

    /** A web app: its own icon, and Open or Add to home screen. */
    private View webAppRow(StoreList.Item it) {
        WebApps.App app = (WebApps.App) it.data;
        ImageView icon = new ImageView(this);
        android.graphics.Bitmap b = WebAppShortcuts.icon(this, app);
        if (b != null) icon.setImageBitmap(b);
        else setCategoryIcon(icon, it.name, null);
        LinearLayout words = Ui.column(this);
        TextView title = Ui.title(this, it.name);
        title.setMaxLines(2);
        title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        words.addView(title);
        words.addView(oneLine(Ui.text(this, getString(R.string.setting_android_web_app), false)));
        boolean canPin = getSystemService(android.content.pm.ShortcutManager.class).isRequestPinShortcutSupported();
        MaterialButton act;
        if (it.installed || !canPin) {
            act = Ui.button(this, getString(R.string.store_open), Ui.ButtonStyle.OUTLINED, 0);
            act.setOnClickListener(x -> WebAppShortcuts.launch(this, app.id));
        } else {
            act = Ui.button(this, getString(R.string.web_app_add), Ui.ButtonStyle.FILLED, 0);
            act.setOnClickListener(x -> addToHome(app));
        }
        return rowShell(words, icon, act);
    }

    /** "Not installed: why", the same in the list, the history and the message after a try. */
    private String notInstalled(String why) {
        String said = InstallFailures.text(this, why);
        return said == null ? getString(R.string.store_history_failed) : getString(R.string.store_not_installed, said);
    }

    private void addToHome(WebApps.App app) {
        if (!WebAppShortcuts.pin(this, app)) Snackbar.make(grid, R.string.web_app_not_added, Snackbar.LENGTH_LONG).show();
    }

    /**
     * The icon of an app that isn't installed: the one of {@code sha} (the policy's, or the one
     * kept for the history), else the picture of its category.
     */
    private void setServerIcon(ImageView icon, String sha, String name, String category) {
        android.graphics.Bitmap b = sha == null ? null : icons.get(sha);
        if (b == null && sha != null) {
            b = net.yplo.mydm.agent.backend.StoreAppIcons.icon(this, sha, Ui.dp(this, 48));
            if (b != null) icons.put(sha, b);
        }
        if (b != null) icon.setImageBitmap(b);
        else setCategoryIcon(icon, name, category);
    }

    /** Fetches icons the last sync didn't bring, and draws them once they are here. */
    private void fetchIcons() {
        android.content.Context app = getApplicationContext();
        new Thread(() -> {
            try {
                PolicyMerge.Result m = StatusActivity.held(AgentStore.get(app));
                if (m == null || !net.yplo.mydm.agent.backend.StoreAppIcons.missing(app, m.settings)) return;
                if (net.yplo.mydm.agent.backend.StoreAppIcons.refresh(app, http(), m.settings)) {
                    ui.post(() -> {
                        if (showHistory) refresh();
                        else adapter.notifyDataSetChanged();
                    });
                }
            } catch (Exception e) {
                // Not enrolled any more: the categories' pictures stay.
            }
        }).start();
    }

    /** The first two lines of a description, as one run of text. */
    private void addAbout(LinearLayout words, String description) {
        if (description == null || description.isEmpty()) return;
        TextView d = Ui.text(this, description.replaceAll("\\s+", " "), false);
        d.setMaxLines(2);
        d.setEllipsize(android.text.TextUtils.TruncateAt.END);
        words.addView(d);
    }

    private ImageView appIcon(StoreList.Item it) {
        ImageView icon = new ImageView(this);
        try {
            icon.setImageDrawable(getPackageManager().getApplicationIcon(it.id));
        } catch (PackageManager.NameNotFoundException e) {
            // Not installed: the icon its policy names, else its category's.
            setServerIcon(icon, net.yplo.mydm.core.AppIcons.ofApp((JSONObject) it.data), it.name, it.category);
        }
        return icon;
    }

    private View appRow(StoreList.Item it) {
        if (it.data instanceof WebApps.App) return webAppRow(it);
        JSONObject v = (JSONObject) it.data;
        String pkg = it.id;
        LinearLayout words = Ui.column(this);
        TextView title = Ui.title(this, it.name);
        // A package name (app not installed yet) has no spaces to wrap at: keep it on one line.
        title.setMaxLines(pkg.contentEquals(it.name) ? 1 : 2);
        title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        words.addView(title);
        // The package name stays out of the list (owner, 30 Dec 2026): the details page has it.
        if (it.category != null) words.addView(oneLine(Ui.text(this, it.category, false)));
        addAbout(words, about(v).description);
        addStanding(words, it);
        View card = rowShell(words, appIcon(it), appAction(it));
        card.setOnClickListener(x -> openApp(pkg));
        return card;
    }

    /** Where an app comes from and how it stands. */
    private void addStanding(LinearLayout words, StoreList.Item it) {
        JSONObject v = (JSONObject) it.data;
        String pkg = it.id;
        boolean fromPlay = v.optBoolean(FROM_PLAY, false);
        if (fromPlay) words.addView(Ui.text(this, getString(R.string.store_from_play), false));
        if (it.update) words.addView(chip(Ui.stateChip(this, getString(R.string.store_update_available), Ui.Tone.ATTENTION)));
        boolean required = required(v);
        if (required) {
            JSONObject mdm = v.optJSONObject("mdm");
            // The agent tries it again in a later round; until then people see that it failed, and why.
            InstallHistory.Entry failed = fromPlay || it.installed && !it.update ? null
                    : StoreHistory.lastFailure(this, pkg, mdm == null ? -1 : mdm.optLong("versionCode", -1));
            if (failed == null) {
                words.addView(Ui.text(this, getString(it.installed ? R.string.store_required : R.string.store_required_waiting), false));
            } else {
                words.addView(Ui.text(this, notInstalled(failed.detail) + " · " + getString(R.string.store_retry_waiting), true));
            }
        }
    }

    private static int stepWord(String pkg) {
        InstallNotifications.Step s = InstallNotifications.step(pkg);
        return s == null ? R.string.store_starting : s.button;
    }

    /** An install went on: say so on its buttons, and draw the list again when one began or ended. */
    private void stepsChanged() {
        boolean ended = false;
        Set<String> said = new HashSet<>();
        for (Map.Entry<MaterialButton, String> e : steps.entrySet()) {
            String pkg = e.getValue();
            if (InstallNotifications.step(pkg) == null) ended |= !installing.contains(pkg);
            else e.getKey().setText(stepWord(pkg));
            said.add(pkg);
        }
        if (!ended && said.containsAll(InstallNotifications.running())) return;
        steps.clear();
        all = available();
        refresh();
    }

    /** The button of an app, or null when there is nothing to press. */
    private MaterialButton appAction(StoreList.Item it) {
        JSONObject v = (JSONObject) it.data;
        String pkg = it.id;
        boolean fromPlay = v.optBoolean(FROM_PLAY, false);
        // A policy app whose update waits for the person is listed as optional (it.required false).
        boolean required = it.required;
        Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
        MaterialButton act = null;
        if (installing.contains(pkg) || InstallNotifications.step(pkg) != null) {
            act = Ui.button(this, getString(stepWord(pkg)), Ui.ButtonStyle.FILLED, 0);
            act.setEnabled(false);
            steps.put(act, pkg);
        } else if (required ? it.installed : it.installed && !it.update) {
            act = Ui.button(this, getString(R.string.store_open), Ui.ButtonStyle.OUTLINED, 0);
            act.setEnabled(launch != null);
            if (launch != null) act.setOnClickListener(x -> startActivity(launch));
        } else if (required && !fromPlay) {
            // The agent installs it by itself: nothing to press.
            act = null;
        } else if (fromPlay) {
            // Google Play installs it; the agent only opens the app's page.
            act = Ui.button(this, getString(R.string.store_install), Ui.ButtonStyle.FILLED, R.drawable.ic_open_in_new);
            act.setOnClickListener(x -> startActivity(net.yplo.mydm.agent.backend.PlayApps.playPage(pkg)));
        } else {
            act = Ui.button(this, getString(it.update ? R.string.store_update : R.string.store_install), Ui.ButtonStyle.FILLED, R.drawable.ic_download);
            MaterialButton b = act;
            act.setOnClickListener(x -> install(v, pkg, b));
        }
        return act;
    }

    private void openApp(String pkg) {
        openSheet(() -> {
            for (StoreList.Item it : all) {
                if (!it.id.equals(pkg) || !(it.data instanceof JSONObject)) continue;
                JSONObject v = (JSONObject) it.data;
                AppDetails a = about(v);
                LinearLayout words = Ui.column(this);
                words.addView(Ui.headline(this, it.name));
                if (a.publisher != null) words.addView(Ui.text(this, a.publisher, false));
                addStanding(words, it);
                return details(appIcon(it), words, appAction(it), a.description, new String[][] {
                    {getString(R.string.store_category), it.category},
                    {getString(R.string.store_version), version(v, pkg)},
                    {getString(R.string.store_package), pkg},
                    {getString(R.string.key_helpdesk_website), a.website},
                });
            }
            return null;
        });
    }

    /** The version the policy offers, else the installed one. */
    private String version(JSONObject v, String pkg) {
        JSONObject mdm = v.optJSONObject("mdm");
        String offered = mdm == null ? "" : mdm.optString("version", mdm.optString("versionName"));
        if (!offered.isEmpty()) return offered;
        try {
            return getPackageManager().getPackageInfo(pkg, 0).versionName;
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        }
    }

    /**
     * Details of an app in a sheet over the list. {@code draw} gives what is in it and is asked again
     * when the list changes, so the state and the button stay right; null: the app is gone.
     */
    private void openSheet(java.util.function.Supplier<View> draw) {
        if (sheet != null) sheet.dismiss();
        BottomSheetDialog d = new BottomSheetDialog(this);
        androidx.core.widget.NestedScrollView scroll = new androidx.core.widget.NestedScrollView(this);
        drawSheet = () -> {
            View v = draw.get();
            if (v == null) {
                d.dismiss();
                return;
            }
            int at = scroll.getScrollY();
            scroll.removeAllViews();
            scroll.addView(v);
            scroll.post(() -> scroll.scrollTo(0, at));
        };
        d.setContentView(scroll);
        // The whole height at once: half a sheet would show half a description.
        d.getBehavior().setSkipCollapsed(true);
        d.getBehavior().setState(BottomSheetBehavior.STATE_EXPANDED);
        d.setOnDismissListener(x -> {
            if (sheet != d) return;
            sheet = null;
            drawSheet = null;
        });
        sheet = d;
        drawSheet.run();
        if (sheet == d) d.show();
    }

    private View details(ImageView icon, LinearLayout words, MaterialButton act, String description, String[][] facts) {
        LinearLayout box = Ui.column(this);
        int pad = Ui.dp(this, 24);
        box.setPadding(pad, pad, pad, pad);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        int size = Ui.dp(this, 72);
        LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(size, size);
        ip.rightMargin = Ui.dp(this, 16);
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        top.addView(icon, ip);
        top.addView(words, Ui.weight(1));
        box.addView(top);
        if (act != null) {
            LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            bp.topMargin = Ui.dp(this, 16);
            box.addView(act, bp);
        }
        if (description != null && !description.isEmpty()) {
            // Plain text: nothing in it is a link or a style.
            TextView t = Ui.text(this, description, true);
            t.setTextIsSelectable(true);
            t.setPadding(0, Ui.dp(this, 16), 0, Ui.dp(this, 8));
            box.addView(t);
        }
        for (String[] f : facts) {
            if (f[1] == null || f[1].isEmpty()) continue;
            box.addView(Ui.keyValue(this, 0, f[0], f[1]));
            if (!f[1].startsWith("https://")) continue;
            MaterialButton open = Ui.button(this, getString(R.string.store_open_website), Ui.ButtonStyle.OUTLINED, R.drawable.ic_open_in_new);
            open.setOnClickListener(x -> {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, android.net.Uri.parse(f[1])));
                } catch (android.content.ActivityNotFoundException e) {
                    android.widget.Toast.makeText(this, R.string.web_app_no_browser, android.widget.Toast.LENGTH_LONG).show();
                }
            });
            box.addView(open);
        }
        return box;
    }

    /** One change: the app, what happened to it with the versions, when, and why it is there. */
    private View historyRow(InstallHistory.Entry e) {
        ImageView icon = new ImageView(this);
        try {
            icon.setImageDrawable(getPackageManager().getApplicationIcon(e.pkg));
        } catch (PackageManager.NameNotFoundException gone) {
            setServerIcon(icon, historyIcons.get(e.pkg), e.name, null);
        }
        LinearLayout words = Ui.column(this);
        TextView title = Ui.title(this, e.name);
        title.setMaxLines(e.pkg.equals(e.name) ? 1 : 2);
        title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        words.addView(title);
        String what;
        switch (e.action) {
            case InstallHistory.INSTALLED: what = getString(R.string.store_history_installed); break;
            case InstallHistory.UPDATED: what = getString(R.string.store_history_updated); break;
            case InstallHistory.REMOVED: what = getString(R.string.store_history_removed); break;
            default:
                what = notInstalled(e.detail);
        }
        words.addView(Ui.text(this, e.versions().isEmpty() ? what : what + " · " + e.versions(), true));
        String when = android.text.format.DateUtils.formatDateTime(this, e.at.toEpochMilli(),
                android.text.format.DateUtils.FORMAT_SHOW_DATE | android.text.format.DateUtils.FORMAT_SHOW_YEAR
                        | android.text.format.DateUtils.FORMAT_ABBREV_MONTH | android.text.format.DateUtils.FORMAT_SHOW_TIME);
        words.addView(Ui.text(this, e.required ? when + " · " + getString(R.string.store_history_managed) : when, false));
        return rowShell(words, icon, null);
    }

    private void install(JSONObject v, String pkg, MaterialButton act) {
        installing.add(pkg);
        act.setEnabled(false);
        act.setText(stepWord(pkg));
        steps.put(act, pkg);
        new Thread(() -> {
            String e2 = askFor(v, pkg);
            runOnUiThread(() -> {
                installing.remove(pkg);
                if (e2 != null) {
                    steps.remove(act);
                    act.setText(R.string.store_try_again);
                    act.setEnabled(true);
                    Snackbar.make(grid, notInstalled(e2), Snackbar.LENGTH_LONG).show();
                } else {
                    all = available();
                    refresh();
                }
            });
        }).start();
    }

    /**
     * Installs an app a person asked for, on a worker thread: the one path of Install, Update and
     * Install all updates. Null when it went, else why not.
     */
    private String askFor(JSONObject v, String pkg) {
        try {
            DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
            new AppInstaller(this, dpm, AdminReceiver.component(this), http()).installAvailable(v);
            AgentStore.get(this).queueEvent("app.install_requested", java.time.Instant.now(), new JSONObject().put("package", pkg));
            return null;
        } catch (Exception e) {
            return net.yplo.mydm.core.DeviceAddress.shownIn(e.getMessage());
        }
    }

    /**
     * Install all updates (docs/design/store-update-all.md): asks for every update the policy leaves
     * to the person, one after the other, each as its own Update button would. Optional apps keep
     * their own button. An app that stopped waiting in between is skipped.
     */
    private void installAllUpdates() {
        List<StoreList.Item> asked = StoreList.policyUpdates(all);
        if (asked.isEmpty()) return;
        updateAll.setEnabled(false);
        for (StoreList.Item it : asked) installing.add(it.id);
        refresh();
        new Thread(() -> {
            String failed = null;
            for (StoreList.Item it : asked) {
                String err = askFor((JSONObject) it.data, it.id);
                if (err != null && failed == null) failed = err;
                runOnUiThread(() -> {
                    installing.remove(it.id);
                    all = available();
                    refresh();
                });
            }
            String why = failed;
            runOnUiThread(() -> {
                updateAll.setEnabled(true);
                all = available();
                refresh();
                if (why != null) Snackbar.make(grid, notInstalled(why), Snackbar.LENGTH_LONG).show();
            });
        }).start();
    }

    private static String catalogName(JSONObject c) {
        return c.optString("name", c.optString("package_id"));
    }

    /** Where this phone's request for an unapproved app stands, and IT's answer. */
    private void addRequest(LinearLayout words, JSONObject c) {
        JSONObject r = c.optJSONObject("request");
        if (r == null) return;
        String state = r.optString("state");
        int label = "approved".equals(state) ? R.string.store_approved : "denied".equals(state) ? R.string.store_denied : R.string.store_requested;
        Ui.Tone tone = "approved".equals(state) ? Ui.Tone.GOOD : "denied".equals(state) ? Ui.Tone.OFF : Ui.Tone.ATTENTION;
        words.addView(chip(Ui.stateChip(this, getString(label), tone)));
        if (!r.optString("note").isEmpty()) words.addView(Ui.text(this, getString(R.string.store_note_from_it, r.optString("note")), false));
    }

    private MaterialButton requestAction(JSONObject c) {
        JSONObject r = c.optJSONObject("request");
        if (r != null && !"denied".equals(r.optString("state"))) return null;
        MaterialButton act = Ui.button(this, getString(R.string.store_request), Ui.ButtonStyle.TONAL, 0);
        act.setOnClickListener(x -> {
            if (sheet != null) sheet.dismiss();
            ask(c, catalogName(c));
        });
        return act;
    }

    private ImageView catalogIcon(JSONObject c) {
        ImageView icon = new ImageView(this);
        android.graphics.Bitmap own = sentIcon(c.optJSONObject("icon"));
        if (own != null) icon.setImageBitmap(own);
        else setKindIcon(icon, c.optString("name", null), null, c.optString("icon_kind", null));
        return icon;
    }

    private View catalogRow(JSONObject c) {
        LinearLayout words = Ui.column(this);
        words.addView(oneLine(Ui.title(this, catalogName(c))));
        List<String> meta = new ArrayList<>();
        for (String k : new String[] {"publisher", "version"}) if (!c.optString(k).isEmpty()) meta.add(c.optString(k));
        if (!c.optString("source").isEmpty()) meta.add(getString(R.string.store_from_source, c.optString("source")));
        if (!meta.isEmpty()) words.addView(oneLine(Ui.text(this, android.text.TextUtils.join(" · ", meta), false)));
        addAbout(words, c.optString("description"));
        addRequest(words, c);
        View card = rowShell(words, catalogIcon(c), requestAction(c));
        card.setOnClickListener(x -> openSheet(() -> {
            LinearLayout w = Ui.column(this);
            w.addView(Ui.headline(this, catalogName(c)));
            if (!c.optString("publisher").isEmpty()) w.addView(Ui.text(this, c.optString("publisher"), false));
            addRequest(w, c);
            return details(catalogIcon(c), w, requestAction(c), c.optString("description"), new String[][] {
                {getString(R.string.store_version), c.optString("version")},
                {getString(R.string.store_source), c.optString("source")},
                {getString(R.string.store_package), c.optString("package_id")},
            });
        }));
        return card;
    }

    /** The small PNG a catalogue item carries (contract §25), or null. */
    private static android.graphics.Bitmap sentIcon(JSONObject icon) {
        String data = icon == null ? "" : icon.optString("data");
        if (data.isEmpty() || data.length() > 64 * 1024) return null;
        try {
            byte[] png = android.util.Base64.decode(data, android.util.Base64.DEFAULT);
            android.graphics.BitmapFactory.Options o = new android.graphics.BitmapFactory.Options();
            o.inJustDecodeBounds = true;
            android.graphics.BitmapFactory.decodeByteArray(png, 0, png.length, o);
            if (o.outWidth < 1 || o.outWidth > 512 || o.outHeight > 512) return null;
            return android.graphics.BitmapFactory.decodeByteArray(png, 0, png.length);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * The icon for an app without its own: the admin's own picture or package for the category's
     * kind (mdm.agent_ui@1 store_icon_overrides, store_icon_pack), else the policy's icon set
     * ({@link StoreIcons}, {@link IconPacks}).
     */
    private void setCategoryIcon(ImageView icon, String name, String category) {
        setKindIcon(icon, name, category, null);
    }

    /** As {@link #setCategoryIcon}, with the kind the server names ({@code mail/communication}), if it does. */
    private void setKindIcon(ImageView icon, String name, String category, String named) {
        JSONObject ui = StatusActivity.agentUi(AgentStore.get(this));
        String kind = named == null || named.isEmpty() ? StoreIcons.kindForApp(name, category) : named.split("/", 2)[0];
        android.graphics.Bitmap b = net.yplo.mydm.agent.backend.StoreIconOverrides.forKind(this, ui, kind);
        // An app's exact picture (an envelope for Gmail) gives way to the admin's own of its category.
        String behind = b != null ? null : StoreIcons.categoryBehind(kind, category);
        if (behind != null) b = net.yplo.mydm.agent.backend.StoreIconOverrides.forKind(this, ui, behind);
        if (b == null) b = IconPacks.of(this, StoreIcons.resolve(ui.optString("store_icons", "auto")), kind);
        if (b != null) icon.setImageBitmap(b);
        else icon.setImageResource(R.mipmap.ic_launcher);
    }

    private void ask(JSONObject c, String name) {
        TextInputLayout field = new TextInputLayout(this, null, com.google.android.material.R.attr.textInputOutlinedStyle);
        field.setHint(R.string.store_reason_hint);
        EditText reason = new TextInputEditText(field.getContext());
        reason.setMinLines(3);
        reason.setGravity(Gravity.TOP | Gravity.START);
        reason.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        field.addView(reason);
        int pad = Ui.dp(this, 24);
        LinearLayout box = new LinearLayout(this);
        box.setPadding(pad, Ui.dp(this, 8), pad, 0);
        box.addView(field, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        new MaterialAlertDialogBuilder(this)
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
                err = net.yplo.mydm.core.DeviceAddress.shownIn(String.valueOf(e.getMessage()));
            }
            String e2 = err;
            runOnUiThread(() -> {
                Snackbar.make(grid, e2 == null ? getString(R.string.store_request_sent)
                        : getString(R.string.store_request_failed, e2), Snackbar.LENGTH_LONG).show();
                loadCatalog(true);
            });
        }).start();
    }

    /** A state chip below an app's name, with a little space above it. */
    private View chip(Chip c) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = Ui.dp(this, 4);
        c.setLayoutParams(lp);
        return c;
    }
}
