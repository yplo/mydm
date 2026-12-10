// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.annotation.SuppressLint;
import android.app.ActivityManager;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.MenuItem;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.LinearLayout;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;

import com.github.openjson.JSONObject;
import com.google.android.material.appbar.MaterialToolbar;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.WebAppShortcuts;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.WebApps;

import java.util.Locale;

/**
 * One web app of {@code android.web_app@1} in its own task (contract §28.4): a Custom Tab of the
 * default browser, or a web view kept to the app's addresses. The intent names only the web app;
 * its address comes from the verified policy the device holds, so a shortcut left over from a
 * dropped policy opens nothing. Not exported: launchers start shortcuts as the agent.
 */
public final class WebAppActivity extends AgentActivity {
    private static final String SCHEME = "mydm-webapp";
    private WebView web;

    public static Intent open(Context ctx, String id) {
        return new Intent(Intent.ACTION_VIEW, Uri.fromParts(SCHEME, id, null), ctx, WebAppActivity.class);
    }

    /** The web app from the held policy, or null. */
    static WebApps.App find(Context ctx, String id) {
        PolicyMerge.Result m = StatusActivity.held(AgentStore.get(ctx));
        if (m == null || id == null) return null;
        for (PolicyMerge.Merged x : m.settings) {
            if (!"android.web_app".equals(x.setting.typeName()) || x.setting.major() != 1) continue;
            WebApps.App a = WebApps.of((JSONObject) x.setting.value);
            if (a.usable() && a.id.equals(id)) return a;
        }
        return null;
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Uri data = getIntent().getData();
        WebApps.App app = data == null ? null : find(this, data.getSchemeSpecificPart());
        if (app == null) {
            Toast.makeText(this, R.string.web_app_removed, Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        describe(app);
        boolean locked = getSystemService(ActivityManager.class).getLockTaskModeState() != ActivityManager.LOCK_TASK_MODE_NONE;
        // A kiosk lets no browser in. Plain http is for the browser: the agent itself allows none.
        boolean plain = app.startUrl.regionMatches(true, 0, "http:", 0, 5);
        if (!locked && (plain || !"webview".equals(app.container))) {
            String browser = customTabBrowser(app.startUrl);
            if ((browser != null || plain || "custom_tab".equals(app.container)) && browse(app, browser)) {
                finish();
                return;
            }
        }
        show(app, b);
    }

    @SuppressWarnings("deprecation")
    private void describe(WebApps.App app) {
        setTaskDescription(new ActivityManager.TaskDescription(app.title, WebAppShortcuts.icon(this, app)));
        setTitle(app.title);
    }

    // ---- the browser ----

    /** The default browser's package when it has Custom Tabs, else null. */
    private String customTabBrowser(String url) {
        PackageManager pm = getPackageManager();
        ResolveInfo r = pm.resolveActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)), PackageManager.MATCH_DEFAULT_ONLY);
        if (r == null) return null;
        Intent service = new Intent("android.support.customtabs.action.CustomTabsService").setPackage(r.activityInfo.packageName);
        return pm.resolveService(service, 0) == null ? null : r.activityInfo.packageName;
    }

    private boolean browse(WebApps.App app, String browser) {
        Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(app.startUrl));
        if (browser != null) {
            // The Custom Tabs intent without its library: a (null) session makes it a tab of this task.
            Bundle session = new Bundle();
            session.putBinder("android.support.customtabs.extra.SESSION", null);
            i.setPackage(browser).putExtras(session);
            try {
                i.putExtra("android.support.customtabs.extra.TOOLBAR_COLOR", Color.parseColor(app.themeColor));
            } catch (IllegalArgumentException | StringIndexOutOfBoundsException e) {
                // no colour: the browser's own
            }
        }
        try {
            startActivity(i);
            return true;
        } catch (ActivityNotFoundException | SecurityException e) {
            return false;
        }
    }

    // ---- the agent's own web view ----

    @SuppressLint("SetJavaScriptEnabled")
    private void show(WebApps.App app, Bundle saved) {
        try {
            web = new WebView(this);
        } catch (RuntimeException e) {
            // No WebView on this device.
            Toast.makeText(this, R.string.web_app_no_browser, Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setFitsSystemWindows(true);
        if ("MINIMAL_UI".equals(app.displayMode)) {
            MaterialToolbar bar = new MaterialToolbar(this);
            bar.setTitle(app.title);
            bar.setNavigationIcon(R.drawable.ic_arrow_back);
            bar.setNavigationContentDescription(R.string.navigate_up);
            bar.setNavigationOnClickListener(v -> getOnBackPressedDispatcher().onBackPressed());
            MenuItem reload = bar.getMenu().add(R.string.web_app_reload).setIcon(R.drawable.ic_refresh);
            reload.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS);
            reload.setOnMenuItemClickListener(x -> {
                web.reload();
                return true;
            });
            root.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        }
        root.addView(web, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(root);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setGeolocationEnabled(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                if (!r.isForMainFrame() || WebApps.inScope(r.getUrl().toString(), app.scope)) return false;
                outside(r.getUrl());
                return true;
            }

            @Override
            public void onPageStarted(WebView v, String url, Bitmap icon) {
                // Forms that post elsewhere don't pass the check above.
                if ("about:blank".equals(url) || WebApps.inScope(url, app.scope)) return;
                v.stopLoading();
                outside(Uri.parse(url));
            }
        });
        web.setDownloadListener((url, agent, disposition, type, size) -> outside(Uri.parse(url)));
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (web.canGoBack()) web.goBack();
                else finish();
            }
        });
        if (saved == null || web.restoreState(saved) == null) web.loadUrl(app.startUrl);
    }

    /** An address that isn't the app's: the browser, mail or phone app, nothing else. */
    private void outside(Uri u) {
        String s = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        if (!s.equals("https") && !s.equals("http") && !s.equals("mailto") && !s.equals("tel")) return;
        String action = s.equals("tel") ? Intent.ACTION_DIAL : s.equals("mailto") ? Intent.ACTION_SENDTO : Intent.ACTION_VIEW;
        try {
            startActivity(new Intent(action, u).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (ActivityNotFoundException | SecurityException e) {
            Toast.makeText(this, R.string.web_app_no_browser, Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        if (web != null) web.saveState(out);
    }

    @Override
    protected void onDestroy() {
        if (web != null) web.destroy();
        super.onDestroy();
    }
}
