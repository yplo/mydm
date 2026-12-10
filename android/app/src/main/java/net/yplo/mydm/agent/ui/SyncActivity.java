// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.backend.ChromeBookmarks;
import net.yplo.mydm.core.ManagedBookmarks;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.UserSync;
import net.yplo.mydm.core.UserSyncView;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * My settings ({@code android.user_sync@1}; docs/design/user-settings-sync.md, "Android"): the
 * person's synced git logins, {@code gh}/{@code glab} tokens and environment variables, to view
 * and copy. The phone links to the person's account once with their MyDM user name and password
 * (sent only to the MyDM server over the device's pinned connection, never stored), then opens the
 * vault with the sync password, which never leaves this screen: the items are fetched as
 * ciphertext and opened here ({@link UserSync}), kept only in memory while the screen is open, and
 * the window is kept out of screenshots and the recent apps list. A copied secret is marked
 * sensitive and cleared from the clipboard after 60 s. Read-only: the phone changes nothing synced.
 * Bookmarks go into Chrome as its read-only managed folder ({@link ChromeBookmarks}), refreshed each
 * time the vault is opened here.
 */
public final class SyncActivity extends AgentActivity {
    /** The OS account a phone links as (one person per device). */
    static final String ACCOUNT = "android";
    static final String SETTING = "android.user_sync";
    private static final long CLEAR_CLIP_MS = 60_000;
    private static final String CLIP_LABEL = "MyDM";

    private final Handler ui = new Handler(Looper.getMainLooper());
    private LinearLayout body;
    private TextView info;
    private LinearProgressIndicator progress;
    private JSONObject setting;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setting = StatusActivity.setting(AgentStore.get(this), SETTING);
        LinearLayout root = Ui.column(this);
        int pad = Ui.dp(this, 24);
        root.setPadding(pad, Ui.dp(this, 32), pad, pad);
        root.addView(Ui.headline(this, getString(R.string.usersync_title)));
        TextView intro = Ui.text(this, getString(R.string.usersync_intro), false);
        intro.setPadding(0, Ui.dp(this, 4), 0, Ui.dp(this, 16));
        root.addView(intro);
        progress = new LinearProgressIndicator(this);
        progress.setIndeterminate(true);
        progress.setVisibility(View.INVISIBLE);
        root.addView(progress, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        body = Ui.column(this);
        root.addView(body);
        info = Ui.text(this, "", true);
        info.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        info.setPadding(0, Ui.dp(this, 12), 0, 0);
        root.addView(info);
        android.widget.FrameLayout frame = new android.widget.FrameLayout(this);
        int max = Ui.dp(this, 640);
        int width = getResources().getDisplayMetrics().widthPixels > max ? max : android.view.ViewGroup.LayoutParams.MATCH_PARENT;
        frame.addView(root, new android.widget.FrameLayout.LayoutParams(width, android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                android.view.Gravity.CENTER_HORIZONTAL));
        androidx.core.widget.NestedScrollView sv = new androidx.core.widget.NestedScrollView(this);
        sv.setFitsSystemWindows(true);
        sv.addView(frame);
        setContentView(sv);
        if (setting == null || !setting.optBoolean("enabled", true)) {
            info.setText(R.string.usersync_off);
            return;
        }
        checkVault();
    }

    private HttpClient http() throws Exception {
        AgentStore store = AgentStore.get(this);
        JSONObject cfg = store.config();
        String cred = new String(store.getSecret("credential"), StandardCharsets.UTF_8);
        return new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), cred);
    }

    private void busy(boolean on) {
        progress.setVisibility(on ? View.VISIBLE : View.INVISIBLE);
    }

    /** Linked: ask for the sync password; not linked: ask for the MyDM account. */
    private void checkVault() {
        busy(true);
        new Thread(() -> {
            int status;
            JSONObject vault = null;
            try {
                SyncEngine.Response r = http().get("/device/v1/user-sync/vault?os_account=" + ACCOUNT, null);
                status = r.status;
                if (r.status / 100 == 2) vault = new JSONObject(r.body);
            } catch (Exception e) {
                status = -1;
            }
            int s = status;
            JSONObject v = vault;
            ui.post(() -> {
                busy(false);
                body.removeAllViews();
                if (s == 404) {
                    askLink();
                } else if (v == null) {
                    info.setText(R.string.usersync_try_later);
                } else if (v.optJSONObject("header") == null) {
                    info.setText(R.string.usersync_no_vault);
                } else {
                    askPassword(v);
                }
            });
        }).start();
    }

    private void askLink() {
        info.setText("");
        LinearLayout card = Ui.card(body);
        TextView t = Ui.text(this, getString(R.string.usersync_link_intro), false);
        t.setPadding(0, 0, 0, Ui.dp(this, 12));
        card.addView(t);
        TextInputEditText user = field(card, getString(R.string.signin_username), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        TextInputEditText pass = field(card, getString(R.string.signin_password), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        MaterialButton go = Ui.button(this, getString(R.string.usersync_link), Ui.ButtonStyle.FILLED, 0);
        card.addView(go);
        go.setOnClickListener(v -> {
            String u = String.valueOf(user.getText()).trim();
            String p = String.valueOf(pass.getText());
            if (u.isEmpty() || p.isEmpty()) return;
            go.setEnabled(false);
            busy(true);
            new Thread(() -> {
                String msg = null;
                boolean ok = false;
                try {
                    JSONObject req = new JSONObject().put("os_account", ACCOUNT).put("username", u).put("password", p);
                    SyncEngine.Response r = http().post("/device/v1/user-sync/link", req);
                    if (r.status / 100 != 2 && r.status != 401 && r.status != 403 && r.status != 423 && r.status != 429) {
                        msg = getString(R.string.usersync_try_later);
                    } else {
                        JSONObject a = new JSONObject(r.body);
                        switch (a.optString("result")) {
                            case "ok": ok = true; break;
                            case "bad_credentials": msg = getString(R.string.signin_wrong); break;
                            case "locked":
                                msg = getString(R.string.signin_locked, (int) Math.max(1, (a.optLong("retry_after_secs", 900) + 59) / 60));
                                break;
                            default: msg = getString(R.string.usersync_not_allowed);
                        }
                    }
                } catch (Exception e) {
                    msg = getString(R.string.usersync_try_later);
                }
                String m = msg;
                boolean linked = ok;
                ui.post(() -> {
                    busy(false);
                    if (linked) {
                        checkVault();
                    } else {
                        info.setText(m);
                        go.setEnabled(true);
                    }
                });
            }).start();
        });
    }

    private void askPassword(JSONObject vault) {
        info.setText("");
        LinearLayout card = Ui.card(body);
        TextInputEditText pass = field(card, getString(R.string.usersync_password), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        MaterialButton go = Ui.button(this, getString(R.string.usersync_open), Ui.ButtonStyle.FILLED, R.drawable.ic_lock_open);
        card.addView(go);
        go.setOnClickListener(v -> {
            String p = String.valueOf(pass.getText());
            if (p.isEmpty()) return;
            go.setEnabled(false);
            busy(true);
            info.setText(R.string.usersync_opening);
            new Thread(() -> {
                List<UserSyncView.Row> rows = null;
                String msg = null;
                int marks = -1;
                try {
                    UserSync.Unlocked u = UserSync.unlockPassword(vault.getString("tenant_id"), vault.getString("user_id"),
                            vault.getJSONObject("header"), p);
                    List<JSONObject> items = pull(u);
                    rows = UserSyncView.rows(items, setting);
                    marks = bookmarks(items);
                } catch (UserSync.SyncException e) {
                    msg = getString(R.string.usersync_wrong_password);
                } catch (Exception e) {
                    msg = getString(R.string.usersync_try_later);
                }
                List<UserSyncView.Row> got = rows;
                String m = msg;
                int n = marks;
                ui.post(() -> {
                    busy(false);
                    if (got != null) {
                        show(got, n);
                    } else {
                        info.setText(m);
                        go.setEnabled(true);
                    }
                });
            }).start();
        });
    }

    /** Every item, fetched as ciphertext and opened here; ones that don't open are skipped. */
    private List<JSONObject> pull(UserSync.Unlocked u) throws Exception {
        List<JSONObject> out = new ArrayList<>();
        HttpClient h = http();
        long since = 0;
        for (int round = 0; round < 1000; round++) {
            SyncEngine.Response r = h.get("/device/v1/user-sync/items?os_account=" + ACCOUNT + "&since=" + since + "&limit=500", null);
            if (r.status / 100 != 2) throw new java.io.IOException("pull " + r.status);
            JSONObject a = new JSONObject(r.body);
            JSONArray items = a.optJSONArray("items");
            for (int i = 0; items != null && i < items.length(); i++) {
                JSONObject w = items.getJSONObject(i);
                if (w.optBoolean("tombstone")) continue;
                try {
                    out.add(u.openItem(w.getString("item_id"), w.getLong("version"), w.getString("ciphertext")));
                } catch (UserSync.SyncException e) {
                    // Sealed under a key this vault no longer has, or damaged: not listed.
                }
            }
            long next = a.optLong("cursor", since);
            if (!a.optBoolean("more") || next <= since) break;
            since = next;
        }
        return out;
    }

    /**
     * The person's bookmarks as Chrome's read-only managed folder, refreshed each time the vault is
     * opened here; taken away when the policy or the person's choices leave bookmarks out. Returns
     * how many bookmarks Chrome got, or -1 when none are given.
     */
    private int bookmarks(List<JSONObject> items) {
        try {
            if (!ManagedBookmarks.wanted(setting, items)) {
                ChromeBookmarks.remove(this);
                return -1;
            }
            JSONArray tree = ManagedBookmarks.tree(items, new ManagedBookmarks.Names(
                    getString(R.string.usersync_bookmarks_folder), getString(R.string.usersync_bookmarks_other),
                    getString(R.string.usersync_bookmarks_mobile), getString(R.string.usersync_bookmarks_menu)));
            if (!ChromeBookmarks.write(this, tree, getString(R.string.usersync_bookmarks_folder))) return -1;
            return tree.length() == 0 ? -1 : ManagedBookmarks.count(tree);
        } catch (RuntimeException e) {
            return -1;
        }
    }

    private void show(List<UserSyncView.Row> rows, int marks) {
        body.removeAllViews();
        if (marks >= 0) {
            LinearLayout card = Ui.card(body);
            LinearLayout line = new LinearLayout(this);
            line.setOrientation(LinearLayout.HORIZONTAL);
            line.setGravity(android.view.Gravity.CENTER_VERTICAL);
            line.addView(Ui.icon(this, R.drawable.ic_sync));
            TextView t = Ui.text(this, getResources().getQuantityString(R.plurals.usersync_bookmarks_done, marks, marks,
                    getString(R.string.usersync_bookmarks_folder)), false);
            t.setPadding(Ui.dp(this, 16), 0, 0, 0);
            line.addView(t, Ui.weight(1));
            card.addView(line);
        }
        info.setText(rows.isEmpty() && marks < 0 ? getString(R.string.usersync_empty) : "");
        String section = null;
        LinearLayout card = null;
        for (UserSyncView.Row r : rows) {
            if (!r.kind.equals(section)) {
                section = r.kind;
                body.addView(Ui.section(this, getString(sectionTitle(r.kind))));
                card = Ui.card(body);
            } else {
                card.addView(Ui.divider(this));
            }
            card.addView(row(r));
        }
    }

    private static int sectionTitle(String kind) {
        switch (kind) {
            case "git": return R.string.usersync_git;
            case "cli": return R.string.usersync_cli;
            default: return R.string.usersync_env;
        }
    }

    private View row(UserSyncView.Row r) {
        LinearLayout line = new LinearLayout(this);
        line.setOrientation(LinearLayout.HORIZONTAL);
        line.setGravity(android.view.Gravity.CENTER_VERTICAL);
        line.setPadding(0, Ui.dp(this, 8), 0, Ui.dp(this, 8));
        line.addView(Ui.icon(this, "env".equals(r.kind) ? R.drawable.ic_sync : R.drawable.ic_key));
        LinearLayout words = Ui.column(this);
        words.setPadding(Ui.dp(this, 16), 0, Ui.dp(this, 8), 0);
        words.addView(Ui.text(this, r.title, true));
        if (!r.subtitle.isEmpty()) words.addView(Ui.text(this, r.subtitle, false));
        line.addView(words, Ui.weight(1));
        MaterialButton copy = Ui.button(this, getString(R.string.usersync_copy), Ui.ButtonStyle.TONAL, 0);
        copy.setContentDescription(getString(R.string.usersync_copy_of, r.title));
        copy.setOnClickListener(v -> copy(r.secret));
        line.addView(copy);
        return line;
    }

    /** Copies a secret, marked sensitive (hidden in the keyboard's clipboard preview), for 60 s. */
    private void copy(String secret) {
        ClipboardManager cm = getApplicationContext().getSystemService(ClipboardManager.class);
        if (cm == null) return;
        ClipData clip = ClipData.newPlainText(CLIP_LABEL, secret);
        PersistableBundle extras = new PersistableBundle();
        // ClipDescription.EXTRA_IS_SENSITIVE (Android 13); older versions ignore it.
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(extras);
        cm.setPrimaryClip(clip);
        info.setText(R.string.usersync_copied);
        ui.postDelayed(() -> clear(cm), CLEAR_CLIP_MS);
    }

    private static void clear(ClipboardManager cm) {
        try {
            ClipDescription d = cm.getPrimaryClipDescription();
            if (d == null || !CLIP_LABEL.contentEquals(String.valueOf(d.getLabel()))) return;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip();
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""));
            }
        } catch (RuntimeException e) {
            // Not readable from the background on newer versions: the system clears it in time.
        }
    }

    /** A Material outlined text field added to {@code card}; passwords get the show/hide eye. */
    private TextInputEditText field(LinearLayout card, String hint, int type) {
        TextInputLayout box = new TextInputLayout(this, null, com.google.android.material.R.attr.textInputOutlinedStyle);
        box.setHint(hint);
        TextInputEditText e = new TextInputEditText(box.getContext());
        e.setSingleLine(true);
        e.setInputType(type);
        if ((type & InputType.TYPE_TEXT_VARIATION_PASSWORD) == InputType.TYPE_TEXT_VARIATION_PASSWORD) {
            e.setTransformationMethod(android.text.method.PasswordTransformationMethod.getInstance());
            box.setEndIconMode(TextInputLayout.END_ICON_PASSWORD_TOGGLE);
        }
        box.addView(e);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = Ui.dp(this, 12);
        card.addView(box, lp);
        return e;
    }

    /** Whether the held policy offers My settings (for the status screen's button). */
    static boolean offered(Context c) {
        JSONObject s = StatusActivity.setting(AgentStore.get(c), SETTING);
        return s != null && s.optBoolean("enabled", true);
    }
}
