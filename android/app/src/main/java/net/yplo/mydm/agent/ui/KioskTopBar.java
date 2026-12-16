// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.view.MotionEvent;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;

/**
 * The title bar of the kiosk home screen (docs/design/android-kiosk-launcher3.md, "Top bar"), shown
 * by the Launcher3 fork in place of its search bar ({@code res/layout/search_container_workspace.xml}).
 * The kiosk's title, the Device settings and App store buttons when {@code mdm.agent_ui@1} turns
 * them on (both open inside lock task), and the admin gesture: seven quick taps on the left end
 * open the offline unlock screen, as on the basic grid ({@link KioskActivity}).
 */
public final class KioskTopBar extends LinearLayout {
    private static final int TAPS = 7;
    private static final long TAP_WINDOW_MS = 3000;

    private int taps;
    private long firstTap;

    public KioskTopBar(Context c, AttributeSet a) {
        super(c, a);
    }

    @Override
    protected void onFinishInflate() {
        super.onFinishInflate();
        findViewById(R.id.kiosk_settings).setOnClickListener(v -> open(StatusActivity.class));
        findViewById(R.id.kiosk_store).setOnClickListener(v -> open(StoreActivity.class));
        setOnTouchListener(this::cornerTap);
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        refresh();
    }

    /** Title and buttons from the held kiosk and agent UI settings. */
    void refresh() {
        AgentStore store = AgentStore.get(getContext());
        JSONObject k = store.backendState().optJSONObject("kiosk");
        ((TextView) findViewById(R.id.kiosk_title)).setText(k == null ? "" : k.optString("title", ""));
        JSONObject ui = StatusActivity.agentUi(store);
        findViewById(R.id.kiosk_store).setVisibility(ui.optBoolean("show_app_store", true) ? VISIBLE : GONE);
        findViewById(R.id.kiosk_settings).setVisibility("off".equals(ui.optString("show_settings", "basic")) ? GONE : VISIBLE);
    }

    private void open(Class<?> screen) {
        getContext().startActivity(new Intent(getContext(), screen).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }

    /** Hidden admin gesture: seven quick taps on the left quarter of the bar. */
    private boolean cornerTap(View v, MotionEvent e) {
        if (e.getAction() != MotionEvent.ACTION_DOWN) return false;
        if (e.getX() > v.getWidth() / 4f) return false;
        long now = SystemClock.elapsedRealtime();
        if (now - firstTap > TAP_WINDOW_MS) {
            firstTap = now;
            taps = 0;
        }
        if (++taps >= TAPS) {
            taps = 0;
            open(UnlockActivity.class);
        }
        return true;
    }
}
