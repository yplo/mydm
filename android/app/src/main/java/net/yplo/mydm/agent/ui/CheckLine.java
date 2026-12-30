// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.content.Context;
import android.net.ConnectivityManager;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.google.android.material.progressindicator.CircularProgressIndicator;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.SyncRound;

import java.time.Instant;

/**
 * How the check for changes goes that the person asked for ({@link SyncRound}): a ring and a line
 * that TalkBack reads out. The status screen (Sync now) and the App Store (Refresh) show the same one.
 */
final class CheckLine extends LinearLayout {
    private static final long EVERY_MS = 500;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final CircularProgressIndicator ring;
    private final TextView text;
    /** The check began or ended. */
    private final Runnable changed;
    private SyncRound.State shown = SyncRound.State.NONE;
    private boolean off;

    CheckLine(Activity a, Runnable changed) {
        super(a);
        this.changed = changed;
        setOrientation(HORIZONTAL);
        setGravity(Gravity.CENTER_VERTICAL);
        setPadding(0, Ui.dp(a, 12), 0, 0);
        ring = new CircularProgressIndicator(a);
        ring.setIndeterminate(true);
        ring.setIndicatorSize(Ui.dp(a, 18));
        ring.setTrackThickness(Ui.dp(a, 2));
        LayoutParams lp = new LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMarginEnd(Ui.dp(a, 12));
        addView(ring, lp);
        text = Ui.text(a, "", false);
        text.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        addView(text, Ui.weight(1));
        setVisibility(GONE);
    }

    boolean busy() {
        return shown == SyncRound.State.BUSY;
    }

    /** Refresh or Sync now was pressed. */
    void press() {
        Context app = getContext().getApplicationContext();
        off = !StatusActivity.agentUi(AgentStore.get(app)).optBoolean("show_sync_button", true);
        if (!off) {
            SyncRound rounds = SyncJobService.ROUNDS;
            switch (rounds.ask(System.currentTimeMillis())) {
                case ROUND:
                    SyncJobService.askedFor(app);
                    // The job waits for a network; the person shouldn't.
                    ConnectivityManager net = app.getSystemService(ConnectivityManager.class);
                    if (net != null && net.getActiveNetwork() == null) rounds.offline(System.currentTimeMillis());
                    break;
                case ROUND_AFTER_THIS:
                    SyncJobService.runIn(app, 2);
                    break;
                default:
            }
        }
        shown = SyncRound.State.NONE;
        look();
        // Also when it ended at once: the list is read again.
        if (!busy()) changed.run();
    }

    /** The screen is in front: follow the check, also one another screen began. */
    void resume() {
        handler.removeCallbacksAndMessages(null);
        look();
    }

    void pause() {
        handler.removeCallbacksAndMessages(null);
    }

    /** Into a screen that is drawn anew. */
    void moveTo(ViewGroup parent) {
        if (getParent() != null) ((ViewGroup) getParent()).removeView(this);
        parent.addView(this);
    }

    private void look() {
        handler.removeCallbacksAndMessages(null);
        long now = System.currentTimeMillis();
        SyncRound.Look l = SyncJobService.ROUNDS.look(now);
        boolean was = busy();
        shown = l.state;
        ring.setVisibility(busy() ? VISIBLE : GONE);
        String s = off ? getContext().getString(R.string.check_off) : words(getContext(), l, now);
        setVisibility(s.isEmpty() ? GONE : VISIBLE);
        if (!s.contentEquals(text.getText())) text.setText(s);
        if (was != busy()) changed.run();
        if (shown != SyncRound.State.NONE) handler.postDelayed(this::look, EVERY_MS);
    }

    private static String words(Context c, SyncRound.Look l, long now) {
        switch (l.state) {
            case BUSY:
                return c.getString(R.string.check_contacting);
            case DONE:
                String ago = Labels.ago(c, Instant.ofEpochMilli(l.checkedAt), Instant.ofEpochMilli(now));
                String s = l.changes == 0 ? c.getString(R.string.check_nothing, ago)
                        : c.getResources().getQuantityString(R.plurals.check_changes, l.changes, l.changes, ago);
                return l.again ? s + " " + c.getString(R.string.check_again) : s;
            case FAILED:
                return c.getString(error(l.error));
            default:
                return "";
        }
    }

    private static int error(SyncRound.Error e) {
        switch (e) {
            case UNREACHABLE: return R.string.check_unreachable;
            case BUSY: return R.string.check_server_busy;
            case CERTIFICATE: return R.string.check_certificate;
            case REENROLL: return R.string.reenroll_body;
            case REFUSED: return R.string.check_refused;
            case WAITING: return R.string.check_waiting;
            default: return R.string.check_failed;
        }
    }
}
