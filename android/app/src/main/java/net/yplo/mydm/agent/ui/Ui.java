package net.yplo.mydm.agent.ui;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import net.yplo.mydm.agent.R;

/**
 * Shared building blocks for the agent's screens: cards, section headers, buttons, state pills
 * and the status shield. Colours come from resources with light and dark variants
 * (values/colors.xml, values-night/colors.xml), so every screen follows the system theme.
 */
final class Ui {
    private Ui() {}

    /** Overall look of the device's status (the same tones as the Windows and Linux tray). */
    enum Tone { GOOD, ATTENTION, BUSY, OFF }

    static int dp(Context c, float v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, c.getResources().getDisplayMetrics()));
    }

    static int color(Context c, int res) {
        return c.getColor(res);
    }

    static int toneColor(Context c, Tone t) {
        switch (t) {
            case GOOD: return color(c, R.color.status_good);
            case ATTENTION: return color(c, R.color.status_attention);
            case BUSY: return color(c, R.color.status_busy);
            default: return color(c, R.color.status_off);
        }
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout card(Context c) {
        LinearLayout l = column(c);
        l.setBackgroundResource(R.drawable.bg_card);
        int p = dp(c, 18);
        l.setPadding(p, p, p, p);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(c, 14);
        l.setLayoutParams(lp);
        return l;
    }

    static TextView text(Context c, CharSequence s, float sp, boolean primary) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color(c, primary ? R.color.text_primary : R.color.text_secondary));
        t.setLineSpacing(0, 1.1f);
        return t;
    }

    static TextView headline(Context c, CharSequence s) {
        TextView t = text(c, s, 22, true);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    /** Small all-caps label above a card. */
    static TextView section(Context c, CharSequence s) {
        TextView t = text(c, s.toString().toUpperCase(java.util.Locale.ROOT), 12, false);
        t.setLetterSpacing(0.08f);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setPadding(dp(c, 6), dp(c, 6), 0, dp(c, 8));
        return t;
    }

    static Button button(Context c, CharSequence s, boolean primary) {
        Button b = new Button(c, null, 0, android.R.style.Widget_DeviceDefault_Button_Borderless);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setBackgroundResource(primary ? R.drawable.bg_button : R.drawable.bg_button_outline);
        b.setTextColor(color(c, primary ? R.color.on_brand : R.color.brand));
        b.setMinHeight(dp(c, 44));
        b.setPadding(dp(c, 20), 0, dp(c, 20), 0);
        b.setStateListAnimator(null);
        return b;
    }

    /** A rounded label in the tone's colour, e.g. "OK" or "Needs attention". */
    static TextView pill(Context c, CharSequence s, Tone tone) {
        TextView t = text(c, s, 12, true);
        int col = toneColor(c, tone);
        t.setTextColor(col);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(c, 12));
        bg.setColor((col & 0x00FFFFFF) | 0x22000000);
        t.setBackground(bg);
        t.setPadding(dp(c, 10), dp(c, 3), dp(c, 10), dp(c, 3));
        t.setGravity(Gravity.CENTER);
        return t;
    }

    /** The status shield in the tone's colour with its white mark. */
    static ImageView shield(Context c, Tone tone, int sizeDp) {
        Drawable base = c.getDrawable(R.drawable.ic_shield).mutate();
        base.setTintList(ColorStateList.valueOf(toneColor(c, tone)));
        int mark;
        switch (tone) {
            case GOOD: mark = R.drawable.ic_mark_check; break;
            case ATTENTION: mark = R.drawable.ic_mark_alert; break;
            case BUSY: mark = R.drawable.ic_mark_busy; break;
            default: mark = R.drawable.ic_mark_off;
        }
        ImageView v = new ImageView(c);
        v.setImageDrawable(new LayerDrawable(new Drawable[]{base, c.getDrawable(mark)}));
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(c, sizeDp), dp(c, sizeDp)));
        return v;
    }

    /** A thin line between rows of a card. */
    static View divider(Context c) {
        View v = new View(c);
        v.setBackgroundColor(color(c, R.color.card_stroke));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(c, 1)));
        lp.topMargin = dp(c, 12);
        lp.bottomMargin = dp(c, 12);
        v.setLayoutParams(lp);
        return v;
    }

    /** Label on the left, value on the right (selectable, for reading it out to IT). */
    static LinearLayout keyValue(Context c, String key, String value) {
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        TextView k = text(c, key, 14, false);
        k.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.38f));
        TextView v = text(c, value, 14, true);
        v.setTextIsSelectable(true);
        v.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.62f));
        row.addView(k);
        row.addView(v);
        row.setPadding(0, dp(c, 4), 0, dp(c, 4));
        return row;
    }

    static LinearLayout.LayoutParams weight(float w) {
        return new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, w);
    }
}
