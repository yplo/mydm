// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.divider.MaterialDivider;

import net.yplo.mydm.agent.R;

/**
 * Shared Material 3 building blocks for the agent's screens: cards, section headers, buttons,
 * state chips and the status badge, all with Material Symbols icons. Colours come from the theme
 * (light, dark or dynamic); only the four status tones are fixed (values/colors.xml,
 * values-night/colors.xml), matching the Windows and Linux tray.
 */
final class Ui {
    private Ui() {}

    /** Overall look of the device's status (the same tones as the Windows and Linux tray). */
    enum Tone { GOOD, ATTENTION, BUSY, OFF }

    enum ButtonStyle { FILLED, TONAL, OUTLINED, TEXT }

    static int dp(Context c, float v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, c.getResources().getDisplayMetrics()));
    }

    static int attr(View v, int attr) {
        return MaterialColors.getColor(v, attr);
    }

    static int toneColor(Context c, Tone t) {
        switch (t) {
            case GOOD: return c.getColor(R.color.status_good);
            case ATTENTION: return c.getColor(R.color.status_attention);
            case BUSY: return c.getColor(R.color.status_busy);
            default: return c.getColor(R.color.status_off);
        }
    }

    static int toneIcon(Tone t) {
        switch (t) {
            case GOOD: return R.drawable.ic_check_circle;
            case ATTENTION: return R.drawable.ic_error;
            case BUSY: return R.drawable.ic_schedule;
            default: return R.drawable.ic_block;
        }
    }

    /** The large status symbol: shield with a check, a warning, a clock-style sync or a cross. */
    static int heroIcon(Tone t) {
        switch (t) {
            case GOOD: return R.drawable.ic_verified_user;
            case ATTENTION: return R.drawable.ic_gpp_maybe;
            case BUSY: return R.drawable.ic_sync;
            default: return R.drawable.ic_gpp_bad;
        }
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    /**
     * A Material 3 filled card added to {@code parent}; returns the column inside it, where the
     * caller adds its rows.
     */
    static LinearLayout card(ViewGroup parent) {
        Context c = parent.getContext();
        MaterialCardView card = cardView(c);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(c, 16);
        parent.addView(card, lp);
        return (LinearLayout) card.getChildAt(0);
    }

    /**
     * A Material 3 filled card on its own (for list and grid cells), holding one padded column as
     * its only child.
     */
    static MaterialCardView cardView(Context c) {
        MaterialCardView card = new MaterialCardView(c, null, com.google.android.material.R.attr.materialCardViewFilledStyle);
        card.setCardBackgroundColor(MaterialColors.getColor(c, com.google.android.material.R.attr.colorSurfaceContainerLow, 0));
        card.setRadius(dp(c, 16));
        LinearLayout inner = column(c);
        int p = dp(c, 16);
        inner.setPadding(p, p, p, p);
        card.addView(inner, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return card;
    }

    private static TextView styled(Context c, CharSequence s, int appearance) {
        TextView t = new TextView(c);
        t.setTextAppearance(appearance);
        t.setText(s);
        return t;
    }

    /** Body text: primary on-surface colour, or the variant colour for supporting text. */
    static TextView text(Context c, CharSequence s, boolean primary) {
        TextView t = styled(c, s, primary
                ? com.google.android.material.R.style.TextAppearance_Material3_BodyLarge
                : com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
        t.setTextColor(MaterialColors.getColor(c, primary
                ? com.google.android.material.R.attr.colorOnSurface
                : com.google.android.material.R.attr.colorOnSurfaceVariant, 0));
        return t;
    }

    static TextView title(Context c, CharSequence s) {
        TextView t = styled(c, s, com.google.android.material.R.style.TextAppearance_Material3_TitleMedium);
        t.setTextColor(MaterialColors.getColor(c, com.google.android.material.R.attr.colorOnSurface, 0));
        return t;
    }

    static TextView headline(Context c, CharSequence s) {
        TextView t = styled(c, s, R.style.TextAppearance_Agent_Hero);
        t.setTextColor(MaterialColors.getColor(c, com.google.android.material.R.attr.colorOnSurface, 0));
        return t;
    }

    /** Section title above a card (Material 3 title small in the primary colour). */
    static TextView section(Context c, CharSequence s) {
        TextView t = styled(c, s, R.style.TextAppearance_Agent_Section);
        t.setPadding(dp(c, 4), dp(c, 8), 0, dp(c, 8));
        androidx.core.view.ViewCompat.setAccessibilityHeading(t, true);
        return t;
    }

    static MaterialButton button(Context c, CharSequence s, ButtonStyle style, int icon) {
        int attr;
        switch (style) {
            case FILLED: attr = com.google.android.material.R.attr.materialButtonStyle; break;
            case TONAL:
                c = new android.view.ContextThemeWrapper(c, R.style.ThemeOverlay_Agent_TonalButton);
                attr = com.google.android.material.R.attr.materialButtonStyle;
                break;
            case OUTLINED: attr = com.google.android.material.R.attr.materialButtonOutlinedStyle; break;
            default: attr = com.google.android.material.R.attr.borderlessButtonStyle;
        }
        MaterialButton b = new MaterialButton(c, null, attr);
        b.setText(s);
        if (icon != 0) b.setIconResource(icon);
        b.setMinHeight(dp(c, 48));
        b.setMaxLines(1);
        b.setEllipsize(android.text.TextUtils.TruncateAt.END);
        return b;
    }

    /** A non-clickable assist chip in the tone's colour with its symbol, e.g. "OK" or "Needs attention". */
    static Chip stateChip(Context c, CharSequence s, Tone tone) {
        Chip chip = new Chip(c);
        chip.setText(s);
        int col = toneColor(c, tone);
        chip.setChipIconResource(toneIcon(tone));
        chip.setChipIconTint(ColorStateList.valueOf(col));
        chip.setChipIconVisible(true);
        chip.setTextColor(col);
        chip.setChipBackgroundColor(ColorStateList.valueOf((col & 0x00FFFFFF) | 0x1F000000));
        chip.setChipStrokeWidth(0);
        chip.setClickable(false);
        chip.setFocusable(false);
        chip.setEnsureMinTouchTargetSize(false);
        return chip;
    }

    /** The status badge: the tone's shield symbol on a soft circle of the same tone. */
    static View badge(Context c, Tone tone, int sizeDp) {
        int col = toneColor(c, tone);
        FrameLayout f = new FrameLayout(c);
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor((col & 0x00FFFFFF) | 0x26000000);
        f.setBackground(circle);
        ImageView v = new ImageView(c);
        v.setImageResource(heroIcon(tone));
        v.setImageTintList(ColorStateList.valueOf(col));
        v.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        int inner = dp(c, sizeDp * 0.56f);
        f.addView(v, new FrameLayout.LayoutParams(inner, inner, Gravity.CENTER));
        f.setLayoutParams(new LinearLayout.LayoutParams(dp(c, sizeDp), dp(c, sizeDp)));
        return f;
    }

    /** A small leading symbol for list rows. */
    static ImageView icon(Context c, int res) {
        ImageView v = new ImageView(c);
        v.setImageResource(res);
        v.setImageTintList(ColorStateList.valueOf(MaterialColors.getColor(c, com.google.android.material.R.attr.colorOnSurfaceVariant, 0)));
        v.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(c, 24), dp(c, 24));
        lp.rightMargin = dp(c, 16);
        v.setLayoutParams(lp);
        return v;
    }

    /** A Material divider between rows of a card. */
    static View divider(Context c) {
        MaterialDivider d = new MaterialDivider(c);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(c, 12);
        lp.bottomMargin = dp(c, 12);
        d.setLayoutParams(lp);
        return d;
    }

    /** Label above value (selectable, for reading it out to IT), with a leading symbol. */
    static LinearLayout keyValue(Context c, int icon, String key, String value) {
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(c, 56));
        if (icon != 0) row.addView(icon(c, icon));
        LinearLayout words = column(c);
        TextView k = styled(c, key, com.google.android.material.R.style.TextAppearance_Material3_LabelMedium);
        k.setTextColor(MaterialColors.getColor(c, com.google.android.material.R.attr.colorOnSurfaceVariant, 0));
        TextView v = text(c, value, true);
        v.setTextIsSelectable(true);
        words.addView(k);
        words.addView(v);
        row.addView(words, weight(1));
        row.setPadding(0, dp(c, 4), 0, dp(c, 4));
        return row;
    }

    static LinearLayout.LayoutParams weight(float w) {
        return new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, w);
    }
}
