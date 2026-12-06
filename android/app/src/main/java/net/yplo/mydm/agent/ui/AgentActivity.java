// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.os.Bundle;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.color.DynamicColors;

import net.yplo.mydm.agent.R;

/**
 * Base of the agent's screens: Material 3 (AppCompat, which Material Components need), dynamic
 * colour from the wallpaper on Android 12+ where the device offers it (the brand colours
 * otherwise), and the top app bar wired up. Status colours stay fixed (Ui.Tone).
 */
abstract class AgentActivity extends AppCompatActivity {
    /** The language the person picked on the status screen, else the system's (Lang). */
    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(Lang.wrap(base));
    }

    @Override
    protected void onCreate(Bundle b) {
        DynamicColors.applyToActivityIfAvailable(this);
        super.onCreate(b);
    }

    /** Sets the layout and its top app bar; {@code up} shows a back arrow that closes the screen. */
    protected void setContent(int layout, boolean up) {
        setContentView(layout);
        MaterialToolbar bar = findViewById(R.id.toolbar);
        if (bar != null && up) {
            bar.setNavigationIcon(R.drawable.ic_arrow_back);
            bar.setNavigationContentDescription(R.string.navigate_up);
            bar.setNavigationOnClickListener(v -> getOnBackPressedDispatcher().onBackPressed());
        }
    }
}
