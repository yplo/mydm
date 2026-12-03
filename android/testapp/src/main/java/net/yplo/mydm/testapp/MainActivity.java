// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Lab test app: shows its own version, nothing else. */
public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView t = new TextView(this);
        t.setText("MyDM test app " + BuildConfigHolder.VERSION);
        setContentView(t);
    }

    static final class BuildConfigHolder {
        static final String VERSION = "lab";
    }
}
