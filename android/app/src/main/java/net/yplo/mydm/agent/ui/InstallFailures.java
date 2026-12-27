// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.Context;

import net.yplo.mydm.agent.R;
import net.yplo.mydm.core.InstallFailure;

/** Why an app didn't install, as the store, its history and the notifications say it. */
public final class InstallFailures {
    private InstallFailures() {}

    /** In the language of {@code ctx}; Android's own line for a rare reason, null when there is none. */
    public static String text(Context ctx, String why) {
        switch (InstallFailure.of(why)) {
            case SPACE: return ctx.getString(R.string.install_why_space);
            case OTHER_SIGNER: return ctx.getString(R.string.install_why_other_signer);
            case OLDER: return ctx.getString(R.string.install_why_older);
            case TOO_OLD: return ctx.getString(R.string.install_why_too_old);
            case DEVICE: return ctx.getString(R.string.install_why_device);
            case BLOCKED: return ctx.getString(R.string.install_why_blocked);
            case PACKAGE: return ctx.getString(R.string.install_why_package);
            case BUSY: return ctx.getString(R.string.install_why_busy);
            default: return InstallFailure.tidy(why);
        }
    }
}
