// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.launcher;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.LauncherActivityInfo;
import android.content.pm.LauncherApps;
import android.os.Process;
import android.os.UserHandle;
import android.util.Log;

import com.android.launcher3.InvariantDeviceProfile;
import com.android.launcher3.LauncherSettings.Favorites;
import com.android.launcher3.config.FeatureFlags;
import com.android.launcher3.model.data.AppInfo;
import com.android.launcher3.pm.UserCache;

import net.yplo.mydm.core.KioskHome;

import java.util.ArrayList;
import java.util.List;

/**
 * The kiosk's home screen layout (docs/design/android-kiosk-launcher3.md, "Order"): written into
 * the launcher's own database at every model load, in place of Launcher3's default layout, so the
 * workspace always holds exactly the allowed apps in the policy's order, page by page below the
 * title bar, and the hotseat stays empty. Apps that aren't installed get no place until they are.
 */
public final class KioskLayout {
    private static final String TAG = "mdm.kiosk";

    private KioskLayout() {
    }

    /** Replace every workspace item with the allowed apps. Runs on the loader thread. */
    public static void write(Context ctx, InvariantDeviceProfile idp) {
        ContentResolver cr = ctx.getContentResolver();
        LauncherApps la = ctx.getSystemService(LauncherApps.class);
        UserHandle me = Process.myUserHandle();
        List<LauncherActivityInfo> acts = new ArrayList<>();
        for (String pkg : KioskApps.apps(ctx)) {
            try {
                acts.addAll(la.getActivityList(pkg, me));
            } catch (RuntimeException e) {
                Log.w(TAG, "cannot list " + pkg, e);
            }
        }
        // The title bar takes the first page's top row, as Launcher3's search bar does.
        int top = FeatureFlags.QSB_ON_FIRST_SCREEN ? 1 : 0;
        List<KioskHome.Cell> cells = KioskHome.place(acts.size(), idp.numColumns, idp.numRows, top);
        long serial = UserCache.INSTANCE.get(ctx).getSerialNumberForUser(me);
        cr.delete(Favorites.CONTENT_URI, null, null);
        for (int i = 0; i < cells.size(); i++) {
            LauncherActivityInfo a = acts.get(i);
            KioskHome.Cell cell = cells.get(i);
            ContentValues v = new ContentValues();
            v.put(Favorites._ID, i + 1);
            v.put(Favorites.TITLE, String.valueOf(a.getLabel()));
            v.put(Favorites.INTENT, AppInfo.makeLaunchIntent(a.getComponentName()).toUri(0));
            v.put(Favorites.ITEM_TYPE, Favorites.ITEM_TYPE_APPLICATION);
            v.put(Favorites.CONTAINER, Favorites.CONTAINER_DESKTOP);
            v.put(Favorites.SCREEN, cell.screen);
            v.put(Favorites.CELLX, cell.x);
            v.put(Favorites.CELLY, cell.y);
            v.put(Favorites.SPANX, 1);
            v.put(Favorites.SPANY, 1);
            v.put(Favorites.PROFILE_ID, serial);
            v.put(Favorites.RANK, 0);
            cr.insert(Favorites.CONTENT_URI, v);
        }
    }
}
