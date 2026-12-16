package com.android.launcher3;

import android.content.ComponentName;
import android.content.Context;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Utility class to filter out components from various lists
 */
public class AppFilter {

    private final Set<ComponentName> mFilteredComponents;
    // Changed by MyDM contributors, 14 Dec 2026: the kiosk shows only the policy's apps.
    private final Context mContext;

    public AppFilter(Context context) {
        mContext = context.getApplicationContext(); // Changed by MyDM contributors, 14 Dec 2026: kiosk
        mFilteredComponents = Arrays.stream(
                context.getResources().getStringArray(R.array.filtered_components))
                .map(ComponentName::unflattenFromString)
                .collect(Collectors.toSet());
    }

    public boolean shouldShowApp(ComponentName app) {
        // Changed by MyDM contributors, 14 Dec 2026: only the kiosk policy's apps show.
        return !mFilteredComponents.contains(app)
                && net.yplo.mydm.launcher.KioskApps.allowed(mContext, app);
    }
}
