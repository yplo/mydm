/*
 * Copyright (C) 2018 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.launcher3;

public final class BuildConfig {
    // Changed by MyDM contributors, 14 Dec 2026: the launcher runs inside the agent, whose package
    // differs per flavour (net.yplo.mydm.agent, .gms), so the ID is the running app's package, read
    // from the process name (the agent has one process). The settings provider's authority in the
    // manifest is ${applicationId}.settings to match.
    public static final String APPLICATION_ID = currentPackage();
    public static final boolean DEBUG = false;
    /**
     * Flag to state if the QSB is on the first screen and placed on the top,
     * this can be overwritten in other launchers with a different value, if needed.
     */
    public static final boolean QSB_ON_FIRST_SCREEN = true;

    private static String currentPackage() {
        String name = null;
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            name = android.app.Application.getProcessName();
        } else {
            try (java.io.FileInputStream in = new java.io.FileInputStream("/proc/self/cmdline")) {
                byte[] buf = new byte[256];
                int n = in.read(buf);
                int end = 0;
                while (end < n && buf[end] != 0) end++;
                name = new String(buf, 0, end, java.nio.charset.StandardCharsets.UTF_8);
            } catch (java.io.IOException e) {
                name = null;
            }
        }
        if (name == null || name.isEmpty()) return "com.android.launcher3";
        int colon = name.indexOf(':');
        return colon < 0 ? name : name.substring(0, colon);
    }
}
