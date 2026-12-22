// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * What {@code android.usb@1} does on a phone (docs/design/usb-device-control.md, "Build spec: USB on
 * Android"): which user restrictions the agent keeps on, whether it turns USB data signaling off,
 * and what it reports when the phone can't do what the setting asks. Android can't block a USB
 * device by class or ID, so this is all a management app can do.
 */
public final class UsbAccess {
    public static final String ALLOW = "ALLOW_USB_DATA_TRANSFER";
    public static final String NO_FILES = "DISALLOW_USB_FILE_TRANSFER";
    public static final String NO_DATA = "DISALLOW_USB_DATA_TRANSFER";
    /** The inventory section (optional on both sides; older servers ignore it). */
    public static final String SECTION = "usb";
    /** Android 12: the first with {@code setUsbDataSignalingEnabled}. */
    public static final int SIGNALING_SDK = 31;

    private UsbAccess() {}

    /** What to do on this phone. */
    public static final class Plan {
        /** {@code android.restrictions@1} field names (AMAPI) the agent keeps on for this setting. */
        public final List<String> restrictions;
        /** Turn USB data signaling off. */
        public final boolean signalingOff;
        /** Report the setting {@code unsupported} with this reason (what was done instead), or null. */
        public final String unsupported;
        /** Report inventory section {@code usb}. */
        public final boolean monitor;

        Plan(List<String> restrictions, boolean signalingOff, String unsupported, boolean monitor) {
            this.restrictions = Collections.unmodifiableList(restrictions);
            this.signalingOff = signalingOff;
            this.unsupported = unsupported;
            this.monitor = monitor;
        }
    }

    /**
     * The plan for {@code value} (null when the setting is dropped) on a phone in {@code mode} with
     * Android {@code sdk}, whose hardware can ({@code canDisable}) turn data signaling off.
     */
    public static Plan plan(JSONObject value, String mode, int sdk, boolean canDisable) {
        List<String> r = new ArrayList<>();
        if (value == null) return new Plan(r, false, null, false);
        String m = ManagementMode.normalize(mode);
        boolean personal = ManagementMode.BYOD.equals(m);
        boolean monitor = value.optBoolean("monitor", false) && !personal;
        String access = value.optString("usbDataAccess", ALLOW);
        if (NO_FILES.equals(access)) {
            r.add("usbFileTransferDisabled");
            return new Plan(r, false, null, monitor);
        }
        if (!NO_DATA.equals(access)) return new Plan(r, false, null, monitor);
        if (!personal && sdk >= SIGNALING_SDK && canDisable) return new Plan(r, true, null, monitor);
        // Data can't be turned off here: block what Android lets the agent block instead.
        r.add("usbFileTransferDisabled");
        String why;
        if (personal) {
            why = "a personal phone's USB stays with its owner: file transfer from the work profile is blocked instead";
            return new Plan(r, false, why, monitor);
        }
        r.add("mountPhysicalMediaDisabled");
        why = sdk < SIGNALING_SDK ? "turning USB data off needs Android 12" : "this phone's hardware can't turn USB data off";
        return new Plan(r, false, why + ": USB file transfer and USB storage are blocked instead", monitor);
    }

    /**
     * The inventory section in a stable order (devices by vendor, product and name), so the server's
     * change history shows a device only when it was plugged in or taken out.
     */
    public static JSONObject section(boolean connectedToComputer, List<String> functions, JSONArray devices,
                                     JSONArray accessories, String dataSignaling) {
        JSONObject s = new JSONObject();
        s.put("connected_to_computer", connectedToComputer);
        List<String> f = new ArrayList<>(functions);
        Collections.sort(f);
        s.put("functions", new JSONArray(f));
        s.put("devices", sorted(devices));
        s.put("accessories", sorted(accessories));
        s.put("data_signaling", dataSignaling);
        return s;
    }

    private static JSONArray sorted(JSONArray a) {
        List<JSONObject> items = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) items.add(a.getJSONObject(i));
        items.sort((x, y) -> text(x).compareTo(text(y)));
        JSONArray out = new JSONArray();
        for (JSONObject o : items) out.put(o);
        return out;
    }

    private static String text(JSONObject o) {
        return new String(Jcs.canonicalize(o), java.nio.charset.StandardCharsets.UTF_8);
    }
}
