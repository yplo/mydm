// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbAccessory;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.os.Build;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.core.ManagementMode;
import net.yplo.mydm.core.UsbAccess;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * {@code android.usb@1} on the phone (docs/design/usb-device-control.md, "Build spec: USB on
 * Android"): USB data signaling, which only the agent turns back on when it turned it off, and the
 * inventory section {@code usb} while the setting's {@code monitor} is on. The user restrictions the
 * setting needs are kept by {@link DpcBackend} with those of {@code android.restrictions@1}.
 */
public final class UsbControl {
    /** Backend state: what the agent did ({@code signaling_off}) and whether to report ({@code monitor}). */
    static final String STATE = "usb";
    /** Android's sticky broadcast of the USB port's state (not in the public API, sent since Android 4). */
    public static final String USB_STATE = "android.hardware.usb.action.USB_STATE";
    private static final String[] FUNCTIONS = {"mtp", "ptp", "rndis", "midi", "adb", "accessory", "audio_source"};

    private final DevicePolicyManager dpm;
    private final ComponentName admin;

    UsbControl(DevicePolicyManager dpm, ComponentName admin) {
        this.dpm = dpm;
        this.admin = admin;
    }

    /** Whether this phone's hardware can turn data signaling off (false before Android 12). */
    boolean canDisable() {
        if (Build.VERSION.SDK_INT < UsbAccess.SIGNALING_SDK) return false;
        try {
            return dpm.canUsbDataSignalingBeDisabled();
        } catch (RuntimeException e) {
            return false;
        }
    }

    UsbAccess.Plan plan(JSONObject v, String mode) {
        return UsbAccess.plan(v, mode, Build.VERSION.SDK_INT, canDisable());
    }

    /**
     * Data signaling as {@code plan} says, remembered in {@code state}. Returns whether it changed.
     * Called with the plan of a dropped setting too, which turns it back on if the agent turned it off.
     */
    boolean signaling(UsbAccess.Plan plan, JSONObject state) {
        if (Build.VERSION.SDK_INT < UsbAccess.SIGNALING_SDK) return false;
        boolean ours = state.optBoolean("signaling_off", false);
        if (plan.signalingOff) {
            if (!dpm.isUsbDataSignalingEnabled()) {
                if (!ours) state.put("signaling_off", true);
                return false;
            }
            dpm.setUsbDataSignalingEnabled(false);
            state.put("signaling_off", true);
            return true;
        }
        if (!ours) return false;
        state.remove("signaling_off");
        if (dpm.isUsbDataSignalingEnabled()) return false;
        dpm.setUsbDataSignalingEnabled(true);
        return true;
    }

    /** Whether a setting asks to report USB (never on a personal phone). */
    public static boolean monitoring(Context ctx) {
        JSONObject st = AgentStore.get(ctx).backendState().optJSONObject(STATE);
        return st != null && st.optBoolean("monitor", false)
                && !ManagementMode.BYOD.equals(ManagementMode.normalize(DpcBackend.currentMode(ctx)));
    }

    /** The inventory section {@code usb}, or null when no setting asks to monitor (or on a personal phone). */
    public static JSONObject inventory(Context ctx) {
        if (!monitoring(ctx)) return null;
        Intent port = ctx.registerReceiver(null, new IntentFilter(USB_STATE));
        boolean connected = port != null && port.getBooleanExtra("connected", false);
        List<String> functions = new ArrayList<>();
        if (port != null && connected) {
            for (String f : FUNCTIONS) if (port.getBooleanExtra(f, false)) functions.add(f);
        }
        UsbManager usb = ctx.getSystemService(UsbManager.class);
        JSONArray devices = new JSONArray();
        JSONArray accessories = new JSONArray();
        if (usb != null) {
            for (UsbDevice d : usb.getDeviceList().values()) devices.put(device(d));
            UsbAccessory[] acc = usb.getAccessoryList();
            if (acc != null) {
                for (UsbAccessory a : acc) {
                    JSONObject o = new JSONObject();
                    putIf(o, "manufacturer", a.getManufacturer());
                    putIf(o, "model", a.getModel());
                    putIf(o, "version", a.getVersion());
                    accessories.put(o);
                }
            }
        }
        String signaling = "not_supported";
        if (Build.VERSION.SDK_INT >= UsbAccess.SIGNALING_SDK) {
            DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
            try {
                if (dpm.canUsbDataSignalingBeDisabled() || !dpm.isUsbDataSignalingEnabled()) {
                    signaling = dpm.isUsbDataSignalingEnabled() ? "on" : "off";
                }
            } catch (RuntimeException ignored) {
                // Not the device or an organization-owned profile owner: not known.
            }
        }
        return UsbAccess.section(connected, functions, devices, accessories, signaling);
    }

    private static JSONObject device(UsbDevice d) {
        JSONObject o = new JSONObject();
        o.put("vendor_id", String.format(Locale.ROOT, "%04x", d.getVendorId()));
        o.put("product_id", String.format(Locale.ROOT, "%04x", d.getProductId()));
        o.put("class", d.getDeviceClass());
        // A device that names its class per interface (class 0): the interfaces' classes.
        JSONArray classes = new JSONArray();
        for (int i = 0; i < d.getInterfaceCount(); i++) {
            int c = d.getInterface(i).getInterfaceClass();
            boolean seen = false;
            for (int j = 0; j < classes.length(); j++) seen |= classes.getInt(j) == c;
            if (!seen) classes.put(c);
        }
        o.put("interface_classes", classes);
        try {
            putIf(o, "manufacturer", d.getManufacturerName());
            putIf(o, "product", d.getProductName());
            // Android lets an app read the serial only with the person's USB permission.
            putIf(o, "serial", d.getSerialNumber());
        } catch (SecurityException ignored) {
            // Without that permission: vendor, product and class only.
        }
        return o;
    }

    private static void putIf(JSONObject o, String k, String v) {
        if (v != null && !v.trim().isEmpty()) o.put(k, v.trim());
    }
}
