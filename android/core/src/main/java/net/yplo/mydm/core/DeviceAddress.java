// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

/**
 * A device address without a DNS record of its own (docs/design/device-api-behind-a-reverse-proxy.md,
 * "One DNS name"). Mirrors {@code mdm_core::device_address}: when {@code mydm-device.<console name>}
 * can't be resolved, the agent connects to {@code <console name>}. TLS still names the full device
 * name, and the server's certificate must still be for it.
 */
public final class DeviceAddress {
    private DeviceAddress() {}

    /** First label of a device address that may go without a DNS record. */
    public static final String LABEL = "mydm-device";

    /** The name to connect to when {@code host} can't be resolved, or null when there is none. */
    public static String dnsFallback(String host) {
        if (host == null) return null;
        String h = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        int dot = h.indexOf('.');
        if (dot < 0 || !LABEL.equalsIgnoreCase(h.substring(0, dot))) return null;
        String parent = h.substring(dot + 1);
        return parent.indexOf('.') > 0 ? parent : null;
    }

    /** The host as people see it: the console's name, since the device address may have no DNS record. */
    public static String shown(String host) {
        String parent = dnsFallback(host);
        return parent == null ? host : parent;
    }

    private static final java.util.regex.Pattern NAME =
            java.util.regex.Pattern.compile("(?i)(?<![a-z0-9.-])" + LABEL + "\\.[a-z0-9.-]*[a-z0-9]");

    /** A message (an error, for example) with the console's name wherever it names a device address. */
    public static String shownIn(String text) {
        if (text == null) return null;
        java.util.regex.Matcher m = NAME.matcher(text);
        StringBuffer out = new StringBuffer();
        while (m.find()) m.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(shown(m.group())));
        return m.appendTail(out).toString();
    }
}
