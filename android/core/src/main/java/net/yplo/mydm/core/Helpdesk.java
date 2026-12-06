// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

import java.util.regex.Pattern;

/**
 * Helpdesk details from {@code mdm.helpdesk@1} (schema/settings/mdm.helpdesk@1.schema.json), the
 * twin of what the Windows and Linux tray show: name, phone, email, website and hours, each shown
 * only when set. Values are checked again here with the schema's patterns, because they become
 * {@code tel:}, {@code mailto:} and {@code https:} links on the device: anything that doesn't
 * match is dropped rather than shown or linked.
 */
public final class Helpdesk {
    /** Heading when the admin leaves the name empty. */
    public static final String DEFAULT_NAME = "IT support";

    private static final Pattern PHONE = Pattern.compile("^[0-9+()./ -]{3,40}( (ext\\.?|x) ?[0-9]{1,8})?$");
    private static final Pattern EMAIL = Pattern.compile("^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\\.[A-Za-z]{2,24}$");
    private static final Pattern WEBSITE = Pattern.compile("^https://[^\\s\"<>]{3,300}$");

    public final String name;
    public final String phone;
    public final String email;
    public final String website;
    public final String hours;

    private Helpdesk(String name, String phone, String email, String website, String hours) {
        this.name = name;
        this.phone = phone;
        this.email = email;
        this.website = website;
        this.hours = hours;
    }

    /** The details from a setting value; {@code null} when nothing usable is set. */
    public static Helpdesk from(JSONObject v) {
        if (v == null) return null;
        String name = text(v, "name", 80);
        String phone = match(v, "phone", PHONE);
        String email = match(v, "email", EMAIL);
        String website = match(v, "website", WEBSITE);
        String hours = text(v, "hours", 80);
        if (phone == null && email == null && website == null && hours == null && name == null) return null;
        return new Helpdesk(name, phone, email, website, hours);
    }

    /** The heading: the admin's name or {@link #DEFAULT_NAME}. */
    public String title() {
        return name != null ? name : DEFAULT_NAME;
    }

    /**
     * {@code tel:} URI for the dialler: digits and a leading +, the extension after a pause
     * (",") so the dialler waits before sending it. {@code null} without a phone number.
     */
    public String telUri() {
        if (phone == null) return null;
        String main = phone;
        String ext = null;
        java.util.regex.Matcher m = Pattern.compile(" (ext\\.?|x) ?([0-9]{1,8})$").matcher(phone);
        if (m.find()) {
            main = phone.substring(0, m.start());
            ext = m.group(2);
        }
        StringBuilder sb = new StringBuilder("tel:");
        for (int i = 0; i < main.length(); i++) {
            char c = main.charAt(i);
            if (Character.isDigit(c) || (c == '+' && sb.length() == 4)) sb.append(c);
        }
        if (sb.length() == 4) return null;
        if (ext != null) sb.append(',').append(ext);
        return sb.toString();
    }

    /** {@code mailto:} URI, or {@code null} without an email address. */
    public String mailtoUri() {
        return email == null ? null : "mailto:" + email;
    }

    private static String text(JSONObject v, String key, int max) {
        Object o = v.opt(key);
        if (!(o instanceof String)) return null;
        String s = ((String) o).trim();
        if (s.isEmpty()) return null;
        // Control characters never reach the screen.
        s = s.replaceAll("\\p{Cntrl}", " ");
        return s.length() > max ? s.substring(0, max) : s;
    }

    private static String match(JSONObject v, String key, Pattern p) {
        Object o = v.opt(key);
        if (!(o instanceof String)) return null;
        String s = ((String) o).trim();
        return p.matcher(s).matches() ? s : null;
    }
}
