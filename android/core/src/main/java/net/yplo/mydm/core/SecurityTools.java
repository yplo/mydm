// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Security tools inventory for Android (PLAN.md, Device inventory and change history: security
 * tools), the twin of {@code mdm_core::security_tools}: matches installed packages against the
 * shared catalog {@code schema/inventory/security-tools.json} (packaged as a resource) and builds
 * the {@code security_tools} inventory section. Android doesn't let other apps read whether a
 * security app's protection is on or how fresh its signatures are, so {@code running},
 * {@code enabled} and {@code signatures} are left out (unknown, never "off").
 */
public final class SecurityTools {
    public static final String SECTION = "security_tools";
    private static JSONObject catalog;

    private SecurityTools() {}

    /** The built-in catalog. */
    public static synchronized JSONObject catalog() {
        if (catalog == null) {
            try (InputStream in = SecurityTools.class.getResourceAsStream("/security-tools.json")) {
                if (in == null) throw new IllegalStateException("security-tools.json missing from the build");
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
                catalog = new JSONObject(out.toString(StandardCharsets.UTF_8.name()));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return catalog;
    }

    /** Case-insensitive; a trailing {@code *} matches any suffix (as in the Rust agent). */
    public static boolean nameMatches(String pattern, String name) {
        String p = pattern.toLowerCase(Locale.ROOT), n = name.toLowerCase(Locale.ROOT);
        return p.endsWith("*") ? n.startsWith(p.substring(0, p.length() - 1)) : p.equals(n);
    }

    /**
     * The section from installed packages (package name to version name, version may be null),
     * sorted by product key.
     */
    public static JSONArray fromPackages(Map<String, String> packages) {
        JSONArray products = catalog().getJSONArray("products");
        TreeMap<String, JSONObject> found = new TreeMap<>();
        for (int i = 0; i < products.length(); i++) {
            JSONObject p = products.getJSONObject(i);
            JSONArray pkgs = p.optJSONArray("android_packages");
            if (pkgs == null) continue;
            for (int j = 0; j < pkgs.length(); j++) {
                for (Map.Entry<String, String> e : packages.entrySet()) {
                    if (!nameMatches(pkgs.getString(j), e.getKey())) continue;
                    JSONObject t = new JSONObject();
                    t.put("product_key", p.getString("key"));
                    t.put("name", p.getString("name"));
                    if (p.has("vendor")) t.put("vendor", p.getString("vendor"));
                    t.put("categories", p.optJSONArray("categories") == null ? new JSONArray() : p.getJSONArray("categories"));
                    if (e.getValue() != null) t.put("version", e.getValue());
                    t.put("package", e.getKey());
                    t.put("sources", new JSONArray().put("app"));
                    found.putIfAbsent(p.getString("key"), t);
                }
            }
        }
        JSONArray out = new JSONArray();
        for (JSONObject t : found.values()) out.put(t);
        return out;
    }
}
