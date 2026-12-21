// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Compliance profiles on a phone ({@code android.compliance_profile@1}, docs/contracts/v1.md §55):
 * the rules, tailoring and exceptions evaluated over what the phone says about itself, the score
 * and the fixes of enforce mode. Twin of {@code mdm_core::compliance}, checked against
 * {@code schema/test-vectors/android-compliance.json}; only {@code android} checks run here.
 */
public final class ComplianceProfile {
    public static final String SETTING = "android.compliance_profile";
    /** Longest {@code actual} and {@code detail} in a result. */
    private static final int MAX_TEXT = 500;
    /** Check types of the other platforms: not applicable on a phone, where unknown ones are unsupported. */
    private static final Set<String> ELSEWHERE = new HashSet<>(Arrays.asList("registry", "file", "service",
            "sysctl", "package", "security_policy", "audit_policy", "mount", "kernel_module"));

    private ComplianceProfile() {}

    /** What the phone says about itself. */
    public interface Facts {
        /** A {@code Long} or a {@code String}; null when the thing asked for isn't there (an app). */
        Object read(String fact) throws Unreadable;
    }

    /** A fact this phone can't tell (the rule is {@code unsupported}) or failed to read ({@code error}). */
    public static final class Unreadable extends Exception {
        final boolean unsupported;

        private Unreadable(boolean unsupported, String why) {
            super(why);
            this.unsupported = unsupported;
        }

        public static Unreadable unsupported(String why) {
            return new Unreadable(true, why);
        }

        public static Unreadable failed(String why) {
            return new Unreadable(false, why);
        }
    }

    private static List<JSONObject> objects(JSONObject o, String key) {
        JSONArray a = o.optJSONArray(key);
        List<JSONObject> out = new ArrayList<>();
        for (int i = 0; a != null && i < a.length(); i++) out.add(a.getJSONObject(i));
        return out;
    }

    // ---- tailoring ----

    /** The rules as they count: without those turned off, with the changed values in place. */
    private static List<JSONObject> tailoredRules(JSONObject profile) {
        List<JSONObject> out = new ArrayList<>();
        List<JSONObject> tailoring = objects(profile, "tailoring");
        rules:
        for (JSONObject original : objects(profile, "rules")) {
            JSONObject rule = new JSONObject(original.toString());
            for (JSONObject t : tailoring) {
                if (!t.getString("rule_id").equals(rule.getString("id"))) continue;
                if (!t.isNull("enabled") && !t.getBoolean("enabled")) continue rules;
                JSONObject check = rule.getJSONObject("check");
                if (!t.isNull("expect") && "android".equals(check.optString("type"))) check.put("expect", t.getJSONObject("expect"));
                if (!t.isNull("remediation_value") && !rule.isNull("remediation")) {
                    rule.getJSONObject("remediation").put("value", t.get("remediation_value"));
                }
            }
            out.add(rule);
        }
        return out;
    }

    /** Rules the last word of the tailoring turns off. */
    private static Set<String> disabled(JSONObject profile) {
        Set<String> off = new HashSet<>();
        for (JSONObject t : objects(profile, "tailoring")) {
            if (t.isNull("enabled")) continue;
            if (t.getBoolean("enabled")) off.remove(t.getString("rule_id"));
            else off.add(t.getString("rule_id"));
        }
        return off;
    }

    // ---- evaluation ----

    /** The report ({@code POST /device/v1/compliance/results}, {@code report}) of a setting's value. */
    public static JSONObject evaluate(JSONObject value, Facts facts, String deviceId, Instant now) {
        JSONObject profile = value.getJSONObject("profile");
        Map<String, JSONObject> rules = new TreeMap<>();
        for (JSONObject r : tailoredRules(profile)) rules.put(r.getString("id"), r);
        Set<String> off = disabled(profile);
        List<JSONObject> exceptions = new ArrayList<>();
        for (JSONObject e : objects(value, "exceptions")) {
            if (appliesTo(e, deviceId) && now.isBefore(Instant.parse(e.getString("expires_at")))) exceptions.add(e);
        }
        JSONArray results = new JSONArray();
        Map<String, Integer> n = new TreeMap<>();
        for (JSONObject original : objects(profile, "rules")) {
            String id = original.getString("id");
            JSONObject rule = off.contains(id) ? null : rules.get(id);
            JSONObject r = rule == null ? result(id, "disabled", null, null) : evaluateRule(rule, facts, exceptions);
            n.merge(r.getString("outcome"), 1, Integer::sum);
            results.put(r);
        }
        JSONObject counts = new JSONObject();
        for (String k : new String[]{"pass", "fail", "error", "exempt", "not_applicable", "unsupported", "disabled"}) {
            counts.put(k, n.getOrDefault(k, 0));
        }
        int pass = counts.getInt("pass"), fail = counts.getInt("fail");
        JSONObject report = new JSONObject();
        report.put("profile_id", profile.getString("id"));
        report.put("profile_version", profile.getLong("version"));
        report.put("checked_at", now.toString());
        report.put("results", results);
        report.put("counts", counts);
        // Rounded down: a phone with a failure never shows 100.
        report.put("score", pass + fail == 0 ? JSONObject.NULL : (Object) (pass * 100 / (pass + fail)));
        report.put("state", fail > 0 ? "non_compliant" : counts.getInt("error") > 0 ? "unknown" : "compliant");
        return report;
    }

    private static boolean appliesTo(JSONObject exception, String deviceId) {
        JSONArray ids = exception.optJSONArray("device_ids");
        if (ids == null) return true;
        for (int i = 0; i < ids.length(); i++) if (ids.getString(i).equalsIgnoreCase(deviceId)) return true;
        return false;
    }

    private static JSONObject result(String id, String outcome, String actual, String detail) {
        JSONObject r = new JSONObject();
        r.put("rule_id", id);
        r.put("outcome", outcome);
        if (actual != null) r.put("actual", cut(actual));
        if (detail != null) r.put("detail", cut(detail));
        return r;
    }

    private static String cut(String s) {
        return s.codePointCount(0, s.length()) <= MAX_TEXT ? s : s.substring(0, s.offsetByCodePoints(0, MAX_TEXT));
    }

    private static JSONObject evaluateRule(JSONObject rule, Facts facts, List<JSONObject> exceptions) {
        String id = rule.getString("id");
        JSONObject check = rule.getJSONObject("check");
        String type = check.optString("type");
        boolean android = "android".equals(type);
        if (!android && !ELSEWHERE.contains(type)) return result(id, "unsupported", null, "check type not supported by this agent");
        JSONArray platforms = rule.optJSONArray("platforms");
        boolean here = platforms == null || platforms.length() == 0;
        for (int i = 0; !here && i < platforms.length(); i++) here = "android".equals(platforms.optString(i));
        if (!android || !here) return result(id, "not_applicable", null, null);

        Object seen;
        try {
            seen = facts.read(check.getString("fact"));
        } catch (Unreadable e) {
            return result(id, e.unsupported ? "unsupported" : "error", null, e.getMessage());
        }
        String actual = seen == null ? "missing" : seen.toString();
        String why;
        try {
            why = failure(check.getJSONObject("expect"), seen);
        } catch (Unreadable e) {
            return result(id, "unsupported", actual, e.getMessage());
        }
        if (why == null) return result(id, "pass", actual, null);
        for (JSONObject e : exceptions) {
            if (!e.getString("rule_id").equals(id)) continue;
            return result(id, "exempt", actual, why + "; exception: " + e.getString("reason") + " (approved by "
                    + e.getString("approved_by") + ", until " + rfc3339(Instant.parse(e.getString("expires_at"))) + ")");
        }
        return result(id, "fail", actual, why);
    }

    private static String rfc3339(Instant t) {
        // As chrono writes it, with the offset spelled out.
        return DateTimeFormatter.ISO_INSTANT.format(t.atOffset(ZoneOffset.UTC)).replace("Z", "+00:00");
    }

    // ---- comparisons (mdm_core::compliance::eval::scalar_verdict) ----

    /** Why {@code seen} isn't what {@code expect} asks for; null when it is. */
    private static String failure(JSONObject expect, Object seen) throws Unreadable {
        String op = expect.optString("op");
        switch (op) {
            case "exists":
                return seen != null ? null : "missing";
            case "absent":
                return seen == null ? null : "present but must be absent";
            case "set_equals": {
                JSONArray values = expect.getJSONArray("values");
                Set<String> want = items(values);
                if (seen == null) return values.length() == 0 ? null : "expected " + join(values);
                Set<String> have = seen instanceof Long ? items(new JSONArray().put(seen.toString()))
                        : items(new JSONArray(Arrays.asList(((String) seen).split(","))));
                return have.equals(want) ? null : want.isEmpty() ? "expected nobody" : "expected exactly " + join(values);
            }
            case "equals":
                return seen == null ? "missing" : same(seen, expect.get("value")) ? null : "expected " + expect.get("value");
            case "not_equals":
                return seen == null ? "missing" : !same(seen, expect.get("value")) ? null : "must not be " + expect.get("value");
            case "one_of": {
                if (seen == null) return "missing";
                JSONArray values = expect.getJSONArray("values");
                for (int i = 0; i < values.length(); i++) if (same(seen, values.get(i))) return null;
                return "expected one of " + join(values);
            }
            case "contains": {
                String text = expect.getString("text");
                return seen == null ? "missing" : seen instanceof String && ((String) seen).contains(text) ? null
                        : "does not contain `" + text + "`";
            }
            case "at_least":
                return range(seen, expect.getLong("value"), Long.MAX_VALUE, "expected at least " + expect.getLong("value"));
            case "at_most":
                return range(seen, Long.MIN_VALUE, expect.getLong("value"), "expected at most " + expect.getLong("value"));
            case "between": {
                long min = expect.getLong("min"), max = expect.getLong("max");
                return range(seen, min, max, "expected " + min + " to " + max);
            }
            default:
                throw Unreadable.unsupported("comparison not supported by this agent");
        }
    }

    private static String range(Object seen, long min, long max, String why) {
        if (seen == null) return "missing";
        Long n = number(seen);
        return n == null ? "not a number" : n >= min && n <= max ? null : why;
    }

    private static Long number(Object o) {
        if (o instanceof Number) return ((Number) o).longValue();
        try {
            return Long.parseLong(o.toString().trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static boolean same(Object seen, Object want) {
        if (seen instanceof Number || want instanceof Number) {
            Long a = number(seen), b = number(want);
            return a != null && a.equals(b);
        }
        return words(seen.toString()).equals(words(want.toString()));
    }

    private static String words(String s) {
        return s.trim().replaceAll("\\s+", " ");
    }

    private static Set<String> items(JSONArray values) {
        Set<String> out = new TreeSet<>();
        for (int i = 0; i < values.length(); i++) {
            String x = values.getString(i).trim().replaceFirst("^\\*+", "").toLowerCase(Locale.ROOT);
            if (!x.isEmpty()) out.add(x);
        }
        return out;
    }

    private static String join(JSONArray values) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < values.length(); i++) b.append(i == 0 ? "" : ", ").append(values.get(i));
        return b.toString();
    }

    // ---- fixes (enforce mode) ----

    /** The rules a report says fail. */
    public static Set<String> failing(JSONObject report) {
        return withOutcome(report, "fail");
    }

    /** Rules that no longer ask for their fix: excused, turned off or not for this phone. */
    public static Set<String> excused(JSONObject report) {
        return withOutcome(report, "exempt", "disabled", "not_applicable");
    }

    private static Set<String> withOutcome(JSONObject report, String... outcomes) {
        Set<String> out = new TreeSet<>();
        for (JSONObject r : objects(report, "results")) {
            if (Arrays.asList(outcomes).contains(r.getString("outcome"))) out.add(r.getString("rule_id"));
        }
        return out;
    }

    /**
     * The settings that fix {@code rules}: {@code settings} (type to value, merged), {@code rules},
     * {@code manual} (no fix known) and {@code conflicts} (two rules want different values; the
     * first wins).
     */
    public static JSONObject fixes(JSONObject profile, Set<String> rules) {
        JSONObject settings = new JSONObject();
        JSONArray fixed = new JSONArray(), manual = new JSONArray(), conflicts = new JSONArray();
        for (JSONObject rule : tailoredRules(profile)) {
            String id = rule.getString("id");
            if (!rules.contains(id)) continue;
            if (rule.isNull("remediation")) {
                manual.put(id);
                continue;
            }
            fixed.put(id);
            JSONObject rem = rule.getJSONObject("remediation");
            String type = rem.getString("setting_type");
            if (!settings.has(type)) {
                settings.put(type, rem.get("value"));
                continue;
            }
            List<String> clashes = new ArrayList<>();
            merge(settings.get(type), rem.get("value"), "", clashes);
            for (String field : clashes) {
                conflicts.put(new JSONObject().put("rule_id", id).put("setting_type", type).put("field", field));
            }
        }
        return new JSONObject().put("settings", settings).put("rules", fixed).put("manual", manual).put("conflicts", conflicts);
    }

    /** Those of {@code rules} whose fix is a setting of {@code type}. */
    public static Set<String> rulesFixedBy(JSONObject profile, Set<String> rules, String type) {
        Set<String> out = new TreeSet<>();
        for (JSONObject rule : tailoredRules(profile)) {
            JSONObject fix = rule.optJSONObject("remediation");
            if (fix != null && rules.contains(rule.getString("id")) && type.equals(fix.getString("setting_type"))) out.add(rule.getString("id"));
        }
        return out;
    }

    private static boolean equal(Object a, Object b) {
        return Arrays.equals(Jcs.canonicalize(new JSONArray().put(a)), Jcs.canonicalize(new JSONArray().put(b)));
    }

    private static void merge(Object have, Object add, String path, List<String> clashes) {
        if (equal(have, add)) return;
        if (have instanceof JSONObject && add instanceof JSONObject) {
            JSONObject h = (JSONObject) have, a = (JSONObject) add;
            for (String k : new TreeSet<>(a.keySet())) {
                if (h.has(k)) merge(h.get(k), a.get(k), path.isEmpty() ? k : path + "/" + k, clashes);
                else h.put(k, a.get(k));
            }
        } else if (have instanceof JSONArray && add instanceof JSONArray) {
            JSONArray h = (JSONArray) have, a = (JSONArray) add;
            next:
            for (int i = 0; i < a.length(); i++) {
                for (int j = 0; j < h.length(); j++) if (equal(h.get(j), a.get(i))) continue next;
                h.put(a.get(i));
            }
        } else {
            clashes.add(path);
        }
    }

    // ---- when ----

    /** Whether to test again: never tested, the setting changed, asked for, or the interval is over. */
    public static boolean due(JSONObject record, String valueSha256, long intervalHours, Instant now) {
        if (record.optBoolean("force") || !valueSha256.equals(record.optString("value_sha256")) || record.isNull("last_run")) return true;
        Instant last = Instant.parse(record.getString("last_run"));
        // A clock that was set back must not stop the tests.
        return !now.isBefore(last.plus(Duration.ofHours(intervalHours))) || last.isAfter(now.plus(Duration.ofMinutes(5)));
    }

    /** "score 80%, 2 rules failing", as the Windows and Linux agent words it. */
    public static String summary(JSONObject report) {
        JSONObject c = report.getJSONObject("counts");
        StringBuilder b = new StringBuilder(report.isNull("score") ? "no scored rules" : "score " + report.getInt("score") + "%");
        int fail = c.getInt("fail"), error = c.getInt("error");
        if (fail > 0) b.append(", ").append(fail).append(fail == 1 ? " rule failing" : " rules failing");
        if (error > 0) b.append(", ").append(error).append(" could not be checked");
        return b.toString();
    }
}
