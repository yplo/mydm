// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * RFC 8785 JSON canonicalization (docs/contracts/v1.md §2). The agent only needs it for the
 * merged-policy hash; verification never re-canonicalises.
 */
public final class Jcs {
    private Jcs() {}

    public static byte[] canonicalize(Object v) {
        StringBuilder sb = new StringBuilder();
        write(v, sb);
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static String canonicalString(Object v) {
        StringBuilder sb = new StringBuilder();
        write(v, sb);
        return sb.toString();
    }

    private static void write(Object v, StringBuilder sb) {
        if (v == null || v == JSONObject.NULL) {
            sb.append("null");
        } else if (v instanceof Boolean) {
            sb.append(((Boolean) v) ? "true" : "false");
        } else if (v instanceof String) {
            writeString((String) v, sb);
        } else if (v instanceof Number) {
            writeNumber((Number) v, sb);
        } else if (v instanceof JSONArray) {
            JSONArray a = (JSONArray) v;
            sb.append('[');
            for (int i = 0; i < a.length(); i++) {
                if (i > 0) sb.append(',');
                write(a.opt(i), sb);
            }
            sb.append(']');
        } else if (v instanceof JSONObject) {
            JSONObject o = (JSONObject) v;
            List<String> keys = new ArrayList<>();
            Iterator<String> it = o.keys();
            while (it.hasNext()) keys.add(it.next());
            // Java String.compareTo compares UTF-16 code units, exactly what RFC 8785 asks for.
            keys.sort(String::compareTo);
            sb.append('{');
            boolean first = true;
            for (String k : keys) {
                if (!first) sb.append(',');
                first = false;
                writeString(k, sb);
                sb.append(':');
                write(o.opt(k), sb);
            }
            sb.append('}');
        } else if (v instanceof java.util.Collection) {
            write(new JSONArray((java.util.Collection<?>) v), sb);
        } else if (v instanceof java.util.Map) {
            write(new JSONObject((java.util.Map<?, ?>) v), sb);
        } else {
            throw new IllegalArgumentException("not a JSON value: " + v.getClass());
        }
    }

    private static void writeString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\t': sb.append("\\t"); break;
                case '\n': sb.append("\\n"); break;
                case '\f': sb.append("\\f"); break;
                case '\r': sb.append("\\r"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }

    private static final BigInteger MAX_SAFE = BigInteger.valueOf(9007199254740992L);

    static void writeNumber(Number n, StringBuilder sb) {
        if (n instanceof Integer || n instanceof Long || n instanceof Short || n instanceof Byte) {
            long l = n.longValue();
            if (Math.abs(l) <= 9007199254740992L) {
                sb.append(l);
                return;
            }
            writeDouble((double) l, sb);
            return;
        }
        if (n instanceof BigInteger) {
            BigInteger b = (BigInteger) n;
            if (b.abs().compareTo(MAX_SAFE) <= 0) {
                sb.append(b.toString());
                return;
            }
            writeDouble(b.doubleValue(), sb);
            return;
        }
        writeDouble(n.doubleValue(), sb);
    }

    /** ECMA-262 Number::toString for a finite double. */
    static void writeDouble(double d, StringBuilder sb) {
        if (Double.isNaN(d) || Double.isInfinite(d)) throw new IllegalArgumentException("non-finite number");
        if (d == 0.0) {
            sb.append('0');
            return;
        }
        if (d < 0) {
            sb.append('-');
            d = -d;
        }
        // Shortest round-trip digits. Double.toString is shortest from JDK 19; on older runtimes
        // BigDecimal stripping of the same string gives the digits it printed.
        BigDecimal bd = new BigDecimal(shortest(d)).stripTrailingZeros();
        String digits = bd.unscaledValue().toString();
        int k = digits.length();
        int n = k - bd.scale(); // value = 0.digits × 10^n
        if (k <= n && n <= 21) {
            sb.append(digits);
            for (int i = 0; i < n - k; i++) sb.append('0');
        } else if (0 < n && n <= 21) {
            sb.append(digits, 0, n).append('.').append(digits, n, k);
        } else if (-6 < n && n <= 0) {
            sb.append("0.");
            for (int i = 0; i < -n; i++) sb.append('0');
            sb.append(digits);
        } else {
            sb.append(digits.charAt(0));
            if (k > 1) sb.append('.').append(digits, 1, k);
            int e = n - 1;
            sb.append('e').append(e < 0 ? '-' : '+').append(Math.abs(e));
        }
    }

    /** Shortest decimal string that parses back to d. */
    private static String shortest(double d) {
        String s = Double.toString(d);
        // Trim digits while the value still round-trips (guards runtimes whose toString is not shortest).
        BigDecimal bd = new BigDecimal(s);
        for (int p = 1; p <= 17; p++) {
            BigDecimal r = bd.round(new java.math.MathContext(p));
            if (r.doubleValue() == d) return r.toString();
        }
        return s;
    }
}
