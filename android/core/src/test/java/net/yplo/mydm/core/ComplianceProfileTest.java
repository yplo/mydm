// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.time.Instant;

/** Compliance profiles (contract §55) against what mdm-core makes of the same facts. */
public class ComplianceProfileTest {
    private static ComplianceProfile.Facts facts(JSONObject f) {
        return fact -> {
            Object v = f.opt(fact);
            if (v == null || v == JSONObject.NULL) return null;
            if (v instanceof Number) return ((Number) v).longValue();
            if (v instanceof String) return v;
            JSONObject o = (JSONObject) v;
            throw o.has("error") ? ComplianceProfile.Unreadable.failed(o.getString("error"))
                    : ComplianceProfile.Unreadable.unsupported(o.getString("unsupported"));
        };
    }

    @Test
    public void sameReportsAndFixesAsTheServer() throws Exception {
        JSONObject v = VectorsTest.load("android-compliance.json");
        JSONArray cases = v.getJSONArray("cases");
        assertTrue(cases.length() >= 6);
        for (int i = 0; i < cases.length(); i++) {
            JSONObject c = cases.getJSONObject(i);
            JSONObject value = c.getJSONObject("value");
            JSONObject report = ComplianceProfile.evaluate(value, facts(c.getJSONObject("facts")),
                    v.getString("device_id"), Instant.parse(v.getString("now")));
            assertEquals(c.getString("name"), Jcs.canonicalString(c.get("report")), Jcs.canonicalString(report));
            assertEquals(c.getString("name"), Jcs.canonicalString(c.get("plan")),
                    Jcs.canonicalString(ComplianceProfile.fixes(value.getJSONObject("profile"), ComplianceProfile.failing(report))));
        }
    }

    @Test
    public void testsWhenItIsTime() {
        Instant t = Instant.parse("2026-12-20T10:00:00Z");
        JSONObject r = new JSONObject();
        assertTrue(ComplianceProfile.due(r, "a", 24, t));
        r.put("value_sha256", "a").put("last_run", t.toString());
        assertFalse(ComplianceProfile.due(r, "a", 24, t.plusSeconds(86_399)));
        assertTrue(ComplianceProfile.due(r, "a", 24, t.plusSeconds(86_400)));
        assertTrue("changed", ComplianceProfile.due(r, "b", 24, t));
        assertTrue("clock set back", ComplianceProfile.due(r, "a", 24, t.minusSeconds(600)));
        assertTrue("asked for", ComplianceProfile.due(r.put("force", true), "a", 24, t));
    }

    @Test
    public void readsNothingOfTheOwnersOnAPersonalPhone() {
        for (String f : new String[]{"boot.verified_state", "boot.bootloader_locked", "developer.options", "developer.usb_debugging"}) {
            assertFalse(f, ComplianceFacts.allowed(ManagementMode.BYOD, f));
            assertTrue(f, ComplianceFacts.allowed(ManagementMode.COPE, f));
            assertTrue(f, ComplianceFacts.allowed(null, f));
        }
        assertTrue(ComplianceFacts.allowed(ManagementMode.BYOD, "os.patch_age_days"));
        assertTrue(ComplianceFacts.allowed(ManagementMode.BYOD, "app:org.example.app"));
    }

    /** A made-up phone. */
    private static final class Phone implements ComplianceFacts.Phone {
        String patch = "2026-11-20", encryption = "file_based";
        long limit;
        boolean on = true;
        KeyAttestation started = KeyAttestation.parse(description(true, 0xff, 0));

        @Override public int sdk() { return 35; }
        @Override public String securityPatch() { return patch; }
        @Override public boolean screenLockSet() { return on; }
        @Override public boolean screenLockSufficient() { if (!on) throw new IllegalStateException("locked"); return true; }
        @Override public long lockLimitMs() { return limit; }
        @Override public long screenTimeoutMs() { return 600_000; }
        @Override public String encryption() { return encryption; }
        @Override public KeyAttestation attestation() { return started; }
        @Override public boolean developerOptions() { return on; }
        @Override public boolean usbDebugging() { return !on; }
        @Override public Boolean restriction(String f) { return f.equals("safeBootDisabled") ? on : null; }
        @Override public String app(String p) { return p.equals("org.example.app") ? "1.2" : null; }
    }

    private static Object read(Phone p, String mode, String fact) {
        try {
            return new ComplianceFacts(p, mode, Instant.parse("2026-12-20T10:00:00Z")).read(fact);
        } catch (ComplianceProfile.Unreadable e) {
            return (e.unsupported ? "unsupported: " : "error: ") + e.getMessage();
        }
    }

    @Test
    public void everyFact() {
        Phone p = new Phone();
        Object[][] want = {{"os.sdk", 35L}, {"os.patch_age_days", 30L}, {"screen_lock.set", "yes"}, {"screen_lock.sufficient", "yes"},
                {"screen_lock.timeout_seconds", 600L}, {"encryption", "file_based"}, {"boot.verified_state", "green"},
                {"boot.bootloader_locked", "yes"}, {"developer.options", "on"}, {"developer.usb_debugging", "off"},
                {"restriction:safeBootDisabled", "yes"}, {"app:org.example.app", "1.2"}, {"app:org.example.other", null}};
        for (Object[] w : want) assertEquals((String) w[0], w[1], read(p, null, (String) w[0]));
        p.limit = 120_000;
        assertEquals(120L, read(p, null, "screen_lock.timeout_seconds"));
        p.limit = 0;
        assertNull("a personal phone's own timeout is not read", read(p, ManagementMode.BYOD, "screen_lock.timeout_seconds"));
        assertEquals("unsupported: not read on a personal phone", read(p, ManagementMode.BYOD, "boot.verified_state"));
        p.started = null;
        p.encryption = null;
        for (String f : new String[]{"boot.verified_state", "boot.bootloader_locked", "encryption", "restriction:later", "os.later"}) {
            assertTrue(f, read(p, null, f).toString().startsWith("unsupported: "));
        }
        p.on = false;
        assertEquals("error: locked", read(p, null, "screen_lock.sufficient"));
        p.patch = "";
        assertTrue(read(p, null, "os.patch_age_days").toString().startsWith("error: "));
        p.patch = "2027-01-01";
        assertEquals(0L, read(p, null, "os.patch_age_days"));
    }

    // ---- key attestation ----

    private static byte[] der(int tag, byte[]... parts) {
        ByteArrayOutputStream body = new ByteArrayOutputStream(), out = new ByteArrayOutputStream();
        for (byte[] p : parts) body.write(p, 0, p.length);
        if (tag > 30) { // context, constructed, high tag number
            out.write(0xbf);
            out.write(0x80 | tag >> 7);
            out.write(tag & 0x7f);
        } else {
            out.write(tag);
        }
        if (body.size() > 127) {
            out.write(0x82);
            out.write(body.size() >> 8);
        }
        out.write(body.size());
        out.write(body.toByteArray(), 0, body.size());
        return out.toByteArray();
    }

    private static byte[] description(boolean hardware, int locked, int state) {
        byte[] root = der(704, der(0x30, der(4, new byte[32]), der(1, new byte[]{(byte) locked}), der(10, new byte[]{(byte) state}), der(4, new byte[32])));
        byte[] purpose = der(0x30, der(0xa1, der(0x31, der(2, new byte[]{2}))), hardware ? root : new byte[0]);
        byte[] software = der(0x30, hardware ? new byte[0] : root);
        byte[] number = der(2, new byte[]{4}), level = der(10, new byte[]{1});
        return der(0x30, number, level, number, level, der(4, new byte[200]), der(4), software, purpose);
    }

    @Test
    public void readsTheStartFromAKeyAttestation() {
        KeyAttestation a = KeyAttestation.parse(description(true, 0xff, 0));
        assertEquals("green", a.verifiedState);
        assertTrue(a.bootloaderLocked);
        a = KeyAttestation.parse(description(true, 0, 2));
        assertEquals("orange", a.verifiedState);
        assertFalse(a.bootloaderLocked);
        assertNull("Android's own word doesn't count", KeyAttestation.parse(description(false, 0xff, 0)));
        assertNull("a state from the future", KeyAttestation.parse(description(true, 0xff, 9)));
        byte[] whole = description(true, 0xff, 0);
        for (int n = 0; n < whole.length; n++) assertNull(KeyAttestation.parse(java.util.Arrays.copyOf(whole, n)));
    }
}
