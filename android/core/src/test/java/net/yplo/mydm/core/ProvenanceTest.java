// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.Test;

public class ProvenanceTest {
    private static final String OWN = "net.yplo.mydm.agent";
    private static final String PLAY = "com.android.vending";
    private static final Set<String> SCREENS = new HashSet<>(Collections.singletonList("com.android.packageinstaller"));
    private static final String SHA = new String(new char[64]).replace('\0', 'a');
    private static final String APP = "11111111-1111-1111-1111-111111111111";
    private static final String POLICY = "22222222-2222-2222-2222-222222222222";

    private static Provenance.App app(String pkg, long code, String by, String... powers) {
        Provenance.App a = new Provenance.App();
        a.pkg = pkg;
        a.name = pkg;
        a.versionCode = code;
        a.version = "v" + code;
        a.by = by;
        a.powers.addAll(Arrays.asList(powers));
        return a;
    }

    private static JSONObject look(JSONObject held, Provenance.App... apps) {
        return Provenance.look(held, Arrays.asList(apps), OWN, PLAY, SCREENS, Collections.emptyList(), p -> null);
    }

    private static JSONObject trace(JSONObject held, String pkg) {
        JSONArray a = Provenance.section(held).getJSONArray("apps");
        for (int i = 0; i < a.length(); i++) if (pkg.equals(a.getJSONObject(i).getString("app_key"))) return a.getJSONObject(i);
        return null;
    }

    @Test
    public void channels() {
        assertEquals("mdm", Provenance.channel(OWN, OWN, PLAY, SCREENS));
        assertEquals("store", Provenance.channel(PLAY, OWN, PLAY, SCREENS));
        assertEquals("other_store", Provenance.channel(PLAY, OWN, null, SCREENS));
        assertEquals("adb", Provenance.channel("com.android.shell", OWN, PLAY, SCREENS));
        assertEquals("sideload", Provenance.channel("com.android.packageinstaller", OWN, PLAY, SCREENS));
        assertEquals("unknown", Provenance.channel(null, OWN, PLAY, SCREENS));
    }

    @Test
    public void firstLookDoesNotSayWhatAnAppGained() {
        assertNull(Provenance.section(new JSONObject()));
        JSONObject held = look(new JSONObject(), app("a", 1, PLAY, "permission\tandroid.permission.CAMERA"));
        JSONObject t = trace(held, "a");
        assertEquals("store", t.getString("channel"));
        assertEquals(PLAY, t.getString("origin"));
        assertFalse("not watched is not the same as nothing gained", t.has("touched"));
    }

    @Test
    public void newAppListsWhatItGainedAlsoLater() {
        JSONObject held = look(new JSONObject(), app("a", 1, PLAY));
        held = new JSONObject(look(held, app("a", 1, PLAY), app("b", 1, "com.android.shell")).toString());
        assertEquals(0, trace(held, "b").getJSONArray("touched").length());
        // People grant most powers after the install.
        held = look(held, app("a", 1, PLAY), app("b", 1, "com.android.shell", "accessibility\tb/.Service"));
        JSONObject c = trace(held, "b").getJSONArray("touched").getJSONObject(0);
        assertEquals("accessibility", c.getString("area"));
        assertEquals("b/.Service", c.getString("item"));
        assertEquals("added", c.getString("change"));
        assertFalse(trace(held, "a").has("touched"));
        // An update starts from what it already had, and a removed app is forgotten.
        held = look(held, app("b", 2, "com.android.shell", "accessibility\tb/.Service"));
        assertEquals(0, trace(held, "b").getJSONArray("touched").length());
        assertEquals("v2", trace(held, "b").getString("version"));
        assertNull(trace(held, "a"));
    }

    private static List<PolicyMerge.Merged> settings(long version, String sha) {
        JSONObject v = new JSONObject().put("packageName", "a").put("mdm", new JSONObject().put("app_id", APP).put("sha256", sha));
        PolicyMerge.Setting s = PolicyMerge.Setting.fromJson(new JSONObject().put("type", "android.applications@1").put("id", "a").put("value", v));
        return Collections.singletonList(new PolicyMerge.Merged(s, POLICY, version, 0));
    }

    @Test
    public void ownInstallNamesPolicyPackageAndFile() {
        int[] reads = {0};
        Provenance.ApkReader reader = p -> {
            reads[0]++;
            return new Provenance.Apk("/data/app/a/base.apk", SHA);
        };
        List<Provenance.App> apps = Collections.singletonList(app("a", 1, OWN));
        JSONObject held = Provenance.look(new JSONObject(), apps, OWN, PLAY, SCREENS, settings(3, SHA), reader);
        held = Provenance.look(held, apps, OWN, PLAY, SCREENS, settings(4, SHA), reader);
        JSONObject t = trace(held, "a");
        assertEquals("mdm", t.getString("channel"));
        assertEquals(APP, t.getString("app_id"));
        assertEquals("the version that brought it stays", 3, t.getJSONObject("policy").getLong("version"));
        assertEquals(SHA, t.getJSONObject("installer").getString("sha256"));
        assertEquals("/data/app/a/base.apk", t.getJSONArray("programs").getJSONObject(0).getString("path"));
        assertFalse(t.has("origin"));
        assertEquals("a package file is read once per version", 1, reads[0]);
    }

    @Test
    public void anotherPackageIsNotThePolicys() {
        JSONObject held = Provenance.look(new JSONObject(), Collections.singletonList(app("a", 1, OWN)), OWN, PLAY, SCREENS,
                settings(3, SHA.replace('a', 'b')), p -> new Provenance.Apk("/x", SHA));
        JSONObject t = trace(held, "a");
        assertFalse(t.has("policy"));
        assertFalse(t.has("installer"));
    }
}
