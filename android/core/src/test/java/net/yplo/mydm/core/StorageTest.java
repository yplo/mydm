// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/** The storage budget and plan agree with mdm-core on schema/test-vectors/storage-plan.json. */
public class StorageTest {
    @Test
    public void agreesWithRust() throws Exception {
        Path f = Paths.get(System.getProperty("mdm.vectors", "../../schema/test-vectors"), "storage-plan.json");
        JSONArray cases = new JSONObject(new String(Files.readAllBytes(f), StandardCharsets.UTF_8)).getJSONArray("cases");
        assertTrue(cases.length() > 50);
        for (int n = 0; n < cases.length(); n++) {
            JSONObject c = cases.getJSONObject(n);
            JSONObject k = c.getJSONObject("config");
            Storage.Config cfg = new Storage.Config();
            cfg.freePercent = k.getInt("free_percent");
            cfg.fixedBytes = k.getLong("fixed_bytes");
            cfg.minFreeBytes = k.getLong("min_free_bytes");
            cfg.startPercent = k.getInt("start_percent");
            cfg.stopPercent = k.getInt("stop_percent");
            List<Storage.Item> items = new ArrayList<>();
            JSONArray is = c.getJSONArray("items");
            for (int i = 0; i < is.length(); i++) {
                JSONObject o = is.getJSONObject(i);
                items.add(new Storage.Item(o.getString("category"), o.getString("id"), o.getLong("bytes"), o.getLong("at"),
                        o.getBoolean("protected"), o.getBoolean("archived")));
            }
            long own = c.getLong("own_bytes"), free = c.getLong("free_bytes");
            Storage.Budget b = Storage.budget(cfg, own, free);
            assertEquals("limit " + n, c.getLong("limit_bytes"), b.limitBytes);
            assertEquals("start " + n, c.getLong("start_bytes"), b.startBytes);
            assertEquals("stop " + n, c.getLong("stop_bytes"), b.stopBytes);
            Storage.Plan p = Storage.plan(cfg, own, free, items, c.getBoolean("pruning"), c.getBoolean("allow_audit"));
            JSONArray want = c.getJSONArray("delete");
            List<String> wantList = new ArrayList<>();
            for (int i = 0; i < want.length(); i++) wantList.add(want.getString(i));
            assertEquals("delete " + n, wantList, p.delete);
            assertEquals("freed " + n, c.getLong("freed_bytes"), p.freedBytes);
            assertEquals("still_over " + n, c.getBoolean("still_over"), p.stillOver);
            assertEquals("pause " + n, c.getBoolean("pause_collection"), p.pauseCollection);
        }
    }

    @Test
    public void readsTheSettingLikeTheDesktopAgent() {
        Storage.Config d = Storage.Config.fromSetting(null);
        assertEquals(80, d.freePercent);
        assertEquals(2 * Storage.GIB, d.minFreeBytes);
        Storage.Config c = Storage.Config.fromSetting(new JSONObject("{\"free_percent\":0,\"fixed_mb\":500,\"min_free_mb\":99999999}"));
        assertEquals(1, c.freePercent);
        assertEquals(500 * Storage.MIB, c.fixedBytes);
        assertEquals((1L << 20) * Storage.MIB, c.minFreeBytes);
    }
}
