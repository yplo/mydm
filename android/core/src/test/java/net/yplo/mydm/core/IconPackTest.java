// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class IconPackTest {
    private static byte[] pack(String index, byte[] data) {
        byte[] i = index.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[IconPack.MAGIC.length + 4 + i.length + data.length];
        System.arraycopy(IconPack.MAGIC, 0, out, 0, IconPack.MAGIC.length);
        int n = IconPack.MAGIC.length;
        out[n] = (byte) i.length;
        out[n + 1] = (byte) (i.length >> 8);
        System.arraycopy(i, 0, out, n + 4, i.length);
        System.arraycopy(data, 0, out, n + 4 + i.length, data.length);
        return out;
    }

    @Test
    public void readsPicturesAndRefusesTheRest() {
        byte[] png = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'A'};
        byte[] svg = "<svg/>".getBytes(StandardCharsets.US_ASCII);
        byte[] data = new byte[png.length + svg.length];
        System.arraycopy(png, 0, data, 0, png.length);
        System.arraycopy(svg, 0, data, png.length, svg.length);
        IconPack p = IconPack.parse(pack(
                "{\"format\":1,\"set\":\"ours\",\"icons\":{\"store\":[0," + png.length + "],\"bad\":["
                        + png.length + "," + svg.length + "],\"far\":[1000,4]}}", data));
        assertNotNull(p);
        assertEquals("ours", p.set);
        assertArrayEquals(png, p.get("store"));
        assertNull("not a picture", p.get("bad"));
        assertNull("past the end", p.get("far"));
        assertNull(p.get("games"));
        assertNull(IconPack.parse(pack("{\"format\":2,\"icons\":{}}", new byte[0])));
        assertNull(IconPack.parse("nope".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    public void readsTheBuiltInPackages() throws Exception {
        File dir = new File(System.getProperty("mdm.iconPacks", "../../ui/assets/icon-packs"));
        for (String set : StoreIcons.SETS) {
            IconPack p = IconPack.parse(Files.readAllBytes(new File(dir, set + ".mdmicons").toPath()));
            assertNotNull(set, p);
            assertEquals(set, p.set);
            for (String kind : StoreIcons.KINDS) assertNotNull(set + " " + kind, p.get(kind));
            for (String kind : StoreIcons.EXACT.keySet()) assertNotNull(set + " " + kind, p.get(kind));
        }
    }
}
