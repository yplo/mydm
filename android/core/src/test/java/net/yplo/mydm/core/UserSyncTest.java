// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import com.github.openjson.JSONObject;

import org.junit.Test;

/** user_sync@1 on Android agrees with mdm-core on schema/test-vectors/user-sync.json. */
public class UserSyncTest {
    private static final JSONObject V;

    static {
        try {
            V = VectorsTest.load("user-sync.json");
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static String tenant() {
        return V.getString("tenant_id");
    }

    private static String user() {
        return V.getString("user_id");
    }

    private static void check(UserSync.Unlocked u) throws Exception {
        JSONObject item = V.getJSONObject("item");
        String id = u.itemId(item.getString("provider"), item.getString("key"));
        assertEquals(V.getString("item_id"), id);
        assertEquals(V.getString("aad_item"), UserSync.itemAad(tenant(), user(), u.vaultId, id, V.getLong("version"), u.current));
        JSONObject opened = u.openItem(id, V.getLong("version"), V.getString("sealed"));
        assertEquals(Jcs.canonicalString(item), Jcs.canonicalString(opened));
        // Same item under another version or for another item ID: refused.
        try {
            u.openItem(id, 2, V.getString("sealed"));
            fail("opened under the wrong version");
        } catch (UserSync.SyncException expected) {
            // ok
        }
        // What Java seals, Java (and so Rust, same AAD and layout) opens.
        String sealed = u.sealItem(id, 5, item);
        assertEquals(Jcs.canonicalString(item), Jcs.canonicalString(u.openItem(id, 5, sealed)));
    }

    @Test
    public void passwordOpensTheVault() throws Exception {
        check(UserSync.unlockPassword(tenant(), user(), V.getJSONObject("header"), V.getString("password")));
    }

    @Test
    public void recoveryCodeOpensTheVault() throws Exception {
        String code = V.getString("recovery_code");
        check(UserSync.unlockRecovery(tenant(), user(), V.getJSONObject("header"), code));
        // As typed: lower case, no dashes, O read from 0.
        String typed = code.toLowerCase().replace("-", " ").replace('o', '0');
        check(UserSync.unlockRecovery(tenant(), user(), V.getJSONObject("header"), typed));
    }

    @Test
    public void wrongPasswordOrOwnerIsRefused() throws Exception {
        try {
            UserSync.unlockPassword(tenant(), user(), V.getJSONObject("header"), "correct horse battery stapler");
            fail("wrong password accepted");
        } catch (UserSync.SyncException expected) {
            // ok
        }
        try {
            UserSync.unlockPassword(tenant(), "019ac000-0000-7000-8000-0000000000ab", V.getJSONObject("header"), V.getString("password"));
            fail("another user's vault accepted");
        } catch (UserSync.SyncException expected) {
            // ok
        }
    }

    @Test
    public void weakParametersAreRefused() throws Exception {
        JSONObject h = new JSONObject(V.getJSONObject("header").toString());
        h.getJSONObject("kdf").put("m_kib", 1024);
        try {
            UserSync.unlockPassword(tenant(), user(), h, V.getString("password"));
            fail("weak parameters accepted");
        } catch (UserSync.SyncException expected) {
            // ok
        }
    }

    @Test
    public void recoveryCodesParse() {
        assertNotNull(UserSync.parseRecovery(V.getString("recovery_code")));
        assertNull(UserSync.parseRecovery("K7PM-DVXN"));
        assertNull(UserSync.parseRecovery(V.getString("recovery_code") + "A"));
        assertNull(UserSync.parseRecovery("K7PM-DVXN-EW7Y-O3LB-K2ZY-YO6Y-Q!"));
    }
}
