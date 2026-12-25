// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.PolicyMerge;

import org.junit.Test;

import java.util.Collections;
import java.util.List;

/** The store's launcher icon follows {@code mdm.agent_ui@1 show_app_store}. */
public class StoreLauncherTest {
    private static List<PolicyMerge.Merged> policy(String type, String value) {
        PolicyMerge.Setting s = PolicyMerge.Setting.fromJson(new JSONObject(
                "{\"id\":\"ui\",\"type\":\"" + type + "\",\"value\":" + value + "}"));
        return Collections.singletonList(new PolicyMerge.Merged(s, "policy", 1, 0));
    }

    @Test
    public void shownUnlessThePolicyTurnsTheStoreOff() {
        assertTrue(StoreLauncher.wanted(Collections.emptyList()));
        assertTrue(StoreLauncher.wanted(policy("mdm.agent_ui@1", "{}")));
        assertTrue(StoreLauncher.wanted(policy("mdm.agent_ui@1", "{\"show_app_store\":true}")));
        assertFalse(StoreLauncher.wanted(policy("mdm.agent_ui@1", "{\"show_app_store\":false}")));
        // A major this agent doesn't know changes nothing.
        assertTrue(StoreLauncher.wanted(policy("mdm.agent_ui@2", "{\"show_app_store\":false}")));
    }
}
