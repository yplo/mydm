// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.AppChoices.Step;

import org.junit.Test;

public class AppChoicesTest {
    /** An app the policy names in version 5. */
    private static JSONObject app(String type, String more) {
        return new JSONObject("{\"installType\":\"" + type + "\",\"mdm\":{\"versionCode\":5" + more + "}}");
    }

    @Test
    public void withoutChoicesEverythingIsAsBefore() {
        JSONObject required = app("FORCE_INSTALLED", ""), offered = app("AVAILABLE", "");
        assertEquals(Step.UPDATE, AppChoices.step(required, 4));
        assertEquals(Step.RIGHT, AppChoices.step(required, 5));
        assertEquals(Step.KEEP, AppChoices.step(required, 6));
        assertEquals(Step.PEOPLE_UPDATE, AppChoices.step(offered, 4));
        assertEquals(Step.KEEP, AppChoices.step(offered, 6));
        assertFalse(AppChoices.hiddenWhenMissing(offered));
        // A Google Play app names no version.
        assertEquals(Step.RIGHT, AppChoices.step(new JSONObject("{\"installType\":\"AVAILABLE\",\"minimumVersionCode\":9}"), 4));
    }

    @Test
    public void anOlderVersionFollowsTheChoice() {
        assertEquals(Step.PEOPLE_UPDATE, AppChoices.step(app("FORCE_INSTALLED", ",\"when_older\":\"offer\""), 4));
        assertEquals(Step.UPDATE, AppChoices.step(app("AVAILABLE", ",\"when_older\":\"update\""), 4));
        // Force now doesn't wait for anybody, and the lowest version the policy accepts only for this choice.
        assertEquals(Step.UPDATE, AppChoices.step(app("FORCE_INSTALLED", ",\"when_older\":\"offer\",\"critical\":true"), 4));
        assertEquals(Step.UPDATE, AppChoices.step(app("FORCE_INSTALLED", "").put("minimumVersionCode", 5), 4));
        assertEquals(Step.PEOPLE_UPDATE, AppChoices.step(app("FORCE_INSTALLED", ",\"when_older\":\"offer\"").put("minimumVersionCode", 5), 4));
    }

    @Test
    public void doNothingLooksAfterTheAppWhereItIs() {
        JSONObject v = app("AVAILABLE", ",\"when_missing\":\"nothing\"");
        assertTrue(AppChoices.hiddenWhenMissing(v));
        assertEquals(Step.UPDATE, AppChoices.step(v, 4));
        assertEquals(Step.PEOPLE_UPDATE, AppChoices.step(app("AVAILABLE", ",\"when_missing\":\"nothing\",\"when_older\":\"offer\""), 4));
    }

    @Test
    public void dataIsDeletedOnlyWhenSomebodyConfirmedIt() {
        assertEquals(Step.KEEP, AppChoices.step(app("FORCE_INSTALLED", ",\"when_newer\":\"restore\""), 6));
        assertEquals(Step.KEEP, AppChoices.step(app("FORCE_INSTALLED", ",\"when_newer\":\"restore\",\"downgrade_deletes_data\":\"true\""), 6));
        JSONObject yes = app("FORCE_INSTALLED", ",\"when_newer\":\"restore\",\"downgrade_deletes_data\":true");
        assertEquals(Step.GO_BACK, AppChoices.step(yes, 6));
        assertEquals(Step.RIGHT, AppChoices.step(yes, 5));
        // The policy accepts nothing older than 6: going back to 5 can't be meant.
        assertEquals(Step.KEEP, AppChoices.step(yes.put("minimumVersionCode", 6), 6));
    }

    @Test
    public void installAllUpdatesTakesOnlyPolicyAppsWhoseUpdateWaits() {
        JSONObject offer = app("FORCE_INSTALLED", ",\"when_older\":\"offer\"");
        assertTrue(AppChoices.policyUpdate(offer, 4, true));
        // Not installed, the right version, or a newer one: nothing waits.
        assertFalse(AppChoices.policyUpdate(offer, -1, true));
        assertFalse(AppChoices.policyUpdate(offer, 5, true));
        assertFalse(AppChoices.policyUpdate(offer, 6, true));
        // Updated by itself, or forced now.
        assertFalse(AppChoices.policyUpdate(app("FORCE_INSTALLED", ""), 4, true));
        assertFalse(AppChoices.policyUpdate(app("FORCE_INSTALLED", ",\"when_older\":\"offer\",\"critical\":true"), 4, true));
        // An optional app people chose keeps its own Update button.
        assertFalse(AppChoices.policyUpdate(app("AVAILABLE", ""), 4, false));
    }
}
