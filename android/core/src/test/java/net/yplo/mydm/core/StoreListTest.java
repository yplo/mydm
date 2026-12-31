// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;

import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

public class StoreListTest {
    private static StoreList.Item app(String name, String cat, boolean installed, boolean update) {
        return new StoreList.Item(name.toLowerCase(), name, cat, installed, update, null, "pub " + name);
    }

    @Test
    public void requiredAppsAreNeverAvailableToInstall() {
        List<StoreList.Item> apps = new ArrayList<>();
        apps.add(app("Offered", null, false, false));
        apps.add(app("Waiting", null, false, false).required(true));
        apps.add(app("There", null, true, false).required(true));
        StoreList.Page p = StoreList.page(apps, "", null, StoreList.Filter.AVAILABLE, 0, 50);
        assertEquals(3, p.all);
        assertEquals(1, p.installed);
        assertEquals(1, p.available);
        assertEquals(1, p.total);
        assertEquals("Offered", p.items.get(0).name);
    }

    @Test
    public void aLetterOrTwoWaitsLongerWhenTheServerSearches() {
        assertEquals(1000, StoreList.typingPause("z", true));
        assertEquals(1000, StoreList.typingPause(" zi ", true));
        assertEquals(250, StoreList.typingPause("zi", false));
        assertEquals(250, StoreList.typingPause("zip", true));
        assertEquals(250, StoreList.typingPause("", true));
        assertEquals(250, StoreList.typingPause("\u5fae\u4fe1", true));
    }

    @Test
    public void appsWithoutACategoryHaveAnEntryOfTheirOwn() {
        List<StoreList.Item> apps = new ArrayList<>();
        apps.add(app("VLC", "Media", true, false));
        apps.add(app("Notes", "No category", false, false));
        apps.add(app("Firefox", null, false, false));
        apps.add(app("7-Zip", " ", false, false));
        StoreList.Page p = StoreList.page(apps, "", null, StoreList.Filter.ALL, 0, 50);
        assertEquals(2, p.uncategorized);
        assertEquals(p.all, p.uncategorized + p.categories.size());
        p = StoreList.page(apps, "", StoreList.NO_CATEGORY, StoreList.Filter.ALL, 0, 50);
        assertEquals(2, p.total);
        assertEquals("7-Zip", p.items.get(0).name);
        p = StoreList.page(apps, "vlc", StoreList.NO_CATEGORY, StoreList.Filter.ALL, 0, 50);
        assertEquals(0, p.total);
        assertEquals(0, p.uncategorized);
        assertEquals(false, StoreList.gone(p, StoreList.NO_CATEGORY));
        p = StoreList.page(apps, "zip", "media", StoreList.Filter.ALL, 0, 50);
        assertEquals(false, StoreList.gone(p, "media"));
        assertEquals(true, StoreList.gone(p, "Games"));
        // Nothing to tell apart: every app has a category, or none has.
        p = StoreList.page(apps.subList(0, 2), "", null, StoreList.Filter.ALL, 0, 50);
        assertEquals(-1, p.uncategorized);
        p = StoreList.page(apps.subList(2, 4), "", StoreList.NO_CATEGORY, StoreList.Filter.ALL, 0, 50);
        assertEquals(true, StoreList.gone(p, StoreList.NO_CATEGORY));
    }

    @Test
    public void pagesFiltersAndCategories() {
        List<StoreList.Item> apps = new ArrayList<>();
        apps.add(app("VLC", "Media", true, false));
        apps.add(app("7-Zip", "Utilities", false, false));
        apps.add(app("NanaZip", "utilities", true, true));
        apps.add(app("Firefox", null, false, false));
        for (int i = 0; i < 3000; i++) apps.add(app(String.format("Tool %04d", i), "Tools", false, false));

        StoreList.Page p = StoreList.page(apps, "", null, StoreList.Filter.ALL, 0, 50);
        assertEquals(3004, p.total);
        assertEquals(50, p.items.size());
        assertEquals("7-Zip", p.items.get(0).name);
        assertEquals(2, p.installed);
        assertEquals(1, p.updates);
        assertEquals(3, p.categories.size());
        assertEquals(Integer.valueOf(2), p.categories.get("Utilities"));

        p = StoreList.page(apps, "zip", null, StoreList.Filter.ALL, 0, 50);
        assertEquals(2, p.total);
        p = StoreList.page(apps, "zip", "UTILITIES", StoreList.Filter.UPDATES, 0, 50);
        assertEquals(1, p.total);
        assertEquals("NanaZip", p.items.get(0).name);
        p = StoreList.page(apps, "", null, StoreList.Filter.AVAILABLE, 2990, 50);
        assertEquals(3002, p.total);
        assertEquals(12, p.items.size());
        p = StoreList.page(apps, "pub vlc", null, StoreList.Filter.INSTALLED, 0, 50);
        assertEquals(1, p.total);
    }

    @Test
    public void installAllUpdatesCountsOnlyPolicyAppsWaitingForThePerson() {
        List<StoreList.Item> apps = new ArrayList<>();
        // The policy installs it and leaves the update to people: counted.
        apps.add(app("Zeta", null, true, true).policyUpdate(true));
        apps.add(app("Alpha", "Tools", true, true).policyUpdate(true));
        // Optional app with an update: it keeps its own button.
        apps.add(app("Optional", null, true, true));
        // Being installed now.
        StoreList.Item busy = app("Busy", null, true, true).policyUpdate(true);
        busy.busy = true;
        apps.add(busy);
        // Installed by the organization by itself, no update waiting.
        apps.add(app("Managed", null, true, false).required(true));
        // Marked, but the organization installs it (force now): never counted.
        apps.add(app("Forced", null, true, true).required(true).policyUpdate(true));
        StoreList.Page p = StoreList.page(apps, "", null, StoreList.Filter.ALL, 0, 50);
        assertEquals(2, p.policyUpdates);
        // Over the whole list, not the search, the category or the page.
        p = StoreList.page(apps, "optional", "Tools", StoreList.Filter.INSTALLED, 0, 1);
        assertEquals(2, p.policyUpdates);
        List<StoreList.Item> asked = StoreList.policyUpdates(apps);
        assertEquals(2, asked.size());
        assertEquals("Alpha", asked.get(0).name);
        assertEquals("Zeta", asked.get(1).name);
        // A second press while they install asks for nothing.
        for (StoreList.Item it : asked) it.busy = true;
        assertEquals(0, StoreList.policyUpdates(apps).size());
        assertEquals(0, StoreList.page(apps, "", null, StoreList.Filter.UPDATES, 0, 50).policyUpdates);
        // No such app: no button.
        assertEquals(0, StoreList.page(new ArrayList<>(), "", null, StoreList.Filter.ALL, 0, 50).policyUpdates);
    }
}
