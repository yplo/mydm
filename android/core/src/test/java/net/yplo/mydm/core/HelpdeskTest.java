// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import com.github.openjson.JSONObject;

import org.junit.Test;

public class HelpdeskTest {
    @Test
    public void readsEveryDetail() {
        Helpdesk h = Helpdesk.from(new JSONObject()
                .put("name", "IT Service Desk")
                .put("phone", "+65 6123 4567 ext. 89")
                .put("email", "help@example.com")
                .put("website", "https://help.example.com/portal")
                .put("hours", "Mon–Fri 8:00–18:00"));
        assertEquals("IT Service Desk", h.title());
        assertEquals("tel:+6561234567,89", h.telUri());
        assertEquals("mailto:help@example.com", h.mailtoUri());
        assertEquals("https://help.example.com/portal", h.website);
        assertEquals("Mon–Fri 8:00–18:00", h.hours);
    }

    @Test
    public void emptyOrAbsentIsNull() {
        assertNull(Helpdesk.from(null));
        assertNull(Helpdesk.from(new JSONObject()));
        assertNull(Helpdesk.from(new JSONObject().put("phone", "  ").put("name", "")));
    }

    @Test
    public void defaultTitleAndShortNumber() {
        Helpdesk h = Helpdesk.from(new JSONObject().put("phone", "4357"));
        assertEquals(Helpdesk.DEFAULT_NAME, h.title());
        assertEquals("tel:4357", h.telUri());
        assertNull(h.mailtoUri());
        assertNull(h.website);
    }

    @Test
    public void dropsValuesThatWouldBeUnsafeLinks() {
        Helpdesk h = Helpdesk.from(new JSONObject()
                .put("hours", "24/7")
                .put("website", "http://help.example.com")
                .put("email", "help@example.com?subject=x")
                .put("phone", "123;ext=9#"));
        assertNull(h.website);
        assertNull(h.email);
        assertNull(h.phone);
        assertNull(h.telUri());
        assertEquals("24/7", h.hours);
        assertNull(Helpdesk.from(new JSONObject().put("website", "javascript:alert(1)")));
    }

    @Test
    public void plusOnlyLeadsTheNumber() {
        assertEquals("tel:+44207946000", Helpdesk.from(new JSONObject().put("phone", "+44 (20) 7946-000")).telUri());
        assertEquals("tel:12", Helpdesk.from(new JSONObject().put("phone", "1+2")).telUri());
    }
}
