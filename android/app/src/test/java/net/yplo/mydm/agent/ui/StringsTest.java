// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Every language the agent ships has every string, with the same placeholders, and is listed for the
 * system's per-app language setting (PLAN.md, "Languages and translations"). English variants
 * (values-en-r*) are overlays: they hold only what differs from values/.
 */
public class StringsTest {
    private static final File RES = new File("src/main/res");
    private static final Pattern ARG = Pattern.compile("%(\\d+\\$)?[sd]");
    private static final Pattern DIR = Pattern.compile("values-(b\\+[a-z]{2,3}\\+[A-Z][a-z]{3}|[a-z]{2,3}(-r[A-Z]{2})?)");

    /** Strings: name -> placeholders. Plurals: name#quantity -> placeholders. */
    private static Map<String, List<String>> load(File f) throws Exception {
        Document d = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(f);
        Map<String, List<String>> out = new TreeMap<>();
        NodeList strings = d.getElementsByTagName("string");
        for (int i = 0; i < strings.getLength(); i++) {
            Element e = (Element) strings.item(i);
            if ("false".equals(e.getAttribute("translatable"))) continue;
            out.put(e.getAttribute("name"), args(e.getTextContent()));
        }
        NodeList plurals = d.getElementsByTagName("plurals");
        for (int i = 0; i < plurals.getLength(); i++) {
            Element p = (Element) plurals.item(i);
            NodeList items = p.getElementsByTagName("item");
            for (int j = 0; j < items.getLength(); j++) {
                Element it = (Element) items.item(j);
                out.put(p.getAttribute("name") + "#" + it.getAttribute("quantity"), args(it.getTextContent()));
            }
        }
        return out;
    }

    private static List<String> args(String s) {
        List<String> a = new ArrayList<>();
        Matcher m = ARG.matcher(s);
        while (m.find()) a.add(m.group().replaceAll("\\d+\\$", ""));
        return a;
    }

    /** Resource folder -> BCP 47 tag as Lang and locales_config name it. */
    private static String tag(String qualifier) {
        if (qualifier.startsWith("b+")) return qualifier.substring(2).replace('+', '-');
        String t = qualifier.replace("-r", "-");
        return t.equals("in") ? "id" : t;
    }

    private static Map<String, File> languages() {
        Map<String, File> out = new TreeMap<>();
        for (File d : RES.listFiles()) {
            Matcher m = DIR.matcher(d.getName());
            if (m.matches() && new File(d, "strings.xml").exists()) out.put(tag(m.group(1)), new File(d, "strings.xml"));
        }
        return out;
    }

    /** Names of strings and plurals, without the quantity. */
    private static TreeSet<String> names(Map<String, List<String>> m) {
        TreeSet<String> out = new TreeSet<>();
        for (String k : m.keySet()) out.add(k.contains("#") ? k.substring(0, k.indexOf('#')) : k);
        return out;
    }

    @Test
    public void everyLanguageHasEveryString() throws Exception {
        Map<String, List<String>> en = load(new File(RES, "values/strings.xml"));
        assertTrue("English strings found", en.size() > 50);
        Map<String, File> langs = languages();
        assertTrue("at least eight translations", langs.size() >= 8);
        for (Map.Entry<String, File> l : langs.entrySet()) {
            String lang = l.getKey();
            boolean overlay = lang.startsWith("en-");
            Map<String, List<String>> tr = load(l.getValue());
            if (overlay) {
                assertTrue(lang + ": only strings English has", names(en).containsAll(names(tr)));
            } else {
                assertEquals(lang + ": same strings as English", names(en), names(tr));
            }
            for (Map.Entry<String, List<String>> e : tr.entrySet()) {
                String k = e.getKey();
                // Plural forms: compare with English "other"; languages with one form only have "other".
                List<String> want = k.contains("#") ? en.get(k.substring(0, k.indexOf('#')) + "#other") : en.get(k);
                assertEquals(lang + ": placeholders of " + k, want, e.getValue());
            }
            for (String k : en.keySet()) {
                if (!overlay && k.endsWith("#other")) assertTrue(lang + ": " + k, tr.containsKey(k));
            }
        }
    }

    /**
     * Every setting type that can reach an Android device (its schema's x-platforms lists android, or
     * none) has a label on the status screen, so it never shows the raw type.
     */
    @Test
    public void everyAndroidSettingTypeHasALabel() throws Exception {
        String labels = new String(java.nio.file.Files.readAllBytes(
                new File("src/main/java/net/yplo/mydm/agent/ui/Labels.java").toPath()), "UTF-8");
        Pattern platforms = Pattern.compile("\"x-platforms\"\\s*:\\s*\\[([^\\]]*)\\]");
        File[] schemas = new File("../../schema/settings").listFiles((d, n) -> n.endsWith(".schema.json"));
        assertTrue("schemas found", schemas != null && schemas.length > 20);
        List<String> missing = new ArrayList<>();
        for (File f : schemas) {
            String text = new String(java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
            Matcher m = platforms.matcher(text);
            if (m.find() && !m.group(1).contains("\"android\"")) continue;
            String base = f.getName().substring(0, f.getName().indexOf('@'));
            if (!labels.contains("case \"" + base + "\":")) missing.add(base);
        }
        assertEquals("setting types without a label in Labels.settingTitle", new ArrayList<String>(), missing);
    }

    @Test
    public void languagesAreListedForTheSystem() throws Exception {
        Document d = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new File(RES, "xml/locales_config.xml"));
        NodeList l = d.getElementsByTagName("locale");
        TreeSet<String> listed = new TreeSet<>();
        for (int i = 0; i < l.getLength(); i++) listed.add(((Element) l.item(i)).getAttribute("android:name"));
        TreeSet<String> shipped = new TreeSet<>(languages().keySet());
        shipped.add("en");
        assertEquals("res/xml/locales_config.xml", shipped, listed);
        assertEquals("Lang.SUPPORTED", shipped, new TreeSet<>(Arrays.asList(Lang.SUPPORTED)));
    }
}
