// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a feed says about one app, as plain text for people (docs/design/
//! app-lifecycle-and-internal-app-store.md, "Descriptions on devices"): its summary first, since
//! lists show only the start, then the long description. Feeds write those as HTML (F-Droid) or
//! Markdown (Chocolatey, winget); no app of MyDM's draws either, so their marks are taken out.

/// The summary and the long description as one text; `None` when both are empty.
pub fn text(summary: Option<&str>, long: Option<&str>) -> Option<String> {
    let (s, l) = (
        plain(summary.unwrap_or_default()),
        plain(long.unwrap_or_default()),
    );
    let start = s.trim_end_matches(['.', '…']);
    Some(if l.is_empty() {
        s
    } else if s.is_empty() || l.starts_with(start) {
        l
    } else {
        format!("{s}\n\n{l}")
    })
    .filter(|t| !t.is_empty())
}

/// `t` without HTML tags and the common marks of Markdown, with at most one empty line in a row.
fn plain(t: &str) -> String {
    // Twice: a picture may be the words of a link.
    let t = links(&links(&tags(t))).replace("**", "").replace('`', "");
    let mut out = String::new();
    let mut gap = false;
    for line in t.lines() {
        let line = line.trim();
        let hashes = line.len() - line.trim_start_matches('#').len();
        let line = match line.split_at(hashes) {
            (h, rest) if (1..=6).contains(&h.len()) && rest.starts_with(' ') => rest.trim(),
            _ => line,
        };
        let line = match line.strip_prefix("* ").or_else(|| line.strip_prefix("- ")) {
            Some(item) => format!("• {}", item.trim()),
            None => line.to_string(),
        };
        if line.is_empty() {
            gap = !out.is_empty();
            continue;
        }
        if !out.is_empty() {
            out.push_str(if gap { "\n\n" } else { "\n" });
        }
        gap = false;
        out.push_str(&line);
    }
    out
}

/// Without the tags F-Droid's descriptions use; `<` that starts none of them stays.
fn tags(t: &str) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.find('>').filter(|e| *e <= 1000);
        let name: String = rest[1..]
            .trim_start_matches('/')
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        let (Some(end), Some(with)) = (end, stands_for(&name, rest.starts_with("</"))) else {
            out.push('<');
            rest = &rest[1..];
            continue;
        };
        out.push_str(with);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    // `&amp;` last, so that `&amp;lt;` stays the text `&lt;`.
    for (from, to) in [
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&apos;", "'"),
        ("&nbsp;", " "),
        ("&amp;", "&"),
    ] {
        out = out.replace(from, to);
    }
    out
}

/// What takes a tag's place; `None` for what isn't a tag we know.
fn stands_for(name: &str, closing: bool) -> Option<&'static str> {
    Some(match name {
        "br" => "\n",
        "li" if !closing => "\n• ",
        "p" | "ul" | "ol" | "div" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "blockquote" => {
            "\n\n"
        }
        "li" | "b" | "strong" | "i" | "em" | "u" | "a" | "code" | "tt" | "pre" | "small"
        | "big" | "span" | "font" | "img" | "sub" | "sup" => "",
        _ => return None,
    })
}

/// `[words](address)` as its words; pictures go.
fn links(t: &str) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find('[') {
        let (before, at) = rest.split_at(i);
        let words = at
            .find("](")
            .filter(|w| !at[1..*w].contains(['[', ']', '\n']));
        let link = words.and_then(|w| {
            let end = at[w..].find(')')?;
            (!at[w..w + end].contains(char::is_whitespace)).then_some((w, w + end))
        });
        let Some((w, end)) = link else {
            out.push_str(before);
            out.push('[');
            rest = &at[1..];
            continue;
        };
        match before.strip_suffix('!') {
            Some(b) => out.push_str(b),
            None => {
                out.push_str(before);
                out.push_str(&at[1..w]);
            }
        }
        rest = &at[end + 1..];
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_goes_first_and_is_not_said_twice() {
        assert_eq!(text(None, Some("  ")), None);
        assert_eq!(text(Some("Edits text."), None).unwrap(), "Edits text.");
        assert_eq!(
            text(Some("Edits text."), Some("Fast and small.")).unwrap(),
            "Edits text.\n\nFast and small."
        );
        assert_eq!(
            text(Some("Edits text."), Some("Edits text, fast.")).unwrap(),
            "Edits text, fast."
        );
    }

    #[test]
    fn html_and_markdown_become_plain_text() {
        let html = "Play <b>any</b> file &amp; stream.<br>Needs 2 < 3 and x<y.<ul><li>Free</li><li>No ads</li></ul>See <a href=\"https://a.example/\">the site</a>.";
        assert_eq!(
            plain(html),
            "Play any file & stream.\nNeeds 2 < 3 and x<y.\n\n• Free\n• No ads\n\nSee the site."
        );
        let md = "![logo](https://a.example/l.png) [![b](https://a.example/b)](https://a.example)\n## Features\r\n\r\n\r\n* **Fast** [editor](https://a.example/e)\n- `cmd` [x] a[1] (y)\n#hash";
        assert_eq!(
            plain(md),
            "Features\n\n• Fast editor\n• cmd [x] a[1] (y)\n#hash"
        );
        // Nothing it could be cut in, or never end on.
        for odd in ["<", "<b", "[", "[é](", "![", "</é>", "&", "[a](b"] {
            assert_eq!(plain(odd), odd);
        }
        assert_eq!(plain("&amp;lt;b>"), "&lt;b>");
    }
}
