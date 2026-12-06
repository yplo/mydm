// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A small PDF writer for text reports (docs/design/compliance-configuration.md, "Signed
//! evidence reports"): A4 pages of left-aligned text lines in the standard Helvetica fonts,
//! with page numbers. No fonts are embedded and no PDF library is needed: text is written in
//! WinAnsiEncoding, so Latin-1 characters print as themselves and anything else as `?` (the
//! CSV beside the PDF keeps the exact values). Output is deterministic: the same lines give
//! the same bytes, so a signed hash of the PDF can be recomputed.

/// Page size (A4, points) and margins.
const WIDTH: f32 = 595.0;
const HEIGHT: f32 = 842.0;
const MARGIN: f32 = 42.0;
/// Room kept free at the bottom for the page number.
const FOOTER: f32 = 28.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Font {
    Regular,
    Bold,
}

impl Font {
    fn name(self) -> &'static str {
        match self {
            Font::Regular => "F1",
            Font::Bold => "F2",
        }
    }
}

/// A column of a table row: where it starts (points from the left margin), how many
/// characters it may take before it is cut with `…`, and its text.
pub struct Cell<'a> {
    pub x: f32,
    pub width: usize,
    pub text: &'a str,
}

/// A table header cell kept for the next pages: x, width, text.
type OwnedCell = (f32, usize, String);

pub struct Doc {
    title: String,
    pages: Vec<String>,
    cur: String,
    y: f32,
    /// Lines repeated at the top of every page after the first (a table header).
    header: Option<(Font, f32, Vec<OwnedCell>)>,
}

impl Doc {
    pub fn new(title: &str) -> Doc {
        Doc {
            title: title.to_string(),
            pages: Vec::new(),
            cur: String::new(),
            y: HEIGHT - MARGIN,
            header: None,
        }
    }

    /// Room left on the page, in points.
    fn room(&self) -> f32 {
        self.y - (MARGIN + FOOTER)
    }

    fn new_page(&mut self) {
        let done = std::mem::take(&mut self.cur);
        self.pages.push(done);
        self.y = HEIGHT - MARGIN;
        if let Some((font, size, cells)) = self.header.clone() {
            let cells: Vec<Cell> = cells
                .iter()
                .map(|(x, w, t)| Cell {
                    x: *x,
                    width: *w,
                    text: t,
                })
                .collect();
            self.put_row(font, size, &cells);
        }
    }

    fn put_row(&mut self, font: Font, size: f32, cells: &[Cell]) {
        self.y -= size * 1.35;
        for c in cells {
            let text = fit(c.text, c.width);
            if text.is_empty() {
                continue;
            }
            self.cur.push_str(&format!(
                "BT /{} {} Tf {:.1} {:.1} Td ({}) Tj ET\n",
                font.name(),
                fmt(size),
                MARGIN + c.x,
                self.y,
                escape(&text)
            ));
        }
    }

    /// One line of text at the left margin, wrapped at `width` characters.
    pub fn text(&mut self, font: Font, size: f32, text: &str) {
        let width = ((WIDTH - 2.0 * MARGIN) / (size * 0.5)) as usize;
        for line in wrap(text, width) {
            self.row(
                font,
                size,
                &[Cell {
                    x: 0.0,
                    width,
                    text: &line,
                }],
            );
        }
    }

    /// One table row; starts a new page (repeating the table header) when it doesn't fit.
    pub fn row(&mut self, font: Font, size: f32, cells: &[Cell]) {
        if self.room() < size * 1.35 {
            self.new_page();
        }
        self.put_row(font, size, cells);
    }

    /// Empty space of `points`.
    pub fn gap(&mut self, points: f32) {
        if self.room() < points {
            self.new_page();
        } else {
            self.y -= points;
        }
    }

    /// Starts a page break unless at least `points` are left (keeps a heading with its table).
    pub fn keep(&mut self, points: f32) {
        if self.room() < points {
            self.new_page();
        }
    }

    /// A table header: written now and again at the top of each following page, until
    /// `end_table`.
    pub fn table_header(&mut self, size: f32, cells: &[Cell]) {
        self.row(Font::Bold, size, cells);
        self.header = Some((
            Font::Bold,
            size,
            cells
                .iter()
                .map(|c| (c.x, c.width, c.text.to_string()))
                .collect(),
        ));
    }

    pub fn end_table(&mut self) {
        self.header = None;
    }

    /// The finished PDF file.
    pub fn finish(mut self) -> Vec<u8> {
        if !self.cur.is_empty() || self.pages.is_empty() {
            let done = std::mem::take(&mut self.cur);
            self.pages.push(done);
        }
        let n = self.pages.len();
        let mut objects: Vec<String> = Vec::new();
        // 1 catalog, 2 page tree, 3 and 4 fonts, 5 info, then a page and its content each.
        objects.push("<< /Type /Catalog /Pages 2 0 R >>".into());
        let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 6 + 2 * i)).collect();
        objects.push(format!(
            "<< /Type /Pages /Kids [{}] /Count {n} >>",
            kids.join(" ")
        ));
        objects.push(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .into(),
        );
        objects.push(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
                .into(),
        );
        objects.push(format!(
            "<< /Title ({}) /Producer (MyDM) >>",
            escape(&self.title)
        ));
        for (i, page) in self.pages.iter().enumerate() {
            let footer = format!(
                "BT /F1 8 Tf {:.1} {:.1} Td ({}) Tj ET\n",
                MARGIN,
                MARGIN - 10.0,
                escape(&format!("{} - page {} of {n}", self.title, i + 1))
            );
            let stream = format!("{page}{footer}");
            objects.push(format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                fmt(WIDTH),
                fmt(HEIGHT),
                7 + 2 * i
            ));
            objects.push(format!(
                "<< /Length {} >>\nstream\n{stream}endstream",
                stream.len()
            ));
        }
        let mut out: Vec<u8> = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for (i, o) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            // Content streams hold WinAnsi bytes written as octal escapes, so all is ASCII.
            out.extend_from_slice(o.as_bytes());
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for off in offsets {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }
}

fn fmt(v: f32) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        format!("{v:.1}")
    }
}

/// `text` cut to `width` characters, with `...` when cut.
fn fit(text: &str, width: usize) -> String {
    let text: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.chars().count() <= width {
        return text;
    }
    let keep = width.saturating_sub(3);
    let mut s: String = text.chars().take(keep).collect();
    s.push_str("...");
    s
}

/// Splits `text` into lines of at most `width` characters at spaces (long words are cut).
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split(' ') {
        let len = line.chars().count();
        if len > 0 && len + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    lines.push(line);
    lines
}

/// A PDF literal string body in WinAnsiEncoding: `\`, `(` and `)` escaped, Latin-1 above
/// ASCII as octal, anything WinAnsi can't show as `?`.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '(' | ')' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            '\u{A0}'..='\u{FF}' => out.push_str(&format!("\\{:03o}", c as u32)),
            '\u{2026}' => out.push_str("\\205"),
            '\u{2013}' => out.push_str("\\226"),
            '\u{2014}' => out.push_str("\\227"),
            '\u{2018}' => out.push_str("\\221"),
            '\u{2019}' => out.push_str("\\222"),
            '\u{201C}' => out.push_str("\\223"),
            '\u{201D}' => out.push_str("\\224"),
            '\u{20AC}' => out.push_str("\\200"),
            _ => out.push('?'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_brackets_latin1_and_the_rest() {
        assert_eq!(escape(r"a(b)c\d"), r"a\(b\)c\\d");
        assert_eq!(escape("Grüße"), r"Gr\374\337e");
        assert_eq!(escape("東京 PC"), "?? PC");
        assert_eq!(fit("abcdefghij", 6), "abc...");
        assert_eq!(fit("tab\there", 20), "tab here");
        assert_eq!(wrap("one two three", 7), vec!["one two", "three"]);
    }

    #[test]
    fn writes_a_valid_file_with_page_breaks_and_a_cross_reference_table() {
        let mut d = Doc::new("Test report");
        d.text(Font::Bold, 16.0, "Title (1)");
        d.table_header(
            9.0,
            &[
                Cell {
                    x: 0.0,
                    width: 20,
                    text: "Host",
                },
                Cell {
                    x: 200.0,
                    width: 10,
                    text: "State",
                },
            ],
        );
        for i in 0..200 {
            let host = format!("pc-{i}");
            d.row(
                Font::Regular,
                9.0,
                &[
                    Cell {
                        x: 0.0,
                        width: 20,
                        text: &host,
                    },
                    Cell {
                        x: 200.0,
                        width: 10,
                        text: "compliant",
                    },
                ],
            );
        }
        d.end_table();
        let pdf = d.finish();
        let again = {
            let mut d = Doc::new("Test report");
            d.text(Font::Bold, 16.0, "x");
            d.finish()
        };
        assert!(again.starts_with(b"%PDF-1.4"));
        // One char per byte, so offsets stay byte offsets.
        let s: String = pdf
            .iter()
            .map(|&b| if b < 0x80 { b as char } else { '?' })
            .collect();
        assert!(s.starts_with("%PDF-1.4\n"));
        assert!(s.ends_with("%%EOF\n"));
        let pages: usize = s.matches("/Type /Page ").count();
        assert!(pages >= 3, "{pages} pages");
        assert!(s.contains(&format!("/Count {pages}")));
        assert!(s.contains(&format!("Test report - page {pages} of {pages}")));
        // The header repeats on every page.
        assert_eq!(s.matches("(Host) Tj").count(), pages);
        assert!(s.contains(r"(Title \(1\)) Tj"));
        // Every offset in the cross-reference table points at its object.
        let xref_at: usize = s
            .rsplit("startxref\n")
            .next()
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(s[xref_at..].starts_with("xref\n"));
        for (i, line) in s[xref_at..].lines().skip(3).enumerate() {
            if line.starts_with("trailer") {
                break;
            }
            let off: usize = line[..10].parse().unwrap();
            assert!(
                s[off..].starts_with(&format!("{} 0 obj", i + 1)),
                "object {}",
                i + 1
            );
        }
        // Same input, same bytes.
        let mut d = Doc::new("Test report");
        d.text(Font::Bold, 16.0, "x");
        assert_eq!(d.finish(), again);
    }
}
