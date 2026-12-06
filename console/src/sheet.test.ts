// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { writeFileSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { columnName, crc32, fileStem, sheetNames, toCsv, toXlsx, xmlText, zipStored } from "./sheet";

/** Reads a stored zip back: name -> text. */
function unzip(z: Uint8Array): Map<string, string> {
  const dv = new DataView(z.buffer, z.byteOffset, z.byteLength);
  const out = new Map<string, string>();
  let at = 0;
  while (dv.getUint32(at, true) === 0x04034b50) {
    const method = dv.getUint16(at + 8, true);
    const crc = dv.getUint32(at + 14, true);
    const size = dv.getUint32(at + 18, true);
    const nameLen = dv.getUint16(at + 26, true);
    const extra = dv.getUint16(at + 28, true);
    const name = new TextDecoder().decode(z.subarray(at + 30, at + 30 + nameLen));
    const start = at + 30 + nameLen + extra;
    const raw = z.subarray(start, start + size);
    const data = method === 0 ? raw : inflateRawSync(raw);
    expect(crc32(data)).toBe(crc);
    out.set(name, new TextDecoder().decode(data));
    at = start + size;
  }
  // End of central directory: entry count matches.
  const eocd = z.length - 22;
  expect(dv.getUint32(eocd, true)).toBe(0x06054b50);
  expect(dv.getUint16(eocd + 10, true)).toBe(out.size);
  return out;
}

describe("CSV", () => {
  it("quotes, keeps a BOM and CRLF, and defuses formulas", () => {
    const csv = toCsv({ name: "x", header: ["A", "B"], rows: [["a,b", 'say "hi"'], ["=1+1", -3], ["-5", "line\nbreak"], [null, true]] });
    expect(csv).toBe('﻿A,B\r\n"a,b","say ""hi"""\r\n\'=1+1,-3\r\n-5,"line\nbreak"\r\n,true\r\n');
  });
});

describe("XLSX", () => {
  it("computes CRC-32", () => {
    expect(crc32(new TextEncoder().encode("123456789"))).toBe(0xcbf43926);
  });

  it("writes a readable zip", () => {
    const files = unzip(zipStored([{ name: "a.txt", data: new TextEncoder().encode("hello") }, { name: "dir/b.txt", data: new Uint8Array() }]));
    expect([...files]).toEqual([
      ["a.txt", "hello"],
      ["dir/b.txt", ""],
    ]);
  });

  it("writes a workbook with escaped inline strings, numbers and a frozen header", () => {
    const files = unzip(
      toXlsx([
        { name: "Settings", header: ["Setting", "Value"], rows: [["<b>&\u0001", 14], ["密码", "=cmd"]] },
        { name: "Settings", header: ["A"], rows: [] },
      ]),
    );
    expect([...files.keys()]).toEqual(["[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/styles.xml", "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"]);
    const s1 = files.get("xl/worksheets/sheet1.xml")!;
    expect(s1).toContain('<c r="A2" s="2" t="inlineStr"><is><t xml:space="preserve">&lt;b&gt;&amp;</t></is></c>');
    expect(s1).toContain('<c r="B2" s="2"><v>14</v></c>');
    expect(s1).toContain("密码");
    expect(s1).toContain('state="frozen"');
    expect(s1).toContain('<autoFilter ref="A1:B3"/>');
    // A string starting with "=" stays text, never a formula.
    expect(s1).not.toContain("<f>");
    expect(files.get("xl/workbook.xml")).toContain('<sheet name="Settings 2" sheetId="2" r:id="rId2"/>');
  });

  // Set XLSX_OUT=<file> to write a sample workbook and open it in Excel or LibreOffice.
  it.runIf(!!process.env.XLSX_OUT)("writes a sample workbook to XLSX_OUT", () => {
    writeFileSync(process.env.XLSX_OUT!, toXlsx([{ name: "Settings", header: ["Setting", "Value", "Note"], rows: [["Password", 14, "a\nb"],["密码", true, "=1+1"]] }]));
  });

  it("names columns and sheets the way Excel accepts", () => {
    expect([0, 25, 26, 51, 52, 701, 702].map(columnName)).toEqual(["A", "Z", "AA", "AZ", "BA", "ZZ", "AAA"]);
    expect(sheetNames(["a/b:c", "x".repeat(40), "x".repeat(40), ""])).toEqual(["a b c", "x".repeat(31), `${"x".repeat(29)} 2`, "Sheet"]);
    expect(xmlText('a"b')).toBe("a&quot;b");
  });

  it("makes safe file names", () => {
    expect(fileStem("CIS L1 / Windows: v3")).toBe("CIS-L1-Windows-v3");
    expect(fileStem("密码策略 v2")).toBe("密码策略-v2");
    expect(fileStem("///")).toBe("export");
  });
});
