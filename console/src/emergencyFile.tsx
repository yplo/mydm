// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The emergency account's password as a file to keep, and reading it back on the sign-in page or when
// the account is made again. Plain text, like the printed sheet: people can open it and type from it.
// It is written and read in the browser only; the server gets the password, never the file.

import { useRef } from "react";
import { FileKey2 } from "lucide-react";
import { fmtDateTime, t } from "./i18n";

// The two lines a program reads. Never translated or renamed: files are kept for years.
const PASSWORD = "MyDM-Emergency-Password:"; // i18n-ignore
const ADDRESS = "MyDM-Address:"; // i18n-ignore
/** Far more than the file needs, so that a wrong pick isn't read whole. */
const MAX_SIZE = 16 * 1024;

export interface EmergencyFile {
  password: string;
  address?: string;
}

/** The file's name, with the server's so that files of several servers stay apart. */
export const emergencyFileName = (address: string): string => `mydm-emergency-${new URL(address).hostname.replace(/[^A-Za-z0-9.-]/g, "-")}.txt`;

/** The file's text; `address` is the console's. */
export function emergencyFileText(s: { username: string; password: string }, address: string, made: Date = new Date()): string {
  return [
    t("MyDM emergency password"),
    "",
    t("Keep this file as safe as a key: whoever has it can sign in as Owner. Don't leave it in Downloads or in a mailbox."),
    t("On the sign-in page press \"Use the emergency password\", then \"Read from a file\", or type the password."),
    "",
    `${ADDRESS} ${address}`,
    `${PASSWORD} ${s.password}`,
    "",
    `${t("Username")}: ${s.username}`,
    `${t("Made")}: ${fmtDateTime(made.toISOString())}`,
    "",
  ].join("\r\n");
}

/** The password in such a file, or null when it isn't one. */
export function readEmergencyFile(text: string): EmergencyFile | null {
  const line = (name: string) =>
    text
      .replace(/^\uFEFF/, "")
      .split(/\r\n|\r|\n/)
      .find((l) => l.trimStart().startsWith(name))
      ?.trimStart()
      .slice(name.length)
      .trim();
  const password = line(PASSWORD);
  return password ? { password, address: line(ADDRESS) || undefined } : null;
}

/** Picks such a file; `onRead` gets what is in it, `onProblem` why it can't be used. */
export function EmergencyFileButton({ onRead, onProblem }: { onRead: (f: EmergencyFile) => void; onProblem: (why: string) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const pick = async (f?: File) => {
    if (!f) return;
    const read = f.size <= MAX_SIZE ? readEmergencyFile(await f.text().catch(() => "")) : null;
    if (read) onRead(read);
    else onProblem(t("This isn't a file with an emergency password. Pick the one you downloaded when the account was made."));
  };
  return (
    <>
      <input
        ref={input}
        type="file"
        hidden
        accept=".txt,text/plain"
        aria-label={t("Read from a file")}
        onChange={(e) => {
          void pick(e.target.files?.[0]);
          e.target.value = ""; // so that the same file can be picked again
        }}
      />
      <button type="button" onClick={() => input.current?.click()}>
        <FileKey2 aria-hidden="true" />
        {t("Read from a file")}
      </button>
    </>
  );
}
