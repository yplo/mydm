/* SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
 * SPDX-License-Identifier: LGPL-3.0-only
 * Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
 *
 * Lab only: an installer that needs a restart, for lab-win-restart-test.py.
 *   x86_64-w64-mingw32-gcc -O1 -municode -mwindows -o lab-restart-app.exe lab-restart-app.c -ladvapi32
 *   lab-restart-app.exe NAME SECONDS done|finish|retry|flag [VERSION]
 * Waits SECONDS, then registers NAME (1.0) under Apps and features and answers
 *   done    0
 *   finish  3010: installed, a restart completes it
 *   retry   1604 and nothing installed, until the computer has started again since the first try
 *   flag    3010, and Windows asks for a restart again after every start
 *   keep    nothing but that, for SECONDS: Windows Update itself takes the flag away some seconds into a start
 */
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

#define FLAG L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired"

static void text(HKEY k, const wchar_t *name, const wchar_t *v) {
    RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)v, (DWORD)((wcslen(v) + 1) * sizeof(wchar_t)));
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 4) return 87;
    const wchar_t *name = argv[1], *kind = argv[3];
    wchar_t path[512], self[MAX_PATH];
    HKEY k;
    DWORD made;
    if (!wcscmp(kind, L"keep")) {
        for (int i = _wtoi(argv[2]) * 2; i > 0; i--, Sleep(500))
            if (!RegCreateKeyExW(HKEY_LOCAL_MACHINE, FLAG, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k);
        return 0;
    }
    if (!wcscmp(kind, L"retry")) {
        /* The volatile key is gone after a restart, the other one stays. */
        swprintf(path, 512, L"SOFTWARE\\MyDMLab\\%ls", name);
        BOOL seen = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_SUCCESS;
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
        HKEY v;
        RegCreateKeyExW(k, L"ThisStart", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &v, &made);
        if (!seen || made == REG_OPENED_EXISTING_KEY) return 1604;
    }
    Sleep((DWORD)_wtoi(argv[2]) * 1000);
    swprintf(path, 512, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\%ls", name);
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1603;
    text(k, L"DisplayName", name);
    text(k, L"DisplayVersion", argc > 4 ? argv[4] : L"1.0");
    text(k, L"Publisher", L"MyDM Lab");
    text(k, L"UninstallString", L"cmd.exe /c exit 0");
    if (!wcscmp(kind, L"flag")) {
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, FLAG, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
        GetModuleFileNameW(NULL, self, MAX_PATH);
        if (!CopyFileW(self, L"C:\\mydm-restart\\flag.exe", FALSE)) return 1603;
        _wsystem(L"schtasks /Create /F /TN MyDMLabFlag /SC ONSTART /RU SYSTEM /TR \"C:\\mydm-restart\\flag.exe x 150 keep\"");
    }
    return wcscmp(kind, L"done") ? 3010 : 0;
}
