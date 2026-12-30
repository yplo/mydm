// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: a silent installer that takes its time, for lab-win-install-steps-test.py.
//   lab-slow-installer.exe NAME SECONDS   waits, then registers NAME 1.0 under Apps and features
using Microsoft.Win32;
using System.Threading;

static class Program {
    static int Main(string[] a) {
        if (a.Length < 2) return 87;
        Thread.Sleep(int.Parse(a[1]) * 1000);
        using (var k = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + a[0])) {
            k.SetValue("DisplayName", a[0]);
            k.SetValue("DisplayVersion", "1.0");
            k.SetValue("Publisher", "MyDM Lab");
            k.SetValue("UninstallString", "cmd.exe /c exit 0");
        }
        return 0;
    }
}
