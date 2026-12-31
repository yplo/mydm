// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: stands in for the small launcher a redirect starts instead of the program.
using System; using System.IO; using System.Security.Principal;
static class Launch { static void Main(string[] args) {
  bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
  File.AppendAllText(@"C:\ElevSpike\out\launch.txt", "admin=" + admin + " args=" + string.Join(" | ", args) + "\r\n");
} }
