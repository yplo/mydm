// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: the program that needs administrator rights. Writes what its token may do.
using System; using System.Diagnostics; using System.IO; using System.Security.Principal; using Microsoft.Win32;
static class Target {
  static string Try(Action a) { try { a(); return "yes"; } catch (Exception e) { return "no (" + e.GetType().Name + ")"; } }
  [STAThread] static void Main(string[] args) {
    string tag = args.Length > 0 ? args[0] : "none";
    var id = WindowsIdentity.GetCurrent();
    var w = new StringWriter();
    w.WriteLine("user=" + id.Name);
    w.WriteLine("admin=" + new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator));
    w.WriteLine("session=" + Process.GetCurrentProcess().SessionId);
    w.WriteLine("profile=" + Environment.GetEnvironmentVariable("USERPROFILE"));
    w.WriteLine("write_windows=" + Try(() => { File.WriteAllText(@"C:\Windows\elev-spike.txt", "x"); File.Delete(@"C:\Windows\elev-spike.txt"); }));
    w.WriteLine("hkcu_is_users=" + Try(() => { if (Registry.CurrentUser.OpenSubKey("ElevSpikeMark") == null) throw new Exception(); }));
    w.WriteLine("desktop=" + Try(() => { using (var f = new System.Windows.Forms.Form()) { f.Show(); f.Close(); } }));
    w.WriteLine("child=" + Try(() => {
      var p = Process.Start(new ProcessStartInfo("whoami.exe", "/groups /priv") { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true });
      string o = p.StandardOutput.ReadToEnd(); p.WaitForExit(); w.WriteLine(o); }));
    File.WriteAllText(@"C:\ElevSpike\out\target-" + tag + ".txt", w.ToString());
  }
}
