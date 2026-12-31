// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only, run as SYSTEM: starts a program in the console session as the person signed in there,
// with administrator rights added to that one token and no change to any group.
//   starter <program> <tag> [debug] [nochild] [less]
using System; using System.Collections.Generic; using System.ComponentModel; using System.IO; using System.Runtime.InteropServices; using System.Security.Principal; using System.Text;
static class Starter {
  [StructLayout(LayoutKind.Sequential)] struct LSTR { public ushort Len, Max; public IntPtr Buf; }
  [StructLayout(LayoutKind.Sequential)] struct S4U { public int Type; public uint Flags; public LSTR Upn, Domain; }
  [StructLayout(LayoutKind.Sequential)] struct SI { public int cb; public IntPtr r; public IntPtr Desktop; public IntPtr Title; public int x, y, xs, ys, xc, yc, fa, fl; public short sw, r2; public IntPtr r3, i, o, e; public IntPtr Attr; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr hp, ht; public int pid, tid; }
  [DllImport("secur32.dll")] static extern int LsaRegisterLogonProcess(ref LSTR n, out IntPtr h, out uint m);
  [DllImport("secur32.dll")] static extern int LsaLookupAuthenticationPackage(IntPtr h, ref LSTR n, out uint p);
  [DllImport("secur32.dll")] static extern int LsaLogonUser(IntPtr h, ref LSTR origin, int type, uint pkg, IntPtr info, int len, IntPtr groups, byte[] source, out IntPtr prof, out uint profLen, out long luid, out IntPtr tok, byte[] quotas, out int sub);
  [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int s, out IntPtr t);
  [DllImport("kernel32.dll")] static extern int WTSGetActiveConsoleSessionId();
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int c, IntPtr b, int l, out int n);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr t, int c, ref int v, int l);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr t, uint a, IntPtr s, int il, int ty, out IntPtr n);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, IntPtr n, int l, IntPtr p, IntPtr q);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool LookupPrivilegeName(string s, IntPtr l, StringBuilder n, ref int c);
  [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr e, IntPtr t, bool i);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateProcessAsUserW(IntPtr t, string app, StringBuilder cmd, IntPtr a, IntPtr b, bool inh, uint fl, IntPtr env, string dir, ref SI si, out PI pi);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr l, int c, int f, ref IntPtr s);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr s, IntPtr p, IntPtr r);
  [DllImport("kernel32.dll")] static extern bool DebugSetProcessKillOnExit(bool k);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool DebugActiveProcessStop(int pid);
  static LSTR A(string s) { var b = Encoding.ASCII.GetBytes(s); var p = Marshal.AllocHGlobal(b.Length + 1); Marshal.Copy(b, 0, p, b.Length); return new LSTR { Len = (ushort)b.Length, Max = (ushort)b.Length, Buf = p }; }
  static LSTR U(IntPtr p, string s) { var b = Encoding.Unicode.GetBytes(s); Marshal.Copy(b, 0, p, b.Length); return new LSTR { Len = (ushort)b.Length, Max = (ushort)b.Length, Buf = p }; }
  static IntPtr Info(IntPtr t, int c) { int n; GetTokenInformation(t, c, IntPtr.Zero, 0, out n); var b = Marshal.AllocHGlobal(n); if (!GetTokenInformation(t, c, b, n, out n)) throw new Win32Exception(); return b; }
  static void W(bool ok, string what) { if (!ok) throw new Exception(what + ": " + new Win32Exception().Message); }
  static int Main(string[] a) { try { Run(a); return 0; } catch (Exception e) { Say("ERROR " + e.Message); return 1; } }
  static string log; static void Say(string s) { File.AppendAllText(log, s + "\r\n"); }
  static void Run(string[] a) {
    string program = a[0], tag = a[1]; var opt = new HashSet<string>(a); log = @"C:\ElevSpike\out\starter-" + tag + ".txt";
    int session = WTSGetActiveConsoleSessionId(); IntPtr ut; W(WTSQueryUserToken(session, out ut), "WTSQueryUserToken");
    var user = new WindowsIdentity(ut); Say("session user " + user.Name);
    IntPtr g = Info(ut, 2), logon = IntPtr.Zero; int n = Marshal.ReadInt32(g);
    for (int i = 0; i < n; i++) if (((uint)Marshal.ReadInt32(g, 8 + i * 16 + 8) & 0xC0000000u) == 0xC0000000u) logon = Marshal.ReadIntPtr(g, 8 + i * 16);
    if (logon == IntPtr.Zero) throw new Exception("no logon SID");
    var sid = new SecurityIdentifier("S-1-5-32-544"); var sb = new byte[sid.BinaryLength]; sid.GetBinaryForm(sb, 0); IntPtr adm = Marshal.AllocHGlobal(sb.Length); Marshal.Copy(sb, 0, adm, sb.Length);
    IntPtr groups = Marshal.AllocHGlobal(40); Marshal.WriteInt64(groups, 0); Marshal.WriteInt32(groups, 2);
    Marshal.WriteIntPtr(groups, 8, logon); Marshal.WriteInt64(groups, 16, 0xC0000007L);
    Marshal.WriteIntPtr(groups, 24, adm); Marshal.WriteInt64(groups, 32, 0xFL);   // mandatory, default, enabled, owner
    IntPtr h; uint mode, pkg; var pn = A("MyDMSpike"); int st = LsaRegisterLogonProcess(ref pn, out h, out mode); if (st < 0) throw new Exception("register " + st.ToString("x"));
    var kn = A("MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"); LsaLookupAuthenticationPackage(h, ref kn, out pkg);
    var parts = user.Name.Split('\\'); IntPtr buf = Marshal.AllocHGlobal(1024); var s = new S4U { Type = 12 };
    s.Upn = U(IntPtr.Add(buf, 64), parts[1]); s.Domain = U(IntPtr.Add(buf, 512), parts[0]); Marshal.StructureToPtr(s, buf, false);
    var src = new byte[16]; Encoding.ASCII.GetBytes("MyDM").CopyTo(src, 0); IntPtr prof, tok = IntPtr.Zero; uint pl; long luid; int sub; var org = A("spike");
    foreach (int type in new[] { 4, 3 }) { st = LsaLogonUser(h, ref org, type, pkg, buf, 1024, groups, src, out prof, out pl, out luid, out tok, new byte[48], out sub); Say("logon type " + type + " status " + st.ToString("x")); if (st >= 0) break; }
    if (st < 0) throw new Exception("LsaLogonUser");
    Say("elevated " + Marshal.ReadInt32(Info(tok, 20)) + " type " + Marshal.ReadInt32(Info(tok, 18)));
    if (Marshal.ReadInt32(Info(tok, 20)) == 0) { tok = Marshal.ReadIntPtr(Info(tok, 19)); Say("linked token elevated " + Marshal.ReadInt32(Info(tok, 20))); }
    IntPtr prim; W(DuplicateTokenEx(tok, 0xF01FF, IntPtr.Zero, 2, 1, out prim), "DuplicateTokenEx"); W(SetTokenInformation(prim, 12, ref session, 4), "session");
    if (opt.Contains("less")) { IntPtr p = Info(prim, 3); int c = Marshal.ReadInt32(p);
      for (int i = 0; i < c; i++) { int len = 100; var nm = new StringBuilder(100); LookupPrivilegeName(null, IntPtr.Add(p, 4 + i * 12), nm, ref len);
        bool keep = nm.ToString() == "SeLoadDriverPrivilege" || nm.ToString() == "SeChangeNotifyPrivilege"; if (!keep) Marshal.WriteInt32(p, 4 + i * 12 + 8, 4); }
      W(AdjustTokenPrivileges(prim, false, p, 0, IntPtr.Zero, IntPtr.Zero), "AdjustTokenPrivileges"); }
    IntPtr env; W(CreateEnvironmentBlock(out env, prim, false), "environment");
    var si = new SI(); si.cb = Marshal.SizeOf(typeof(SI)); si.Desktop = Marshal.StringToHGlobalUni(@"winsta0\default"); uint fl = 0x400 | 0x80000;
    IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size); si.Attr = Marshal.AllocHGlobal(size); W(InitializeProcThreadAttributeList(si.Attr, 1, 0, ref size), "attributes");
    if (opt.Contains("nochild")) { IntPtr v = Marshal.AllocHGlobal(4); Marshal.WriteInt32(v, 1); W(UpdateProcThreadAttribute(si.Attr, 0, (IntPtr)0x2000E, v, (IntPtr)4, IntPtr.Zero, IntPtr.Zero), "child policy"); }
    if (opt.Contains("debug")) fl |= 2;
    PI pi; W(CreateProcessAsUserW(prim, program, new StringBuilder("\"" + program + "\" " + tag), IntPtr.Zero, IntPtr.Zero, false, fl, env, Path.GetDirectoryName(program), ref si, out pi), "CreateProcessAsUserW");
    if (opt.Contains("debug")) { DebugSetProcessKillOnExit(false); W(DebugActiveProcessStop(pi.pid), "detach"); }
    Say("started " + pi.pid);
  }
}
