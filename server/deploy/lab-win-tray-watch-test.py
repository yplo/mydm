# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the MyDM icon comes back after Explorer or the tray stops (Windows VM).

    python server/deploy/lab-win-tray-watch-test.py <vm ip|shell[:port]> <agent.msi> <mydm-agent.exe> <mydm-tray.exe> [<prefix of the pictures>]

`shell` is for Windows 7 and 8.1, which have no SSH server: commands go through lab-win7-shell.py, which this
runs itself, and files through a web server on the VMware NAT address (LAB_HOST_IP, default 192.168.243.1).
The port is the one the VM's setup script asks (default 8098; `mdm-win81` asks 8096). Windows 7 may have only
PowerShell 2.0 and C# 2: keep the scripts here to what those know.

Installs <agent.msi>, puts the two programs in its place and starts the service. Then it ends Explorer,
takes the icon away, ends the tray, ends both, and hides the tray through its own menu, and looks each time
whether the notification area has the icon again. When nobody is signed in at the VM's screen, it restarts
the VM with a temporary automatic sign-in (password from .lab/win-lab.pass). Never run it against a PC
someone uses: it ends Explorer and replaces the VM's own agent. Take a snapshot first and revert to it
afterwards. Prints PASS / FAIL lines and a total.
"""
import functools
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
LAB = os.path.join(os.path.abspath(os.path.join(ROOT, "..", "mydm")), ".lab")
DIR = "C:/tray-watch"
ip, msi, agent, tray = sys.argv[1:5]
PREFIX = sys.argv[5] if len(sys.argv) > 5 else "win-tray"
HOST = os.environ.get("LAB_HOST_IP", "192.168.243.1")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
shell = __import__("lab-win7-shell")
serving = None
OPTS = ["-i", os.path.join(LAB, "vm_ed25519"), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o",
        "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
WL = "HKLM:/SOFTWARE/Microsoft/Windows NT/CurrentVersion/Winlogon"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)


def start_shell():
    """The command channel and a web server for files, both only for this run."""
    global serving
    serving = tempfile.mkdtemp()
    quiet = type("Quiet", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *a: None})
    web = http.server.ThreadingHTTPServer((HOST, 8099), functools.partial(quiet, directory=serving))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    shell.GUEST_PORT = int(ip.partition(":")[2] or shell.GUEST_PORT)
    threading.Thread(target=shell.serve, daemon=True, args=(
        HOST, os.path.join(LAB, "win7-shell.token"), os.path.join(serving, "shell.log"))).start()
    time.sleep(1)
    end = time.time() + 900
    while time.time() < end:
        if "PowerShell" in line("'PowerShell ' + $PSVersionTable.PSVersion", timeout=30):
            return
        time.sleep(5)
    sys.exit("the VM's lab shell doesn't answer")


def stop_shell():
    shutil.rmtree(serving or "", ignore_errors=True)


def put(src, name):
    if serving:
        shutil.copyfile(src, os.path.join(serving, name))
        line(f"(New-Object Net.WebClient).DownloadFile('http://{HOST}:8099/{name}', '{DIR}/{name}')", timeout=300)
        return
    subprocess.run(["scp", "-q", *OPTS, src, f"lab@{ip}:{DIR}/{name}"], check=True, timeout=600)


def put_text(text, name):
    with tempfile.TemporaryDirectory() as d:
        local = os.path.join(d, name)
        with open(local, "w", encoding="utf-8-sig") as f:
            f.write(text)
        put(local, name)


def line(command, stdin="", timeout=60):
    """One short command, "" while the VM is restarting."""
    if serving:
        try:
            out = shell.run(command, timeout).strip()
        except OSError:
            return ""
        return out[:out.rfind("exit=")].strip()
    try:
        r = subprocess.run(["ssh", *OPTS, f"lab@{ip}", command], input=stdin.encode(), capture_output=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return ""
    return r.stdout.decode("utf-8", "replace").strip()


def vm(script):
    put_text(script, "step.ps1")
    return line(f"powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}/step.ps1", timeout=600)


def sign_in():
    def desktop():
        return "lab" in line("Get-WmiObject Win32_Process | Where-Object { $_.Name -eq 'explorer.exe' } | "
                             "ForEach-Object { $_.GetOwner().User }").lower().split()

    def boot():
        return line("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s')")

    if desktop():
        return True
    if serving:  # these VMs sign the lab user in by themselves
        end = time.time() + 300
        while time.time() < end and not desktop():
            time.sleep(10)
        return desktop()
    with open(os.path.join(LAB, "win-lab.pass"), encoding="utf-8") as f:
        password = f.read().strip()
    before = boot()
    line(f"$p = [Console]::In.ReadLine(); Set-ItemProperty '{WL}' AutoAdminLogon '1'; "
         f"Set-ItemProperty '{WL}' DefaultUserName 'lab'; Set-ItemProperty '{WL}' DefaultPassword $p; "
         "Restart-Computer -Force", password + "\n")
    end, there = time.time() + 600, False
    while time.time() < end and not there:
        time.sleep(10)
        there = boot() not in ("", before) and desktop()
    line(f"Set-ItemProperty '{WL}' AutoAdminLogon '0'; "
         f"Remove-ItemProperty '{WL}' DefaultPassword -ErrorAction SilentlyContinue")
    time.sleep(20)
    return there


# Runs in the lab user's session: every second it writes "<tray pid> <icon there> <explorer pid>", and it
# carries out one command at a time from cmd.txt (`lose`: take the icon away; `hide`: the menu's last entry;
# `open`: start the tray by hand; any other word: a picture of the screen under that name).
SEAT = r"""
Add-Type @'
using System; using System.Runtime.InteropServices;
public class T {
[DllImport("user32", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string n);
[DllImport("user32")] static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
[DllImport("user32")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[StructLayout(LayoutKind.Sequential)] struct Id { public int size; public IntPtr hwnd; public uint id; public Guid guid; }
[StructLayout(LayoutKind.Sequential)] struct R { public int a, b, c, d; }
[DllImport("shell32")] static extern int Shell_NotifyIconGetRect(ref Id i, out R r);
[DllImport("shell32", CharSet = CharSet.Unicode)] static extern bool Shell_NotifyIconW(uint m, byte[] d);
public static IntPtr Win() { return FindWindow("MyDMTrayWindow", null); }
public static uint Pid() { uint p; return GetWindowThreadProcessId(Win(), out p) == 0 ? 0 : p; }
// Where the icon is, as Windows answers it: for the log only, older Windows says no for an icon behind the arrow.
public static int Rect() { Id i = new Id(); i.size = Marshal.SizeOf(typeof(Id)); i.hwnd = Win(); i.id = 1; R r;
  return Shell_NotifyIconGetRect(ref i, out r); }
// Changing nothing of the icon succeeds only while the taskbar has it.
public static bool Icon() { return Win() != IntPtr.Zero && Tell(1); }
public static bool Lose() { return Tell(2); }
static bool Tell(uint what) { byte[] d = new byte[IntPtr.Size == 8 ? 976 : 956]; BitConverter.GetBytes(d.Length).CopyTo(d, 0);
  if (IntPtr.Size == 8) BitConverter.GetBytes(Win().ToInt64()).CopyTo(d, 8); else BitConverter.GetBytes(Win().ToInt32()).CopyTo(d, 4);
  BitConverter.GetBytes(1).CopyTo(d, IntPtr.Size * 2); return Shell_NotifyIconW(what, d); }
[DllImport("user32")] static extern void keybd_event(byte k, byte s, uint f, UIntPtr e);
public static void Desktop() { keybd_event(0x5b, 0, 0, UIntPtr.Zero); keybd_event(0x44, 0, 0, UIntPtr.Zero);
  keybd_event(0x44, 0, 2, UIntPtr.Zero); keybd_event(0x5b, 0, 2, UIntPtr.Zero); System.Threading.Thread.Sleep(2000); }
// To the window, not to the keyboard: Windows gives a menu opened by a program no focus, but the menu reads
// every key of its own thread.
static void Key(int k) { PostMessage(Win(), 0x100, new IntPtr(k), new IntPtr(1)); System.Threading.Thread.Sleep(600); }
public static void Hide() { PostMessage(Win(), 0x8001, new IntPtr((400 << 16) | 400), new IntPtr(0x7b));
  System.Threading.Thread.Sleep(2500); Key(0x26); Shot("menu"); Key(0x0d); }
public static void Shot(string n) { System.Drawing.Rectangle b = System.Windows.Forms.Screen.PrimaryScreen.Bounds;
  using (System.Drawing.Bitmap i = new System.Drawing.Bitmap(b.Width, b.Height)) { using (System.Drawing.Graphics g = System.Drawing.Graphics.FromImage(i)) g.CopyFromScreen(0, 0, 0, 0, i.Size);
  i.Save("C:\\tray-watch\\shot-" + n + ".png"); } }
}
'@ -ReferencedAssemblies System.Drawing, System.Windows.Forms
Set-Location C:\tray-watch
$start = [Environment]::OSVersion.Version.Major -eq 6 -and [Environment]::OSVersion.Version.Minor -ge 2  # opens on the Start screen
while ($true) {
    $c = Get-Content cmd.txt -ErrorAction SilentlyContinue
    if ($c) { Remove-Item cmd.txt; if ($start -and 'lose', 'open' -notcontains $c) { [T]::Desktop() }; if ($c -eq 'lose') { [void][T]::Lose() } elseif ($c -eq 'hide') { [T]::Hide() } elseif ($c -eq 'open') { Start-Process 'C:\Program Files\MyDM\mydm-tray.exe' } else { [T]::Shot($c) } }
    $x = (Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1).Id
    "$([T]::Pid()) $([int][T]::Icon()) $([int]$x) $([T]::Rect()) $((Get-Date).Ticks)" | Set-Content state.new
    try { [IO.File]::Copy('C:\tray-watch\state.new', 'C:\tray-watch\state.txt', $true) } catch { }
    Start-Sleep 1
}
"""


def state():
    """(tray pid, icon there, explorer pid, what Windows says about its place), or None while it can't be read."""
    s = line(r"Get-Content C:\tray-watch\state.txt").split()
    return (int(s[0]), s[1] == "1", int(s[2]), int(s[3])) if len(s) == 5 else None


def shot(name):
    """The screen, to agent/dist/shots/win-tray-<name>.png."""
    os.makedirs(os.path.join(ROOT, "agent", "dist", "shots"), exist_ok=True)
    if name != "menu":
        line(rf"Set-Content C:\tray-watch\cmd.txt {name}")
        time.sleep(5)
    local = os.path.join(ROOT, "agent", "dist", "shots", f"{PREFIX}-{name}.png")
    if serving:
        import base64
        text = line(f"[Convert]::ToBase64String([IO.File]::ReadAllBytes('{DIR}/shot-{name}.png'))")
        if text:
            with open(local, "wb") as f:
                f.write(base64.b64decode("".join(text.split())))
        return
    subprocess.run(["scp", "-q", *OPTS, f"lab@{ip}:{DIR}/shot-{name}.png", local], timeout=60)


def until(cond, seconds):
    """How long it took, or None."""
    t = time.time()
    while time.time() - t < seconds:
        s = state()
        if s and cond(s):
            return round(time.time() - t)
        time.sleep(1)
    return None


def came(cond, seconds, what):
    t = until(cond, seconds)
    ok(t is not None, f"{what} ({t} s)" if t is not None else f"{what} (not within {seconds} s; {state()})")
    return t is not None


if ip.partition(":")[0] == "shell":
    import atexit
    atexit.register(stop_shell)
    start_shell()
there = sign_in()
ok(there, "the lab user is signed in at the VM's screen")
if not there:
    sys.exit(1)
line(f"powershell -Command New-Item -ItemType Directory -Force {DIR}")
for src, name in ((msi, "agent.msi"), (agent, "mydm-agent.exe"), (tray, "mydm-tray.exe")):
    put(src, name)
put_text(SEAT, "seat.ps1")
print("  " + vm(r"""
function Sum($f) { [Convert]::ToBase64String((New-Object Security.Cryptography.SHA256Managed).ComputeHash([IO.File]::ReadAllBytes($f))) }
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -eq 'MyDM Agent' } |
    ForEach-Object { "removed $((Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait -PassThru).ExitCode)" }
"installed $((Start-Process msiexec.exe -ArgumentList '/i', 'C:\tray-watch\agent.msi', '/qn', '/norestart' -Wait -PassThru).ExitCode)"
Start-Sleep 5; Stop-Service MyDMAgent -Force
Get-Process mydm-tray -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
foreach ($f in 'mydm-agent.exe', 'mydm-tray.exe') {
    Copy-Item "C:\tray-watch\$f" "C:\Program Files\MyDM\$f" -Force
    "$f replaced: $((Sum "C:\tray-watch\$f") -eq (Sum "C:\Program Files\MyDM\$f"))"
}
Remove-Item "$env:ProgramData\MyDM\tray-started" -ErrorAction SilentlyContinue
schtasks /create /f /tn tray-watch /ru lab /it /sc once /st 00:00 /tr 'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\tray-watch\seat.ps1' 2>$null | Out-Null
schtasks /run /tn tray-watch | Out-Null
Start-Service MyDMAgent; "service $((Get-Service MyDMAgent).Status)"
""").replace("\r", "").replace("\n", "; "), flush=True)

if not came(lambda s: s[0] and s[1], 60, "the service starts the tray, and its icon is there"):
    sys.exit(1)
time.sleep(35)  # the service has seen it

pid, _, desk, _ = state()
line("Stop-Process -Name explorer -Force")
came(lambda s: s[2] not in (0, desk) and s[1], 90, "Explorer ended: the icon is back in the new Explorer")
ok(state()[0] == pid, "it is the same tray, not a new one")
shot("explorer")

line(r"Set-Content C:\tray-watch\cmd.txt lose")
ok(until(lambda s: s[0] and not s[1], 10) is not None, "the icon is taken away while the tray runs")
came(lambda s: s[1], 45, "the tray notices and puts it back")

line("Stop-Process -Name mydm-tray -Force")
came(lambda s: s[0] not in (0, pid) and s[1], 120, "the tray ended: the service starts it again, with its icon")
who = vm(r"""$w = @(Get-WmiObject Win32_Process | Where-Object { $_.Name -eq 'mydm-tray.exe' }); $o = $w[0].GetOwner(); $p = Get-Process -Id $w[0].ProcessId
"$($w.Count) $($o.Domain)\$($o.User) $($p.SessionId -eq @(Get-Process explorer)[0].SessionId)"
Add-Type @'
using System; using System.Runtime.InteropServices;
public class E { [DllImport("advapi32")] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
[DllImport("advapi32")] static extern bool GetTokenInformation(IntPtr t, int c, out int v, int n, out int r);
public static int Up(IntPtr p) { IntPtr t; int v, r; if (!OpenProcessToken(p, 8, out t)) return -1; GetTokenInformation(t, 20, out v, 4, out r); return v; } }
'@
"elevated $([E]::Up($p.Handle))" """).lower().split()
ok(who[:1] == ["1"] and who[1].endswith("\\lab") and who[2] == "true" and who[-1] == "0",
   f"one tray, as the person, in their session, without administrator rights ({' '.join(who)})")

time.sleep(35)
pid, _, desk, _ = state()
line("Stop-Process -Name explorer, mydm-tray -Force")
came(lambda s: s[2] not in (0, desk) and s[0] not in (0, pid) and s[1], 200, "Explorer and the tray ended: both are back, with the icon")

time.sleep(35)
line(r"Set-Content C:\tray-watch\cmd.txt hide")
ok(until(lambda s: not s[0], 20) is not None, "Hide until next sign-in, from the menu, closes the tray")
shot("menu")
left = line("@(Get-Process mydm-tray -ErrorAction SilentlyContinue).Count")
ok(left == "0", f"and its program has ended ({left} left)")
# Two starts happened before: the next wait would be five minutes at most.
ok(until(lambda s: s[0], 330) is None, "it stays closed")

line(r"Set-Content C:\tray-watch\cmd.txt open")
ok(until(lambda s: s[0] and s[1], 30) is not None, "opened by hand, it is there again")
time.sleep(35)
pid = state()[0]
line("Stop-Process -Name mydm-tray -Force")
came(lambda s: s[0] not in (0, pid) and s[1], 400, "and is looked after again")
print("  " + line(r"Get-ChildItem C:\ProgramData\MyDM -Recurse -Filter *.log | Select-String tray | Select-Object -Last 12 | ForEach-Object { $_.Line }").replace("\r", ""))
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
