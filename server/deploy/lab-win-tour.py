# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: step-by-step pictures of the Windows tray and App Store for the guides' animated GIFs,
against the lab server on this PC in demo mode (its policies bring the wallpaper, the helpdesk and
the apps).

    python server/deploy/lab-win-tour.py <vm ip> <device group id> [tour ...]

Tours: status (tray menu, the MyDM window and its tabs), install (tray menu, store, search, install,
installed), store (the filters and categories). Default: all. Runs a copy of this branch's debug
agent and tray and of the WinUI 3 store (ui/mdm-store/build.ps1) beside anything the VM has, with
its own state directory and local pipe, enrolled through an SSH reverse tunnel to the lab server's
device API (127.0.0.1:8081), under the name mydm.example.org (hosts entry). The steps run in the signed-in lab user's session through UI Automation
with real mouse clicks. Pictures and steps.json (caption and where the click goes) land in
agent/dist/tours/windows-<tour>/; scripts/make-gif.py turns such a folder into a GIF. Take a VM
snapshot first and revert it afterwards: the copy applies the group's settings to the VM.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = os.path.join(MAIN, ".lab", "vm_ed25519")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "server", "target"))
STORE = os.environ.get("STORE_DIR", os.path.join(ROOT, "ui", "mdm-store", "dist", "x64"))
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
ADMIN = os.environ.get("ADMIN_FILE", os.path.join(MAIN, ".lab", "admin.txt"))
OUT = os.path.join(ROOT, "agent", "dist", "tours")
DIR = r"C:\ProgramData\MDM-shots"
PIPE = "MyDM.Agent.Shots"
# The full pipe name with every backslash doubled: one level is lost on the way through ssh.
SAFE = (chr(92) * 2 + "." + chr(92) + "pipe" + chr(92) + PIPE).replace(chr(92), chr(92) * 2)
NAME = "mydm.example.org"  # what the pictures show as the server: a hosts entry for the tunnel
APP = os.environ.get("TOUR_APP", "VLC media player")

# Each step: what to do, then (with "shot") a picture with its caption. "next" names what the person
# clicks after looking at the picture: it is ringed in the picture, then clicked.
MENU = {"do": "menu", "shot": "The MyDM icon in the notification area opens this menu", "next": None}
TOURS = {
    "status": [
        dict(MENU, next="Device status"),
        {"do": "wait", "window": "MyDM", "text": "Sync now", "shot": "Status: does the PC meet policy, and when did it last sync", "next": "Settings"},
        {"do": "sleep", "s": 2, "window": "MyDM", "shot": "Settings: each setting your organization applies, and its state", "next": "About"},
        {"do": "sleep", "s": 2, "window": "MyDM", "shot": "About: version and license"},
    ],
    "install": [
        dict(MENU, next="Open App Store"),
        {"do": "wait", "window": "App Store", "text": "Search apps", "settle": 6, "shot": "The App Store lists every app your organization offers"},
        {"do": "type", "window": "App Store", "into": "Search apps", "text": APP.split()[0], "settle": 3, "shot": "Type a word to find an app", "next": "Install$"},
        {"do": "until", "window": "App Store", "text": "^Installed", "shot": "Installing needs no administrator rights", "end": "Installed: the app is ready to use"},
    ],
    "store": [
        {"do": "store", "window": "App Store", "settle": 6, "shot": "All: every app your organization offers", "next": "Development"},
        {"do": "sleep", "s": 2, "window": "App Store", "shot": "A category narrows the list", "next": "All categories"},
        {"do": "sleep", "s": 2, "window": "App Store", "next": "Installed"},
        {"do": "sleep", "s": 2, "window": "App Store", "shot": "Installed: what this PC already has"},
    ],
}

TOUR_PS1 = r"""param([string]$Steps, [string]$Out)
$env:MDM_AGENT_SOCKET = '\\.\pipe\%PIPE%'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class U {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string n);
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct DEVMODE {
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Name; public short SpecVersion, DriverVersion, Size, DriverExtra; public int Fields;
    public int PosX, PosY, Orientation, FixedOutput; public short Color, Duplex, YRes, TT, Collate;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Form; public short LogPixels; public int Bpp, Width, Height, Flags, Freq, I1, I2, I3, I4, I5, I6, I7, I8; }
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int ChangeDisplaySettings(ref DEVMODE m, int f);
  public static int Mode(int w, int h) { var m = new DEVMODE(); m.Size = (short)Marshal.SizeOf(m); m.Width = w; m.Height = h; m.Fields = 0x180000; return ChangeDisplaySettings(ref m, 0); }
  [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern int GetMenuItemCount(IntPtr m);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetMenuString(IntPtr m, uint i, System.Text.StringBuilder s, int n, uint f);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetMenuItemRect(IntPtr h, IntPtr m, uint i, out RECT r);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, UIntPtr e);
}
'@
[void][U]::SetProcessDPIAware()
if ([System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Width -ne 1280) { [void][U]::Mode(1280, 720); Start-Sleep 4 }
$A = [System.Windows.Automation.AutomationElement]
$T = [System.Windows.Automation.TreeScope]
$All = [System.Windows.Automation.Condition]::TrueCondition
New-Item -ItemType Directory -Force $Out | Out-Null
$script:n = 0; $script:frames = @()

function Find-Window([string]$Name) {
  foreach ($w in $A::RootElement.FindAll($T::Children, $All)) {
    if ($w.Current.Name -match $Name -and $w.Current.ClassName -ne 'Shell_TrayWnd') { return $w }
  }
}
# An item of the open popup menu, read with the menu functions (UI Automation from PowerShell does
# not see another program's popup menu); shaped like an automation element.
function Find-MenuItem([string]$Name) {
  $h = [U]::FindWindow('#32768', $null)
  if ($h -eq [IntPtr]::Zero) { return }
  $m = [U]::SendMessage($h, 0x1E1, [IntPtr]::Zero, [IntPtr]::Zero)  # MN_GETHMENU
  for ($i = 0; $i -lt [U]::GetMenuItemCount($m); $i++) {
    $sb = New-Object System.Text.StringBuilder 256
    [void][U]::GetMenuString($m, $i, $sb, 256, 0x400)
    $r = New-Object U+RECT
    if ($sb.ToString().Replace('&', '') -match $Name -and [U]::GetMenuItemRect([IntPtr]::Zero, $m, $i, [ref]$r)) {
      $box = [pscustomobject]@{ X = $r.L; Y = $r.T; Width = $r.R - $r.L; Height = $r.B - $r.T }
      return [pscustomobject]@{ Current = [pscustomobject]@{ Name = $sb.ToString(); BoundingRectangle = $box } }
    }
  }
}
# The first visible element whose name matches; buttons, tabs and menu items win over plain text.
function Find-Item([string]$Window, [string]$Name, [int]$Seconds = 20) {
  $end = (Get-Date).AddSeconds($Seconds)
  do {
    if (-not $Window) {
      $i = Find-MenuItem $Name
      if ($i) { return $i }
      Start-Sleep -Milliseconds 400
      continue
    }
    $w = Find-Window $Window
    if ($w) {
      $hits = @($w.FindAll($T::Descendants, $All) | Where-Object { $_.Current.Name -match $Name -and -not $_.Current.IsOffscreen -and $_.Current.BoundingRectangle.Width -gt 0 })
      $act = @($hits | Where-Object { $_.Current.ControlType.ProgrammaticName -match 'Button|MenuItem|TabItem|ListItem|Edit' })
      if ($act.Count) { return $act[0] }
      if ($hits.Count) { return $hits[0] }
    }
    Start-Sleep -Milliseconds 400
  } while ((Get-Date) -lt $end)
}
function Save-Shot([string]$Caption, $Item) {
  $script:n++
  $file = '{0:d2}.png' -f $script:n
  # Not Screen.Bounds: that is still the size before the change above.
$b = New-Object System.Drawing.Rectangle ([System.Drawing.Point]::Empty), ([System.Windows.Forms.SystemInformation]::PrimaryMonitorSize)
  $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
  $bmp.Save("$Out\$file", [System.Drawing.Imaging.ImageFormat]::Png)
  $ring = $null
  if ($Item) { $r = $Item.Current.BoundingRectangle; $ring = @([int]$r.X, [int]$r.Y, [int]$r.Width, [int]$r.Height) }
  $script:frames += [pscustomobject]@{ file = $file; caption = $Caption; ring = $ring }
}
function Invoke-Click($Item) {
  $r = $Item.Current.BoundingRectangle
  [void][U]::SetCursorPos([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2))
  Start-Sleep -Milliseconds 250
  [U]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero); [U]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
}
$log = @()
# Not Screen.Bounds: that is still the size before the change above.
$b = New-Object System.Drawing.Rectangle ([System.Drawing.Point]::Empty), ([System.Windows.Forms.SystemInformation]::PrimaryMonitorSize)
$log += "screen $($b.Width)x$($b.Height)"
try {
  foreach ($s in (Get-Content -Raw $Steps | ConvertFrom-Json)) {
    $win = $s.window
    switch ($s.do) {
      'menu' {
        [void][U]::SetCursorPos([int]($b.Width / 2), [int]($b.Height / 2))
        Start-Process '%DIR%\mydm-tray.exe' '--show-menu'
        $win = ''
        if (-not (Find-Item '' 'App Store|Sync now' 30)) { $log += 'menu: not found' }
        Start-Sleep 1
      }
      'store' { Start-Process '%DIR%\store\MyDM.Store.exe' }
      'wait' { if (-not (Find-Item $win $s.text 40)) { $log += "wait $($s.text): not found" } }
      'sleep' { Start-Sleep $s.s }
      'type' {
        $i = Find-Item $win $s.into 30
        if ($i) { Invoke-Click $i; Start-Sleep 1; [System.Windows.Forms.SendKeys]::SendWait($s.text) } else { $log += "type into $($s.into): not found" }
      }
      'until' {
        $end = (Get-Date).AddMinutes(8); $done = $null; $last = (Get-Date).AddSeconds(-60)
        while ((Get-Date) -lt $end -and -not $done) {
          $w = Find-Window $win
          if ($w) { $done = @($w.FindAll($T::Descendants, $All) | Where-Object { $_.Current.Name -match ($s.text + ' \S') -and $_.Current.ControlType.ProgrammaticName -match 'Text' })[0] }
          if (-not $done -and ((Get-Date) - $last).TotalSeconds -ge 3) { Save-Shot $s.shot $null; $last = Get-Date }
          Start-Sleep -Milliseconds 500
        }
        if (-not $done) { $log += "until $($s.text): timed out" }
        Start-Sleep 3
        Save-Shot $s.end $null
        continue
      }
    }
    if ($s.do -eq 'until') { continue }
    if ($s.settle) { Start-Sleep $s.settle }
    $item = $null
    if ($s.next) { $item = Find-Item $win ('^' + $s.next) 20; if (-not $item) { $log += "next $($s.next): not found" } }
    if ($s.shot) { Save-Shot $s.shot $item }
    if ($item) { Invoke-Click $item; Start-Sleep 1 }
  }
} catch { $log += "$_ $($_.ScriptStackTrace)" }
[pscustomobject]@{ frames = @($script:frames); log = @($log) } | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 "$Out\steps.json"
""".replace("%PIPE%", PIPE).replace("%DIR%", DIR)

ip, group = sys.argv[1], sys.argv[2]
wanted = sys.argv[3:] or list(TOURS)
admin = open(ADMIN).read().strip()
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"lab@{ip}"]
SCP = ["scp", "-q", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
FDIR = DIR.replace(chr(92), "/")


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + ["-o", "LogLevel=ERROR", cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def put(local, name):
    subprocess.run(SCP + ["-r", local, f"lab@{ip}:{FDIR}/{name}"], check=True)


def put_text(name, text):
    p = os.path.join(OUT, name)
    with open(p, "w", newline="\r\n", encoding="utf-8") as f:
        f.write(text)
    put(p, name)
    os.remove(p)


def api(path, body):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


def thin(folder, steps):
    """Waiting for an install takes many pictures with one caption: keep the first, third and last."""
    groups = []
    for f in steps["frames"]:
        if groups and groups[-1][0]["caption"] == f["caption"]:
            groups[-1].append(f)
        else:
            groups.append([f])
    steps["frames"] = [f for g in groups for f in (g if len(g) < 4 else [g[0], g[2], g[-1]])]
    json.dump(steps, open(os.path.join(folder, "steps.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)


def stop_apps():
    vm("Stop-Process -Name mdm-tray,mydm-tray,MyDM.Store,OneDrive -Force -ErrorAction SilentlyContinue")


os.makedirs(OUT, exist_ok=True)
tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", "80:127.0.0.1:8081", f"lab@{ip}"])
runner = None
A = rf'& "{DIR}\mdm-agent.exe" --dir "{DIR}"'
try:
    time.sleep(3)
    enrolled = vm(f"Test-Path '{DIR}\\state.json'") == "True"
    vm(f"New-Item -ItemType Directory -Force '{DIR}' | Out-Null")
    if not enrolled:
        put(os.path.join(TARGET, "debug", "mdm-agent.exe"), "mdm-agent.exe")
        put(os.path.join(TARGET, "debug", "mdm-tray.exe"), "mydm-tray.exe")
        put(os.path.join(TARGET, "debug", "mdm_credprov.dll"), "mydm-credprov.dll")
        put(STORE, "store")
        vm(f"Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts '127.0.0.1 {NAME}'")
        # The token goes through a file, never a command line.
        token = api("/enrollment-tokens", {"platform": "windows", "device_group_id": group, "max_uses": 1,
                                           "description": "tour screenshots"})["token"]
        put_text("token.txt", token)
        print(vm(f"{A} enroll --server http://{NAME} --token-file '{DIR}\\token.txt' --allow-http 2>&1 | Select-Object -Last 2"), flush=True)
        vm(f"Remove-Item -Force '{DIR}\\token.txt'")
    put_text("tour.ps1", TOUR_PS1)
    runner = subprocess.Popen(SSH + [f"$env:MDM_AGENT_SOCKET='{SAFE}'; {A} run *> C:/Users/lab/shots-run.log"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(int(os.environ.get("ROUND_WAIT", "150" if not enrolled else "30")))  # settings, store offers, wallpaper
    for tour in wanted:
        stop_apps()
        put_text("steps-in.json", json.dumps(TOURS[tour]))
        out = f"{DIR}\\tour-{tour}"
        vm(f"Remove-Item -Recurse -Force '{out}' -ErrorAction SilentlyContinue")
        # conhost --headless: no console window on the desktop or in the taskbar.
        tr = f"conhost.exe --headless powershell -NoProfile -ExecutionPolicy Bypass -File {DIR}\\tour.ps1 {DIR}\\steps-in.json {out}"
        vm(f"schtasks /Create /F /TN MyDMTour /SC ONCE /ST 23:59 /RU lab /IT /TR \"{tr}\" | Out-Null; schtasks /Run /TN MyDMTour | Out-Null")
        end = time.time() + 900
        while time.time() < end and vm(f"Test-Path '{out}\\steps.json'") != "True":
            time.sleep(5)
        dest = os.path.join(OUT, "windows-" + tour)
        subprocess.run(["powershell", "-NoProfile", "-Command", f"Remove-Item -Recurse -Force '{dest}' -ErrorAction SilentlyContinue"])
        subprocess.run(SCP + ["-r", f"lab@{ip}:{FDIR}/tour-{tour}", dest])
        try:
            r = json.load(open(os.path.join(dest, "steps.json"), encoding="utf-8-sig"))
            thin(dest, r)
            print(tour, len(r["frames"]), "pictures", r["log"] or "", flush=True)
        except OSError:
            print(tour, "MISSING", flush=True)
finally:
    stop_apps()
    vm("Unregister-ScheduledTask -TaskName MyDMTour -Confirm:$false -ErrorAction SilentlyContinue")
    if runner:
        runner.terminate()
    vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{DIR}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}")
    tunnel.terminate()
