# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: uses the WinUI 3 windows the way a person does, with UI Automation, on the desktop it is
# started on. Opens the MyDM window on a stand-in agent, presses Open App Store, opens the
# unapproved apps, opens the request dialog, types a reason and sends it. Writes one line per step to
# <Out>\ui.txt and a picture per step. Run by lab-win-msi-upgrade-test.py on the lab VM.
#   powershell -File lab-win-store-ui.ps1 -Store <folder of MyDM.Store.exe> -Fake <tray-fake-agent.ps1> -Out <folder>
param([string]$Store, [string]$Fake, [string]$Out)
$exe = Join-Path $Store 'MyDM.Store.exe'
$log = Join-Path $Out 'ui.txt'
Remove-Item $log -ErrorAction SilentlyContinue
function Say($t) { Add-Content $log $t }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type -ReferencedAssemblies System.Drawing, System.Windows.Forms -TypeDefinition @'
using System; using System.Drawing; using System.Runtime.InteropServices;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] struct R { public int l, t, r, b; }
  [DllImport("user32")] static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("user32")] static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
  [DllImport("user32", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, IntPtr w, string l, uint f, uint t, out IntPtr r);
  public static void Themed() { IntPtr r; SendMessageTimeoutW((IntPtr)0xffff, 0x1A, IntPtr.Zero, "ImmersiveColorSet", 2, 2000, out r); }
  public static void Screen(string png) {
    var s = System.Windows.Forms.Screen.PrimaryScreen.Bounds;
    using (var b = new Bitmap(s.Width, s.Height)) { using (var g = Graphics.FromImage(b)) { g.CopyFromScreen(0, 0, 0, 0, s.Size); } b.Save(png); }
  }
  public static void Save(IntPtr h, string png) {
    R r; GetWindowRect(h, out r);
    using (var b = new Bitmap(Math.Max(1, r.r - r.l), Math.Max(1, r.b - r.t))) {
      using (var g = Graphics.FromImage(b)) { var dc = g.GetHdc(); PrintWindow(h, dc, 2); g.ReleaseHdc(dc); }
      b.Save(png);
    }
  }
}
'@
$auto = [System.Windows.Automation.AutomationElement]
function Mine { @(Get-Process MyDM.Store -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }) }
function Window($title) {
    for ($i = 0; $i -lt 30; $i++) {
        foreach ($w in $auto::RootElement.FindAll('Children', [System.Windows.Automation.Condition]::TrueCondition)) {
            if ($w.Current.Name -like $title -and (Mine).Id -contains $w.Current.ProcessId) { return $w }
        }
        Start-Sleep 1
    }
}
function Find($from, $name, $kind, $secs = 15) {
    $c = New-Object System.Windows.Automation.PropertyCondition $auto::NameProperty, $name
    for ($i = 0; $i -lt $secs; $i++) {
        foreach ($e in $from.FindAll('Descendants', $c)) {
            if (-not $kind -or $e.Current.ControlType.ProgrammaticName -eq "ControlType.$kind") { return $e }
        }
        Start-Sleep 1
    }
}
function Press($e) { $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }
function Shot($w, $name) { Start-Sleep 1; [Win]::Save([IntPtr]$w.Current.NativeWindowHandle, (Join-Path $Out "$name.png")) }

$theme = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$pipe = "MyDM.Fake.$PID"
$agent = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Fake`" -Pipe $pipe"
$env:MDM_AGENT_SOCKET = "\\.\pipe\$pipe"
$env:MDM_LANG = 'en'
try {
    Start-Sleep 3
    Start-Process $exe '--info status'
    $info = Window 'MyDM'
    $button = Find $info 'Open App Store' 'Button'
    Shot $info 'msi-upgrade-window'
    Say "button $([bool]$button)"
    if ($button) { Press $button } else { Start-Process $exe }
    $w = Window 'App Store*'
    Say "processes $((Mine).Count)"
    Say "apps $([bool](Find $w 'Notepad++'))"
    Shot $w 'msi-upgrade-store'
    (Find $w 'Unapproved apps').GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    Press (Find $w 'Request' 'Button')
    $reason = Find $w 'Why do you need it? (optional)' 'Edit'
    $reason.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('To compare two folders')
    Say "dialog $([bool]$reason)"
    Shot $w 'msi-upgrade-dialog'
    Press (Find $w 'Send request' 'Button')
    Say "requested $([bool](Find $w 'Requested'))"
    Shot $w 'msi-upgrade-requested'
    # Both windows on the real desktop, where Mica shows, then in dark mode while they are open.
    foreach ($mode in 'light', 'dark') {
        if ($mode -eq 'dark') { Set-ItemProperty $theme AppsUseLightTheme 0; [Win]::Themed(); Start-Sleep 3 }
        [Win]::Screen((Join-Path $Out "msi-upgrade-screen-$mode.png"))
        Shot $info "msi-upgrade-window-$mode"
        Shot $w "msi-upgrade-store-$mode"
    }
    Say 'dark True'
} catch { Say "error $_" } finally {
    Set-ItemProperty $theme AppsUseLightTheme 1
    Mine | Stop-Process -Force
    Stop-Process $agent -Force
    Say 'end'
}
