# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Check that the Windows 7, 8 and 8.1 build imports only what Windows 7 SP1 has
# (PLAN.md "Windows 7, 8 and 8.1 agent"; TODO.md "Windows 7 build").
#
# A function that came with a later Windows (IsProcessCritical, Windows 8.1, came in with the
# ransomware protection) links fine against today's SDK but stops the program from starting on
# Windows 7: the loader refuses it before main(). Only a lab run showed it. This reads the import
# table (and delay-load imports) of each built program and compares it with win7-exports.txt, the
# exports of Windows 7 SP1's system DLLs. Look a newer function up at run time instead
# (GetProcAddress, as agent/mdm-agent/src/ransomware/windows.rs does for IsProcessCritical).
#
#   powershell -ExecutionPolicy Bypass -File agent\packaging\win7-imports.ps1 <exe or dll> ...   (exit 1 on a miss)
#   powershell -ExecutionPolicy Bypass -File agent\packaging\win7-imports.ps1 -Generate <folder> [-Dlls a.dll,b.dll]
#
# build-win7.ps1 runs the check after each build. -Generate writes win7-exports.txt from a folder
# holding Windows 7 SP1 DLLs (System32 and SysWOW64 of a Windows 7 machine, or the DLLs of
# Windows 7 SP1 and its last rollup, and the Windows 7 SDK's import libraries for DLLs neither
# replaced: see "Windows 7 import check" in agent/packaging/README.md), for the DLLs the list
# already names plus -Dlls. A DLL that isn't in the list at all is reported as such:
# add it with -Dlls once it is known to exist on Windows 7.
[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(ParameterSetName = 'Check', Position = 0, ValueFromRemainingArguments = $true)]
    [string[]]$Files,
    [Parameter(ParameterSetName = 'Generate', Mandatory = $true)][string]$Generate,
    [Parameter(ParameterSetName = 'Generate')][string[]]$Dlls = @(),
    [string]$List
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 has no $PSScriptRoot in parameter defaults.
if (-not $List) { $List = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'win7-exports.txt' }

if (-not ('MyDM.Pe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
namespace MyDM {
public static class Pe {
    sealed class Image {
        public byte[] B; public bool Pe64; public int Dirs; public int Sections; public int NSections;
        public Image(string path) {
            B = File.ReadAllBytes(path);
            int pe = I32(0x3c);
            if (B.Length < 0x40 || U16(0) != 0x5a4d || I32(pe) != 0x4550) throw new InvalidDataException(path + ": not a PE file");
            NSections = U16(pe + 6);
            int opt = pe + 24;
            int magic = U16(opt);
            if (magic != 0x10b && magic != 0x20b) throw new InvalidDataException(path + ": unknown optional header");
            Pe64 = magic == 0x20b;
            Dirs = opt + (Pe64 ? 112 : 96);
            Sections = opt + U16(pe + 20);
        }
        public int U16(int o) { return B[o] | (B[o + 1] << 8); }
        public int I32(int o) { return BitConverter.ToInt32(B, o); }
        public uint U32(int o) { return BitConverter.ToUInt32(B, o); }
        public ulong U64(int o) { return BitConverter.ToUInt64(B, o); }
        public uint DirRva(int i) { return U32(Dirs + 8 * i); }
        // File offset of an RVA, or -1 when no section holds it.
        public int Off(uint rva) {
            for (int i = 0; i < NSections; i++) {
                int s = Sections + 40 * i;
                uint va = U32(s + 12), vsize = Math.Max(U32(s + 8), U32(s + 16)), raw = U32(s + 20);
                if (rva >= va && rva < va + vsize) return (int)(rva - va + raw);
            }
            return -1;
        }
        public string Str(uint rva) {
            int o = Off(rva);
            if (o < 0) return null;
            int e = o;
            while (e < B.Length && B[e] != 0) e++;
            return Encoding.ASCII.GetString(B, o, e - o);
        }
        // Names (or #ordinals) from a thunk table at `rva`.
        public IEnumerable<string> Thunks(uint rva) {
            int o = Off(rva);
            if (o < 0) yield break;
            int step = Pe64 ? 8 : 4;
            for (;; o += step) {
                ulong t = Pe64 ? U64(o) : U32(o);
                if (t == 0) yield break;
                ulong flag = Pe64 ? 0x8000000000000000UL : 0x80000000UL;
                if ((t & flag) != 0) yield return "#" + (t & 0xffff);
                else yield return Str((uint)t + 2);
            }
        }
    }

    // "dll!function" for each import; dll in lower case; "dll!#n" for an import by ordinal.
    // Delay-load imports are listed too: they fail when first called.
    public static List<string> Imports(string path) {
        var im = new Image(path);
        var r = new List<string>();
        uint rva = im.DirRva(1);
        if (rva != 0) {
            for (int d = im.Off(rva); d >= 0; d += 20) {
                uint oft = im.U32(d), name = im.U32(d + 12), ft = im.U32(d + 16);
                if (name == 0 && ft == 0) break;
                string dll = im.Str(name).ToLowerInvariant();
                foreach (var f in im.Thunks(oft != 0 ? oft : ft)) r.Add(dll + "!" + f);
            }
        }
        rva = im.DirRva(13);
        if (rva != 0) {
            for (int d = im.Off(rva); d >= 0; d += 32) {
                uint attrs = im.U32(d), name = im.U32(d + 4), nt = im.U32(d + 16);
                if (name == 0) break;
                if ((attrs & 1) == 0) continue; // old VC6 layout with addresses: not produced today
                string dll = im.Str(name).ToLowerInvariant();
                foreach (var f in im.Thunks(nt)) r.Add(dll + "!" + f);
            }
        }
        return r;
    }

    // "dll!function" for each import record of an import library (.lib): the short import
    // objects of the archive, with the name the DLL exports (prefix and @n stripped as the
    // record's name type says). For DLLs that no update since Windows 7 RTM replaced, the
    // Windows 7 SDK's libraries are the record of what they export.
    public static List<string> LibExports(string path) {
        byte[] b = File.ReadAllBytes(path);
        var r = new List<string>();
        if (b.Length < 8 || Encoding.ASCII.GetString(b, 0, 8) != "!<arch>\n") throw new InvalidDataException(path + ": not a library");
        for (int o = 8; o + 60 <= b.Length; ) {
            int size = int.Parse(Encoding.ASCII.GetString(b, o + 48, 10).Trim());
            int d = o + 60;
            if (size >= 20 && b[d] == 0 && b[d + 1] == 0 && b[d + 2] == 0xff && b[d + 3] == 0xff) {
                int type = b[d + 18] | (b[d + 19] << 8);
                int nameType = (type >> 2) & 7;
                int e = d + 20;
                while (b[e] != 0) e++;
                string sym = Encoding.ASCII.GetString(b, d + 20, e - d - 20);
                int f = e + 1;
                while (b[f] != 0) f++;
                string dll = Encoding.ASCII.GetString(b, e + 1, f - e - 1).ToLowerInvariant();
                if (nameType != 0) {
                    if (nameType >= 2 && sym.Length > 0 && (sym[0] == '?' || sym[0] == '@' || sym[0] == '_')) sym = sym.Substring(1);
                    if (nameType == 3) { int at = sym.IndexOf('@'); if (at > 0) sym = sym.Substring(0, at); }
                    r.Add(dll + "!" + sym);
                }
            }
            o = d + size + (size & 1);
        }
        return r;
    }

    // The names a DLL exports (forwarders included).
    public static List<string> Exports(string path) {
        var im = new Image(path);
        var r = new List<string>();
        uint rva = im.DirRva(0);
        if (rva == 0) return r;
        int e = im.Off(rva);
        if (e < 0) return r;
        int n = im.I32(e + 24);
        int names = im.Off(im.U32(e + 32));
        for (int i = 0; i < n && names >= 0; i++) {
            string s = im.Str(im.U32(names + 4 * i));
            if (!string.IsNullOrEmpty(s)) r.Add(s);
        }
        return r;
    }
}
}
'@
}

function Read-List([string]$path) {
    $map = @{}
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $i = $line.IndexOf('!')
        $dll = $line.Substring(0, $i)
        if (-not $map.ContainsKey($dll)) { $map[$dll] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
        if ($i + 1 -lt $line.Length) { [void]$map[$dll].Add($line.Substring($i + 1)) }
    }
    $map
}

if ($PSCmdlet.ParameterSetName -eq 'Generate') {
    $want = New-Object 'System.Collections.Generic.HashSet[string]'
    if (Test-Path $List) { foreach ($k in (Read-List $List).Keys) { [void]$want.Add($k) } }
    foreach ($d in ($Dlls -split ',')) { if ($d.Trim()) { [void]$want.Add($d.Trim().ToLowerInvariant()) } }
    if ($want.Count -eq 0) { throw 'no DLLs to list: pass -Dlls' }
    $found = @{}
    Get-ChildItem -LiteralPath $Generate -Recurse -File -Filter *.dll | ForEach-Object {
        $n = $_.Name.ToLowerInvariant()
        if (-not $want.Contains($n)) { return }
        if (-not $found.ContainsKey($n)) { $found[$n] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
        try { foreach ($x in [MyDM.Pe]::Exports($_.FullName)) { [void]$found[$n].Add($x) } } catch { Write-Warning $_ }
    }
    $fromDll = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($k in $found.Keys) { [void]$fromDll.Add($k) }
    # Import libraries (.lib) for DLLs the folder has no copy of.
    Get-ChildItem -LiteralPath $Generate -Recurse -File -Filter *.lib | ForEach-Object {
        try { $recs = [MyDM.Pe]::LibExports($_.FullName) } catch { Write-Warning $_; return }
        foreach ($rec in $recs) {
            $i = $rec.IndexOf('!'); $n = $rec.Substring(0, $i)
            if (-not $want.Contains($n) -or $fromDll.Contains($n)) { continue }
            if (-not $found.ContainsKey($n)) { $found[$n] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
            [void]$found[$n].Add($rec.Substring($i + 1))
        }
    }
    $missing = @($want | Where-Object { -not $found.ContainsKey($_) })
    if ($missing) { throw "not found under ${Generate}: $($missing -join ', ')" }
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add('# Exports of Windows 7 SP1 system DLLs (x64 and 32-bit), for win7-imports.ps1. Generated with')
    $out.Add('# win7-imports.ps1 -Generate; one "dll!function" per line, a DLL with no named exports as "dll!".')
    foreach ($dll in ($found.Keys | Sort-Object)) {
        $names = @($found[$dll] | Sort-Object { $_ } -CaseSensitive)
        if ($names.Count -eq 0) { $out.Add("$dll!") }
        foreach ($x in $names) { $out.Add("$dll!$x") }
    }
    # LF endings, as the repository keeps text files (.gitattributes).
    [IO.File]::WriteAllText($List, ($out -join "`n") + "`n")
    Write-Host "wrote $List ($($found.Count) DLLs, $($out.Count - 2) lines)"
    exit 0
}

if (-not $Files) { throw 'usage: win7-imports.ps1 <exe or dll> ... | -Generate <folder> [-Dlls ...]' }
$known = Read-List $List
$bad = 0
foreach ($f in $Files) {
    $miss = New-Object System.Collections.Generic.List[string]
    foreach ($imp in [MyDM.Pe]::Imports($f)) {
        $i = $imp.IndexOf('!')
        $dll = $imp.Substring(0, $i); $fn = $imp.Substring($i + 1)
        if (-not $known.ContainsKey($dll)) { $miss.Add("$imp (DLL not in the Windows 7 list)"); continue }
        if ($fn.StartsWith('#')) { continue } # by ordinal: the DLL is there, the ordinal isn't listed
        if (-not $known[$dll].Contains($fn)) { $miss.Add($imp) }
    }
    if ($miss.Count -gt 0) {
        $bad++
        Write-Host "${f}: imports what Windows 7 SP1 doesn't have:" -ForegroundColor Red
        $miss | Sort-Object -Unique | ForEach-Object { Write-Host "  $_" }
    } else {
        Write-Host "${f}: imports only what Windows 7 SP1 has"
    }
}
if ($bad -gt 0) { exit 1 }
