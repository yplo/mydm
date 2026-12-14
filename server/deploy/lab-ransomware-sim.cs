// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A harmless stand-in for ransomware, for lab runs on Windows VMs (docs/design/ransomware-protection.md):
// the twin of lab-ransomware-sim.py. A program of its own rather than a script, because MyDM ends
// PowerShell but never blocks it. Built on the VM with the compiler every Windows has:
//
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /out:mydm-sim.exe lab-ransomware-sim.cs
//   mydm-sim.exe make|run|count <folder> [--files 200] [--ending txt] [--how rename|rewrite] [--delay 50]
//
// It scrambles only files it made itself: `make` fills a new folder with sample documents and a
// marker file that lists them, and `run` touches nothing but the files on that list, and refuses a
// folder without the marker, links, and files whose size is no longer the one it wrote. It never
// looks for files, never leaves the folder, uses no network and doesn't start itself again. What it
// scrambles is thrown away, so there is no key and nothing to pay for: delete the folder when done.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

static class Simulation
{
    const string Marker = "MYDM-LAB-SIMULATION.txt";
    static readonly byte[] Sample = Encoding.ASCII.GetBytes(
        new StringBuilder().Insert(0, "Sample document of MyDM's ransomware lab run. Nothing of value.\n", 200).ToString());

    static Exception Refuse(string why)
    {
        return new InvalidOperationException(why);
    }

    static bool IsLink(string path)
    {
        return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
    }

    static void Make(string folder, int files, string ending)
    {
        if (Directory.Exists(folder) || File.Exists(folder)) throw Refuse(folder + " exists: never somebody's own folder");
        var names = new List<string>();
        for (int i = 0; i < files; i++)
        {
            string name = "d" + i % 8 + "\\sample-" + i + "." + ending;
            Directory.CreateDirectory(Path.Combine(folder, "d" + i % 8));
            File.WriteAllBytes(Path.Combine(folder, name), Sample);
            names.Add(name);
        }
        File.WriteAllLines(Path.Combine(folder, Marker), names);
    }

    // The files this program made, checked one by one.
    static List<string> Ours(string folder)
    {
        string marker = Path.Combine(folder, Marker);
        if (!File.Exists(marker) || IsLink(folder) || IsLink(marker)) throw Refuse(folder + " isn't a folder made by `make`: nothing done");
        string root = Path.GetFullPath(folder).TrimEnd('\\') + "\\";
        var found = new List<string>();
        foreach (string name in File.ReadAllLines(marker))
        {
            string path = Path.GetFullPath(Path.Combine(folder, name));
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw Refuse(name + " leads out of the folder: nothing done");
            string parent = Path.GetDirectoryName(path);
            if (!File.Exists(path)) continue;
            if (IsLink(parent) || IsLink(path)) throw Refuse(name + " is a link: nothing done");
            found.Add(path);
        }
        return found;
    }

    static void Run(string folder, bool rename, int delay)
    {
        int done = 0;
        using (var random = RandomNumberGenerator.Create())
        {
            foreach (string path in Ours(folder))
            {
                if (new FileInfo(path).Length != Sample.Length) continue;
                var noise = new byte[Sample.Length];
                random.GetBytes(noise);
                using (var f = new FileStream(path, FileMode.Open, FileAccess.ReadWrite)) f.Write(noise, 0, noise.Length);
                if (rename) File.Move(path, path + ".mydmsim");
                Console.WriteLine(++done);
                Thread.Sleep(delay);
            }
        }
    }

    static int Whole(string folder)
    {
        int whole = 0;
        string sample = Convert.ToBase64String(Sample);
        foreach (string path in Ours(folder))
            if (Convert.ToBase64String(File.ReadAllBytes(path)) == sample) whole++;
        return whole;
    }

    static string Option(string[] args, string name, string otherwise)
    {
        int i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : otherwise;
    }

    static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: mydm-sim.exe make|run|count <folder> [--files 200] [--ending txt] [--how rename|rewrite] [--delay 50]");
            return 2;
        }
        try
        {
            switch (args[0])
            {
                case "make": Make(args[1], Math.Min(int.Parse(Option(args, "--files", "200")), 2000), Option(args, "--ending", "txt")); return 0;
                case "run": Run(args[1], Option(args, "--how", "rename") != "rewrite", int.Parse(Option(args, "--delay", "50"))); return 0;
                case "count": Console.WriteLine(Whole(args[1])); return 0;
                default: Console.Error.WriteLine("make, run or count"); return 2;
            }
        }
        catch (InvalidOperationException e)
        {
            Console.Error.WriteLine(e.Message);
            return 1;
        }
    }
}
