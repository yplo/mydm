# Ransomware protection

MyDM can watch Windows and Linux PCs for a program that destroys people's files one after the other,
end it, keep it from starting again and tell you. How it decides is in
[the design](design/ransomware-protection.md); the wire format is [contract §47](contracts/v1.md).

**It limits the damage, it doesn't prevent it.** A program has to destroy some files before it gives
itself away, usually some tens of files. Keep backups that a PC can't overwrite.

<!-- toc:begin -->
**Contents**

- [Turn it on](#turn-it-on)
- [What it looks for](#what-it-looks-for)
- [When a program is caught](#when-a-program-is-caught)
- [Incidents](#incidents)
- [After a real attack](#after-a-real-attack)
- [Limits](#limits)
<!-- toc:end -->

## Turn it on

1. Add the setting **Ransomware protection** to a policy and leave **What to do** at **Only report**.
   Assign it to a test group.
2. Look at **Security → Ransomware** for a week or two. If a program you trust shows up, such as a
   backup or an encryption tool, add it to **Allowed programs** by its SHA-256, publisher or path.
3. Change **What to do** to **Stop**. With **Only report at first for** you can skip this step: the
   device reports for that many days and stops programs after that. Nothing is allowed by itself at
   the end of those days.

## What it looks for

Writing many files fast and using much CPU describes a compiler, a photo converter and a backup as
well as ransomware. So MyDM adds up several signs, and by default stops a program only when files are
being destroyed, renamed to an unknown ending, or a decoy file was changed:

- contents replaced by scrambled data;
- many files with the same new ending;
- a changed decoy file;
- the same message left in many folders;
- many folders in a short time, high CPU use, a program in a folder the person can write to.

A program that is only fast and busy is **reported**. Turn on **Also act on speed and CPU use alone**
to stop those too. Expect it to end honest programs, so allow your backup, build and media tools
first.

**Only critical files count:** documents, tables, presentations, mail, pictures, recordings, drawings,
archives, databases, virtual disks, keys and password stores, also after a program renamed them.
Source code, build output, scripts, settings files (`.json`, `.xml`, `.ini`) and logs don't, so
compilers, formatters and `git` can rewrite them freely. Compilers and linkers
are left alone as well, if they are signed or from the Linux distribution and installed for the whole
PC, unless they scramble documents or change a decoy file. A program that destroys only source code is
therefore noticed only when it touches a decoy file. Keep code in version control on another machine.

Watched are people's home folders and the **Folders to watch as well**. Caches, browser profiles,
build folders and temporary folders are left out.

**Decoy files** (honeypots) are small hidden documents that MyDM puts where a program scanning for
files starts: in each person's home folder, in Desktop, Documents, Downloads, Music, Pictures and
Videos, and at the top of the **Folders to watch as well**. Each place has a few loose files and a
folder with some more. Their names, contents, sizes and dates are random and different on every
device, for example `01 Invoice Oakham 2021.pdf`, so ransomware can't recognise them. The names sort
to the front, so most programs meet them before real files; on Linux the order is up to the file
system. Nobody opens them, so a program that changes them is suspect, and three changed ones can be
enough to stop it.

People who show hidden files will see them, and nothing in the files says what they are. Tell your
helpdesk: `mydm-agent decoys`, run as administrator or root, lists the ones on a device. They go away
when the setting goes; one that was changed stays.

## When a program is caught

1. It is suspended, identified and ended, together with a script or program that keeps starting it.
2. With **Block the program afterwards** its file can't start again, and a copy of it is ended.
   Programs of the operating system and script interpreters are ended but not blocked, because other
   software needs them; the incident names the script.
3. With **Cut the device off from the network** only the MyDM server and the name and address servers
   stay reachable, for at most the time you set.
4. The incident reaches the server at once, or when the device is online again.

Programs the operating system can't run without are never ended. The incident then says
**Not stopped**: act yourself.

## Incidents

![An incident: a program from the Downloads folder ended and blocked, with what it did, the files it changed and the buttons to close, release or cut off](images/console-ransomware-incidents.png)

While an incident is open, every console page shows a warning to those who may see incidents. Under
**Security → Ransomware**, and on the device's page, each shows the program, why it was caught, some
of the files, the account and what was done. You can:

- say what it was (**It was ransomware**, **False alarm**, **It was a test**), which closes it, or
  **Reopen** it;
- **Release program** on that device after a false alarm. Protection leaves that program alone there
  from then on. To allow it everywhere, add it to the policy's **Allowed programs**;
- **Cut off from the network** or **Reconnect** the device.

Incidents hold file names and account names, which can be personal. Owner, Admin, Helpdesk and
Auditor see them (`ransomware.view`); Owner and Admin act on them (`ransomware.manage`). Resolved ones
are deleted after **Keep resolved ransomware incidents for** (365 days), open ones stay.

From the command line: `mydmctl ransomware list`, `resolve`, `reopen`, `release`, `isolate`,
`reconnect`. MyDM sends no e-mail yet; a monitoring system can poll
`GET /api/v1/ransomware/incidents?status=open`.

## After a real attack

1. Cut the device off, if the policy didn't.
2. Find how the program got there: the incident names its path, what started it and the account.
3. Reinstall the PC rather than cleaning it, and change the passwords used on it.
4. Restore the files from a backup made before the incident.

## Limits

- **Windows**: the events arrive up to about a second late. Contents of files on network shares
  can't be checked; their names and speed are.
- **Linux**: changes that other computers make to a network share aren't seen, and a rename alone
  isn't an event. Cutting off needs `nftables`.
- A program with administrator rights can stop the agent. [App control](APP-CONTROL.md) with an allow
  list keeps unknown programs from starting at all, and
  [agent protection](SERVICE-HARDENING.md#protecting-the-mydm-agent) makes the agent harder to stop.
- **Microsoft Defender controlled folder access** can be turned on in the same setting. It works only
  where Defender is the active antivirus.
- Windows 7 to 8.1, FreeBSD, Android and older agents report the setting as unsupported.
