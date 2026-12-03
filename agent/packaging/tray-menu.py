# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: list the tray's dbusmenu items, or click one by label (python3 menu.py [label])."""
import re, subprocess, sys


def send(*args):
    return subprocess.run(['dbus-send', '--session', '--print-reply'] + list(args),
                          capture_output=True, text=True).stdout


names = send('--dest=org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus.ListNames')
svc = re.search(r"org\.kde\.StatusNotifierItem-[0-9]+-[0-9]+", names).group(0)
lay = send('--dest=' + svc, '/MenuBar', 'com.canonical.dbusmenu.GetLayout',
           'int32:0', 'int32:-1', 'array:string:label')
# Each item: "int32 <id>" followed (within its properties) by "string "label"" ... "string "<text>"".
items = re.findall(r'int32 (\d+)\s+array \[\s+dict entry\(\s+string "label"\s+variant\s+string "([^"]*)"', lay)
if len(sys.argv) < 2:
    for i, l in items:
        print(i, l)
    sys.exit()
want = sys.argv[1]
for i, l in items:
    if l == want or l.replace('_', '') == want:
        out = send('--dest=' + svc, '/MenuBar', 'com.canonical.dbusmenu.Event', 'int32:' + i,
                   'string:clicked', 'variant:int32:0', 'uint32:0')
        print('clicked', i, l)
        break
else:
    print('no item', repr(want))
