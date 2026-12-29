# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: a StatusNotifierWatcher that forgets the first icon registered with it, for 55 seconds
(server/deploy/lab-linux-tray-panel-test.sh). Prints a line for each registration."""
import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

NAME = "org.kde.StatusNotifierWatcher"
DBusGMainLoop(set_as_default=True)
items = []
calls = 0


class Watcher(dbus.service.Object):
    @dbus.service.method(NAME, in_signature="s", sender_keyword="sender")
    def RegisterStatusNotifierItem(self, item, sender=None):
        global calls
        calls += 1
        print("registered", item, flush=True)
        if calls > 1:
            items.append(f"{item}/StatusNotifierItem")

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, _interface, name):
        if name == "RegisteredStatusNotifierItems":
            return dbus.Array(items, signature="s")
        return name == "IsStatusNotifierHostRegistered"


bus = dbus.SessionBus()
watcher = Watcher(dbus.service.BusName(NAME, bus), "/StatusNotifierWatcher")
loop = GLib.MainLoop()
GLib.timeout_add_seconds(55, loop.quit)
loop.run()
