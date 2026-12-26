# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""One page of the tray (the App Store or the MyDM window) in a window of its own, for Linux desktops
without a web browser (`crate::open_page`). It uses the desktop's own GTK and WebKitGTK, which GNOME
desktops bring along. The address comes on standard input, since it carries a one-time token and a
command line is visible to every account. Arguments: the program name the desktop knows the window
by (its .desktop file) and the title."""
import sys
from urllib.parse import urlsplit

import gi

gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
try:
    gi.require_version("WebKit2", "4.1")
except ValueError:
    gi.require_version("WebKit2", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk, WebKit2

url = sys.stdin.readline().strip()
name, title = sys.argv[1], sys.argv[2]
home = urlsplit(url).netloc
GLib.set_prgname(name)
Gdk.set_program_class(name)
if not Gtk.init_check(None)[0]:
    sys.exit("no display")

window = Gtk.Window(title=title, default_width=1100, default_height=760, icon_name="mydm")
# Nothing is kept: no cookies, cache or history on disk.
view = WebKit2.WebView(web_context=WebKit2.WebContext.new_ephemeral())


def decide(_view, decision, kind):
    if kind == WebKit2.PolicyDecisionType.RESPONSE:
        return False
    action = decision.get_navigation_action()
    target = action.get_request().get_uri()
    new_window = kind == WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION
    if urlsplit(target).netloc == home and not new_window:
        return False
    # Everything else belongs to the person's browser or mail app, and only after a click.
    decision.ignore()
    if action.is_user_gesture() and urlsplit(target).scheme in ("https", "mailto", "tel"):
        try:
            Gio.AppInfo.launch_default_for_uri(target, None)
        except GLib.Error as e:
            print(e.message, file=sys.stderr)
    return True


view.connect("decide-policy", decide)
view.connect("context-menu", lambda *_: True)
view.connect("notify::title", lambda v, _: window.set_title(v.get_title() or title))
window.connect("destroy", Gtk.main_quit)
window.add(view)
view.load_uri(url)
window.show_all()
window.present()
Gtk.main()
