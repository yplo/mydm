#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: answers agent_local@1 on a Unix socket with a fixed, enrolled status, so the tray can be
shown on a desktop container without an enrolled agent (agent/packaging/tray-desktop.sh). The tray
talks to it through MDM_AGENT_SOCKET. install_app turns the offered app into "installing" with download progress, then
"installed" a few seconds later, as the real agent would after its round. admin_request is
"requested", then "granted" 5 seconds later (as if an admin approved); admin_end gives it back."""
import json, os, socket, sys, threading, time, uuid
from datetime import datetime, timedelta, timezone

PATH = sys.argv[1] if len(sys.argv) > 1 else '/tmp/mdm-agent.sock'
now = lambda: datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
apps = [
    {'id': 'mydm-lab-app', 'name': 'MyDM Lab App', 'version': '1.0.0', 'installed_version': None,
     'state': 'available', 'detail': None},
    {'id': 'htop', 'name': 'htop', 'version': '3.3.0', 'installed_version': '3.3.0',
     'state': 'installed', 'detail': None},
]
settings = [
    {'type': t, 'id': 'default', 'state': 'compliant', 'detail': None}
    for t in ['desktop.firewall@1', 'desktop.password@1', 'desktop.screen_lock@1',
              'desktop.ca_certificates@1', 'desktop.credential_rotation@1', 'linux.sysctl@1']
]


def status():
    return {'agent_version': '0.3.1', 'enrolled': True, 'server': 'https://mdm.lab:8443',
            'device_id': '01a21df1-0000-7000-8000-00000000a11c', 'groups': 1,
            'policy_revision': 'bcc2dd10fb99', 'last_sync': now(), 'last_error': None,
            'syncing': False, 'compliance': 'compliant', 'checked_at': now(),
            'settings': settings,
            'ui': {'show_sync_button': True, 'show_settings': 'basic',
                   'support_contact': 'IT help desk, ext. 4357', 'show_app_store': True},
            'apps': apps,
            'helpdesk': {'name': 'IT Service Desk', 'phone': '+65 6123 4357',
                         'email': 'help@example.com', 'website': 'https://help.example.com',
                         'hours': 'Mon-Fri 8:00-18:00'}}


admin = {'available': True, 'account': 'lab', 'already_admin': False, 'default_minutes': 60,
         'max_minutes': 240, 'require_reason': True, 'auto_approve': False,
         'auto_approve_max_minutes': 0, 'current': None}


def admin_request(minutes, reason):
    c = admin['current']
    if c and c['state'] in ('requested', 'granted'):
        return None
    c = admin['current'] = {'request_id': str(uuid.uuid4()), 'state': 'requested',
                            'minutes': minutes or 60, 'reason': reason, 'requested_at': now()}

    def approve():
        time.sleep(5)
        if c['state'] == 'requested':
            t = datetime.now(timezone.utc)
            c.update(state='granted', granted_at=now(), approval='admin',
                     expires_at=(t + timedelta(minutes=c['minutes'])).isoformat().replace('+00:00', 'Z'))
    threading.Thread(target=approve, daemon=True).start()
    return admin


def admin_end():
    c = admin['current']
    if c and c['state'] == 'granted':
        c.update(state='removed', removed_reason='ended')
    elif c and c['state'] == 'requested':
        c['state'] = 'cancelled'
    return admin


def install(app_id):
    for a in apps:
        if a['id'] == app_id and a['state'] in ('available', 'update_available', 'failed'):
            a['state'] = 'installing'
            a['progress'] = {'phase': 'queued', 'done_bytes': 0}

            # As the real agent reports it: queued, the download (FAKE_DOWNLOAD_SECS, default 40,
            # long enough for screenshots of the bar), checking the hash, the installer, done.
            def done():
                time.sleep(2)
                total, secs = 48_600_000, float(os.environ.get('FAKE_DOWNLOAD_SECS', '40'))
                start = time.time()
                while time.time() - start < secs:
                    a['progress'] = {'phase': 'downloading', 'total_bytes': total,
                                     'done_bytes': int(total * (time.time() - start) / secs)}
                    time.sleep(0.5)
                a['progress'] = {'phase': 'verifying', 'done_bytes': total, 'total_bytes': total}
                time.sleep(2)
                a['progress'] = {'phase': 'installing', 'done_bytes': total, 'total_bytes': total}
                time.sleep(4)
                a.pop('progress', None)
                a['state'], a['installed_version'] = 'installed', a['version']
            threading.Thread(target=done, daemon=True).start()
            return {'queued': True}
    return None


def serve(conn):
    f = conn.makefile('rw')
    for line in f:
        try:
            req = json.loads(line)
        except ValueError:
            req = {}
        op, r = req.get('op'), {'v': 1}
        if op == 'hello':
            r['hello'] = {'versions': [1], 'agent_version': '0.3.1'}
        elif op == 'status':
            r['status'] = status()
        elif op == 'sync_now':
            r['sync'] = {'started': True}
        elif op == 'install_app':
            a = install(req.get('id'))
            r.update({'install': a} if a else
                     {'error': {'code': 'not_offered', 'message': "this app isn't offered on this device"}})
        elif op == 'store_list':
            have = [a for a in apps if a['installed_version']]
            r['store'] = {'total': len(apps), 'offset': 0, 'apps': apps,
                          'counts': {'all': len(apps), 'installed': len(have),
                                     'available': len(apps) - len(have), 'updates': 0}}
        elif op == 'admin_status':
            r['admin'] = admin
        elif op == 'admin_request':
            a = admin_request(req.get('minutes'), req.get('reason'))
            r.update({'admin': a} if a else
                     {'error': {'code': 'already_requested', 'message': 'a request is open already'}})
        elif op == 'admin_end':
            r['admin'] = admin_end()
        else:
            r['error'] = {'code': 'unsupported', 'message': 'unknown operation'}
        f.write(json.dumps(r) + '\n')
        f.flush()


if os.path.exists(PATH):
    os.remove(PATH)
s = socket.socket(socket.AF_UNIX)
s.bind(PATH)
s.listen(8)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
