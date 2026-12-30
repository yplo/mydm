#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: answers agent_local@1 on a Unix socket with a fixed, enrolled status, so the tray can be
shown on a desktop container without an enrolled agent (agent/packaging/tray-desktop.sh). The tray
talks to it through MDM_AGENT_SOCKET. install_app turns the offered app into "installing" with download progress, then
"installed" a few seconds later, as the real agent would after its round. admin_request is
"requested", then "granted" 5 seconds later (as if an admin approved); admin_end gives it back.
With MDM_ICON_PACK (a file of ui/assets/icon-packs) it also answers store_icon, and with MDM_APP_ICONS (a
folder with <id>.png) it gives the apps their own icons first, as pictures for the guides must have."""
import base64, json, os, socket, sys, threading, time, uuid
from datetime import datetime, timedelta, timezone

PATH = sys.argv[1] if len(sys.argv) > 1 else '/tmp/mdm-agent.sock'
now = lambda: datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
apps = [
    {'id': 'mydm-lab-app', 'name': 'MyDM Lab App', 'version': '1.0.0', 'installed_version': None,
     'state': 'available', 'detail': None},
    {'id': 'htop', 'name': 'htop', 'version': '3.3.0', 'installed_version': '3.3.0',
     'state': 'installed', 'detail': None},
]
# More made-up entries, for screenshots of the store (FAKE_STORE=1).
if os.environ.get('FAKE_STORE'):
    apps[0] = {'id': 'keepassxc', 'name': 'KeePassXC', 'version': '2.7.10', 'installed_version': None,
               'state': 'available', 'detail': None, 'category': 'Security', 'publisher': 'KeePassXC Team',
               'description': 'Keeps passwords in an encrypted file.'}
    apps[1].update(category='Utilities', publisher='htop dev team',
                   description='Shows running processes and what they use.')
    for name, version, have, category, publisher, description in [
            ('LibreOffice', '25.8.4', None, 'Office', 'The Document Foundation',
             'Documents, spreadsheets and presentations.'),
            ('GIMP', '3.0.6', '3.0.4', 'Graphics', 'The GIMP Team', 'Edit photos and draw pictures.'),
            ('Firefox', '146.0', None, 'Internet', 'Mozilla', 'Web browser.'),
            ('Thunderbird', '146.0', '146.0', 'Communication', 'Mozilla', 'Mail, calendar and contacts.'),
            ('Geany', '2.1', None, 'Development', 'The Geany contributors', 'Code editor.'),
            ('VLC', '3.0.21', '3.0.21', 'Media', 'VideoLAN', 'Plays video and music files.')]:
        apps.append({'id': name.lower().replace(' ', '-'), 'name': name, 'version': version,
                     'installed_version': have, 'detail': None, 'category': category,
                     'publisher': publisher, 'description': description,
                     'state': 'available' if not have else
                     'installed' if have == version else 'update_available'})
if os.environ.get('MDM_APP_ICONS'):
    for a in apps:
        a['has_icon'] = os.path.isfile(os.path.join(os.environ['MDM_APP_ICONS'], a['id'] + '.png'))
# FAKE_REQUIRED=1: the organization installs two of them.
if os.environ.get('FAKE_REQUIRED'):
    for a in apps:
        a['required'] = a['name'] in ('htop', apps[0]['name'])
# FAKE_RESTART=1: the lab app is installed and waits for a restart (Restart now asks twice).
if os.environ.get('FAKE_RESTART'):
    apps[0].update(state='installing', restart='finish')


def store_page(req):
    words = (req.get('query') or '').lower().split()
    match = [a for a in apps if all(w in a['name'].lower() for w in words)]
    names = sorted({a['category'] for a in match if a.get('category')})
    categories = [{'name': n, 'count': sum(a.get('category') == n for a in match)} for n in names]
    if req.get('category'):
        match = [a for a in match if a.get('category') == req['category']]
    kinds = {'all': match, 'installed': [a for a in match if a['installed_version']],
             'available': [a for a in match if not a['installed_version']],
             'updates': [a for a in match if a['state'] == 'update_available']}
    shown = kinds.get(req.get('filter') or 'all', match)
    at = req.get('offset') or 0
    return {'total': len(shown), 'offset': at, 'apps': shown[at:at + (req.get('limit') or 48)],
            'counts': {k: len(v) for k, v in kinds.items()}, 'categories': categories,
            'unapproved_allowed': bool(os.environ.get('FAKE_STORE')), 'icon_set': 'gnome'}


# Unapproved apps (FAKE_STORE=1), 120 of them so the list loads in pages.
FEED = '01a21df1-0000-7000-8000-0000000000fe'
catalog = [{'feed_id': FEED, 'package_id': f'sample-{i}', 'name': f'Sample app {i}', 'version': f'1.{i}',
            'publisher': 'Example Ltd', 'description': 'Not approved for this device.',
            'source': 'Debian'} for i in range(1, 121)]
for i, (state, note) in enumerate([('pending', None), ('approved', None), ('denied', 'Use GIMP instead.')]):
    catalog[i]['request'] = {'id': str(uuid.uuid4()), 'state': state, 'requested_at': now(), 'note': note}


def catalog_page(req):
    words = (req.get('query') or '').lower().split()
    match = [a for a in catalog if all(w in a['name'].lower() for w in words)]
    at = req.get('offset') or 0
    return {'total': len(match), 'offset': at, 'items': match[at:at + (req.get('limit') or 48)]}


def ask_for(package):
    for a in catalog:
        if a['package_id'] == (package or {}).get('package_id'):
            a['request'] = {'id': str(uuid.uuid4()), 'state': 'pending', 'requested_at': now()}
            return True
    return False


settings = [
    {'type': t, 'id': 'default', 'state': 'compliant', 'detail': None}
    for t in ['desktop.firewall@1', 'desktop.password@1', 'desktop.screen_lock@1',
              'desktop.ca_certificates@1', 'desktop.credential_rotation@1', 'linux.sysctl@1']
]


ROUND = {'number': 1, 'step': 'apps', 'checked_at': now(), 'changes': 0, 'finished_at': now()}


def ask_round():
    """One round of three seconds; MYDM_FAKE_ROUND=unreachable lets it fail."""
    if 'finished_at' not in ROUND:
        return {'started': False, 'detail': 'a sync is already running', 'refused': 'running',
                'round': ROUND['number']}
    n = ROUND['number'] + 1
    ROUND.clear()
    ROUND.update(number=n, step='contacting', started_at=now())

    def run():
        time.sleep(1.5)
        error = os.environ.get('MYDM_FAKE_ROUND')
        if error:
            ROUND.update(error=error, finished_at=now())
            return
        ROUND['step'] = 'policy'
        time.sleep(1.5)
        ROUND.update(step='apps', checked_at=now(), changes=int(os.environ.get('MYDM_FAKE_CHANGES', 0)),
                     finished_at=now())

    threading.Thread(target=run, daemon=True).start()
    return {'started': True, 'round': n}


def status():
    return {'agent_version': '0.3.1', 'enrolled': True, 'server': 'https://mdm.lab:8443',
            'device_id': '01a21df1-0000-7000-8000-00000000a11c', 'groups': 1,
            'policy_revision': 'bcc2dd10fb99', 'last_sync': now(), 'last_error': None,
            'syncing': 'finished_at' not in ROUND, 'round': dict(ROUND), 'compliance': 'compliant', 'checked_at': now(),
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


def history():
    """Changes of the last year, newest first (contract §72)."""
    def e(ago, action, app_id, name, **more):
        at = datetime.now(timezone.utc) - timedelta(minutes=ago)
        return dict(at=at.isoformat().replace('+00:00', 'Z'), action=action, id=app_id, name=name, **more)
    day = 24 * 60
    return [
        e(12, 'updated', 'thunderbird', 'Thunderbird', version='146.0', from_version='145.0.2', required=True),
        e(55, 'installed', 'htop', 'htop', version='3.3.0'),
        e(day + 30, 'failed', apps[0]['id'], apps[0]['name'], version=apps[0]['version'],
          detail='No space left on device (os error 28)'),
        e(day + 200, 'updated', 'vlc', 'VLC', version='3.0.21', from_version='3.0.20'),
        e(6 * day, 'removed', 'geany', 'Geany', version='2.0'),
        e(40 * day, 'updated', 'firmware:sample', 'System Firmware', version='1.24', from_version='1.22',
          kind='firmware', icon='firmware', required=True),
        e(120 * day, 'installed', 'geany', 'Geany', version='2.0'),
        e(300 * day, 'installed', 'gimp', 'GIMP', version='3.0.4'),
    ]


def icon(app_id):
    """A picture of the icon package (docs/design/icon-styles.md, "Packages"), or the app's own."""
    own = os.path.join(os.environ.get('MDM_APP_ICONS') or '/nonexistent', os.path.basename(app_id) + '.png')
    if os.path.isfile(own):
        return {'media_type': 'image/png', 'data': base64.b64encode(open(own, 'rb').read()).decode()}
    pack = os.environ.get('MDM_ICON_PACK')
    if not pack:
        return None
    known = {'firefox': 'internet', 'thunderbird': 'communication', 'vlc': 'media', 'geany': 'development', 'htop': 'utilities', 'libreoffice': 'office', 'gimp': 'graphics',
             'mydm-lab-app': 'apps', **{e['id']: e['icon'] for e in history() if 'icon' in e}}
    kind = app_id[5:] if app_id.startswith('kind:') else known.get(app_id)
    data = open(pack, 'rb').read()
    n = int.from_bytes(data[11:15], 'little')
    at = json.loads(data[15:15 + n])['icons'].get(kind)
    if not at:
        return None
    first = 15 + n + at[0]
    return {'media_type': 'image/png', 'data': base64.b64encode(data[first:first + at[1]]).decode()}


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
            r['sync'] = ask_round()
        elif op == 'install_app':
            a = install(req.get('id'))
            r.update({'install': a} if a else
                     {'error': {'code': 'not_offered', 'message': "this app isn't offered on this device"}})
        elif op == 'store_list':
            r['store'] = store_page(req)
        elif op == 'restart_now':
            if not req.get('others_ok'):
                r['error'] = {'code': 'others', 'message': 'somebody else is signed in too'}
        elif op == 'store_catalog':
            r['catalog'] = catalog_page(req)
        elif op == 'store_request':
            if not ask_for(req.get('package')):
                r['error'] = {'code': 'not_found', 'message': 'no such app'}
        elif op == 'store_history':
            q = (req.get('query') or '').lower()
            hits = [e for e in history() if q in e['name'].lower()]
            o, n = req.get('offset') or 0, req.get('limit') or 50
            r['history'] = {'total': len(hits), 'offset': o, 'items': hits[o:o + n], 'days': 365}
        elif op == 'store_icon':
            found = icon(req.get('id') or '')
            r.update({'icon': found} if found else {'error': {'code': 'not_found', 'message': 'no icon'}})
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
