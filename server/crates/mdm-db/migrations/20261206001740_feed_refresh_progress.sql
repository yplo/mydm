-- Feed refresh progress and public feed presets (docs/design/app-lifecycle-and-internal-app-store.md,
-- "Feed refresh"; owner's request, 6 Dec 2026).
--
-- feed_indexes: when staging started the refresh it is running and how far it got (phase, bytes
-- read, packages stored), so the console can show a refresh in progress. Both are cleared when the
-- refresh ends; older staging versions never set them, which reads as "not running".
ALTER TABLE feed_indexes ADD COLUMN started_at timestamptz;
ALTER TABLE feed_indexes ADD COLUMN progress jsonb;

-- Feeds added from a preset are public repositories: mark the ones an existing installation added
-- (same kind and address as a preset, no credential, visibility still worked out) as public, as new
-- installations and the console's preset form now do. An admin's own choice is left alone.
UPDATE app_feeds f SET visibility = 'public'
  FROM (VALUES
  ('alpine', 'https://dl-cdn.alpinelinux.org/alpine/edge/community'),
  ('alpine', 'https://dl-cdn.alpinelinux.org/alpine/edge/main'),
  ('alpine', 'https://dl-cdn.alpinelinux.org/alpine/v3.22/community'),
  ('alpine', 'https://dl-cdn.alpinelinux.org/alpine/v3.22/main'),
  ('alpine', 'https://dl-cdn.alpinelinux.org/alpine/v3.23/community'),
  ('alpine', 'https://dl-cdn.alpinelinux.org/alpine/v3.23/main'),
  ('apt', 'https://archive.ubuntu.com/ubuntu'),
  ('apt', 'https://deb.debian.org/debian'),
  ('apt', 'https://dl.google.com/linux/chrome/deb'),
  ('apt', 'https://download.docker.com/linux/debian'),
  ('apt', 'https://download.docker.com/linux/ubuntu'),
  ('apt', 'https://packages.microsoft.com/debian/12/prod'),
  ('apt', 'https://packages.microsoft.com/repos/code'),
  ('apt', 'https://packages.microsoft.com/ubuntu/24.04/prod'),
  ('apt', 'https://security.debian.org/debian-security'),
  ('apt', 'https://security.ubuntu.com/ubuntu'),
  ('fdroid', 'https://f-droid.org/repo'),
  ('nuget_v2', 'https://community.chocolatey.org/api/v2/'),
  ('rpm', 'https://dl.fedoraproject.org/pub/epel/10/Everything/x86_64/'),
  ('rpm', 'https://dl.fedoraproject.org/pub/epel/9/Everything/x86_64/'),
  ('rpm', 'https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os/'),
  ('rpm', 'https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Everything/x86_64/os/'),
  ('rpm', 'https://dl.fedoraproject.org/pub/fedora/linux/updates/44/Everything/x86_64/'),
  ('rpm', 'https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/'),
  ('rpm', 'https://dl.google.com/linux/chrome/rpm/stable/x86_64/'),
  ('rpm', 'https://dl.rockylinux.org/pub/rocky/8/AppStream/x86_64/os/'),
  ('rpm', 'https://dl.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/'),
  ('rpm', 'https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/'),
  ('rpm', 'https://packages.microsoft.com/rhel/9/prod/'),
  ('rpm', 'https://repo.almalinux.org/almalinux/9/AppStream/x86_64/os/'),
  ('rpm', 'https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/'),
  ('winget_github', 'https://github.com/microsoft/winget-pkgs')
  ) AS p(kind, url)
 WHERE f.visibility IS NULL AND f.credential_enc IS NULL AND f.kind = p.kind
   AND rtrim(f.url, '/') = rtrim(p.url, '/');
