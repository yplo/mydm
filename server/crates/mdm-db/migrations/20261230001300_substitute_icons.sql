-- Substitute app icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec:
-- substitute icons"): the bundled icon (its key in schema/app-logos) an app shows, while
-- better_icon_sha256 is that picture. Empty: its own icon, a better real one, or none.
ALTER TABLE apps ADD COLUMN substitute_icon text;
