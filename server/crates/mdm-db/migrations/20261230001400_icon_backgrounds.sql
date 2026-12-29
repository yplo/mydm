-- Icons on a solid background (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec:
-- substitute icons"): whether an icon is a full tile of one colour or a picture without transparent
-- parts. Measured once with its size; empty: not looked at yet.
ALTER TABLE icon_sizes ADD COLUMN solid boolean;
