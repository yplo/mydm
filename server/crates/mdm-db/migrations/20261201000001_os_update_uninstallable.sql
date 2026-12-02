-- Rolling back Windows updates through the built-in WSUS endpoint: whether Windows Update can
-- remove an update. NULL until the endpoint has looked at its metadata. Expand only.
ALTER TABLE os_updates ADD COLUMN uninstallable boolean;
