-- Processor architecture of a network boot image (PLAN.md "Network boot installs and recovery
-- (PXE)": architectures). Expand-only: a nullable column; NULL means "not recorded" (images added
-- before this), which every machine may boot, as before. Values: x86_64, aarch64, i686.
ALTER TABLE boot_images ADD COLUMN arch text
    CHECK (arch IS NULL OR arch IN ('x86_64', 'aarch64', 'i686'));
