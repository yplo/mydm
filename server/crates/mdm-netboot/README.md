# mdm-netboot: network boot

The pieces of network installs: a TFTP server for the netboot.xyz loaders and the generated menus, ISO 9660 and UDF readers to serve files straight out of install images, processor architecture detection and fit, and rendering of iPXE menus, Ubuntu autoinstall, Rocky kickstart and Windows `unattend.xml` / first-boot scripts. Served by `mdm-device` under `/boot/v1`.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-device`, `mdm-api`.

```sh
cd server
cargo test -p mdm-netboot
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `arch.rs` | Processor architectures in network boot (PLAN.md, "Network boot installs and recovery": architectures). |
| `debian.rs` | Debian over the network from its installation ISO: the boot script, the preseed answer file and the two scripts the installer runs (docs/design/network-boot-installs-and-recovery-pxe.md, "Debian"). |
| `iso.rs` | Read single files out of an ISO 9660 image (with Rock Ridge and Joliet names), so a vendor ISO uploaded once to the content store serves its kernel, initrd and package tree by path (PLAN.md, Network boot installs and recovery: Boot images). |
| `lib.rs` | Network boot installs and recovery (PLAN.md, Network boot installs and recovery (PXE)): the TFTP server that hands netboot.xyz loaders and the generated iPXE files to PXE clients, a reader for files inside vendor ISOs, and the iPXE scripts … |
| `media.rs` | One reader for installation media: ISO 9660 (Linux media) or UDF (Windows media), picked by what the image holds. |
| `render.rs` | iPXE scripts and installer answer files for network installs (PLAN.md, Network boot installs and recovery: Boot chain, What the MDM menu decides, Answer files per OS). |
| `tftp.rs` | Read-only TFTP server for network boot (RFC 1350, with the blksize, tsize and timeout options of RFC 2347–2349): sends netboot.xyz loaders and the generated iPXE files (PLAN.md, Network boot installs and recovery: Boot chain). |
| `udf.rs` | Read single files out of a UDF image (Windows installation media, made with `oscdimg -u2`: UDF 1.02 beside a stub ISO 9660 tree), so `bootmgr`, `boot/bcd`, `boot/boot.sdi`, `sources/boot.wim` and `sources/install.wim` are served straight … |
<!-- modules:end -->
