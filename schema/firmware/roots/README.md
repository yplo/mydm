# Firmware signing roots

The root certificates of the Linux Vendor Firmware Service (LVFS). MyDM accepts a firmware list or an uploaded firmware file only when its signature chains to `lvfs-ca.cer` (`mdm_feeds::lvfs`). Security path: a certificate is added, replaced or removed here only with the owner's agreement.

| File | Subject | Valid | SHA-256 of the certificate | Used |
| --- | --- | --- | --- | --- |
| `lvfs-ca.cer` | `CN=LVFS CA, O=Linux Vendor Firmware Project` (RSA) | 1 Aug 2017 to 1 Aug 2047 | `c4dee98e36f76a4b2e586fb07c802b96651a25cc50990e20cf70c000c43d39e4` | Yes |
| `lvfs-ca-2025pq.cer` | `O=Linux Vendor Firmware Project, CN=LVFS CA 2025PQ` (ML-DSA-87) | 16 Jan 2025 to 16 Jan 2060 | `7bfa52e2e8f8bbcef0c1e8b96815f58eee067dd28c46e48a48c40b7219478639` | Not yet: kept for when MyDM checks ML-DSA signatures of the LVFS |

**Source:** `data/pki/LVFS-CA.pem` and `data/pki/LVFS-CA-2025PQ.pem` of [github.com/fwupd/fwupd](https://github.com/fwupd/fwupd/tree/main/data/pki), branch `main`, downloaded on 24 Dec 2026 and converted from PEM to DER. SHA-256 of the downloaded files: `6b46718d04424994c07a2b158680b47c354c019d62cfaeec6745c8753c3b1321` and `a140d047f7763e5a3a2646898752c79a4db7f071451e0fcc98c2cfce37b0c814`.

**Second source:** the same two files, byte for byte, are in `/etc/pki/fwupd-metadata/` of Debian 13's package `fwupd` 2.0.20-1~deb13u1, downloaded with apt's signature check the same day.
