// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * What the secure hardware says about how the phone started: the {@code RootOfTrust} of an Android
 * key attestation (certificate extension 1.3.6.1.4.1.11129.2.1.17). The phone asks its own hardware
 * and reads the answer itself, so this tells an honest phone's state; it proves nothing to a server.
 */
public final class KeyAttestation {
    public static final String OID = "1.3.6.1.4.1.11129.2.1.17";
    private static final int ROOT_OF_TRUST = 704;
    private static final String[] STATES = {"green", "yellow", "orange", "red"};

    /** {@code green}, {@code yellow}, {@code orange} or {@code red}. */
    public final String verifiedState;
    public final boolean bootloaderLocked;

    private KeyAttestation(String verifiedState, boolean bootloaderLocked) {
        this.verifiedState = verifiedState;
        this.bootloaderLocked = bootloaderLocked;
    }

    /**
     * Reads a chain ({@code chain.get(0)}: the attested key's certificate) after checking that each
     * certificate is signed by the next. Null when the hardware says nothing about the start.
     */
    public static KeyAttestation of(List<X509Certificate> chain) throws GeneralSecurityException {
        if (chain.isEmpty()) return null;
        for (int i = 0; i + 1 < chain.size(); i++) chain.get(i).verify(chain.get(i + 1).getPublicKey());
        byte[] ext = chain.get(0).getExtensionValue(OID);
        return ext == null ? null : parse(new Der(ext, 0, ext.length).next().bytes());
    }

    /** The {@code KeyDescription}; only what the hardware itself enforces counts, not Android's word. */
    static KeyAttestation parse(byte[] description) {
        try {
            Der d = new Der(description, 0, description.length).next();
            // attestationVersion, its security level, keymint version, its level, challenge, uniqueId,
            // softwareEnforced, hardwareEnforced
            for (int i = 0; i < 7; i++) d.next();
            Der hardware = d.next();
            while (hardware.more()) {
                Der field = hardware.next();
                if (field.tag != ROOT_OF_TRUST) continue;
                Der root = field.next();
                root.next(); // verifiedBootKey
                boolean locked = root.next().bytes()[0] != 0;
                int state = root.next().bytes()[0];
                return state < 0 || state >= STATES.length ? null : new KeyAttestation(STATES[state], locked);
            }
            return null;
        } catch (RuntimeException e) {
            return null; // not the format we know
        }
    }

    /** Just enough DER: the elements inside a range, with tag numbers above 30. */
    private static final class Der {
        private final byte[] b;
        private int at;
        private final int end;
        int tag;

        Der(byte[] b, int at, int end) {
            if (at < 0 || end < at || end > b.length) throw new IllegalArgumentException("DER length");
            this.b = b;
            this.at = at;
            this.end = end;
        }

        boolean more() {
            return at < end;
        }

        byte[] bytes() {
            return java.util.Arrays.copyOfRange(b, at, end);
        }

        private int read() {
            if (at >= end) throw new IllegalArgumentException("DER ends early");
            return b[at++] & 0xff;
        }

        /** The next element's content; its tag number in {@link #tag}. */
        Der next() {
            int number = read() & 0x1f;
            if (number == 0x1f) {
                number = 0;
                int x;
                do {
                    x = read();
                    if (number > 0xffff) throw new IllegalArgumentException("DER tag");
                    number = number << 7 | x & 0x7f;
                } while ((x & 0x80) != 0);
            }
            int length = read();
            if (length >= 0x80) {
                int count = length & 0x7f;
                if (count == 0 || count > 3) throw new IllegalArgumentException("DER length");
                length = 0;
                while (count-- > 0) length = length << 8 | read();
            }
            if (length > end - at) throw new IllegalArgumentException("DER length");
            Der inner = new Der(b, at, at + length);
            inner.tag = number;
            at += length;
            return inner;
        }
    }
}
