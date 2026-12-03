// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONException;
import com.github.openjson.JSONObject;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Signed envelope {@code envelope@1} (docs/contracts/v1.md §3). The payload is carried as the exact
 * bytes that were signed; verification checks those bytes, then they are parsed with must-ignore
 * rules.
 */
public final class Envelope {
    public static final String FORMAT = "envelope@1";

    public final String format;
    public final String type;
    public final String kid;
    public final String payload;
    public final String sig;

    public Envelope(String format, String type, String kid, String payload, String sig) {
        this.format = format;
        this.type = type;
        this.kid = kid;
        this.payload = payload;
        this.sig = sig;
    }

    public static Envelope fromJson(JSONObject o) throws VerifyException {
        try {
            return new Envelope(o.getString("format"), o.getString("type"), o.getString("kid"),
                    o.getString("payload"), o.getString("sig"));
        } catch (JSONException e) {
            throw new VerifyException(VerifyException.Code.ENCODING, "not an envelope: " + e.getMessage());
        }
    }

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        o.put("format", format);
        o.put("type", type);
        o.put("kid", kid);
        o.put("payload", payload);
        o.put("sig", sig);
        return o;
    }

    public byte[] payloadBytes() throws VerifyException {
        try {
            return B64.decode(payload);
        } catch (IllegalArgumentException e) {
            throw new VerifyException(VerifyException.Code.ENCODING, "payload");
        }
    }

    public String payloadSha256() throws VerifyException {
        return B64.sha256Hex(payloadBytes());
    }

    static byte[] signedMessage(String type, String kid, byte[] payload) {
        ByteArrayOutputStream m = new ByteArrayOutputStream(payload.length + 64);
        byte[] head = (FORMAT + "\n" + type + "\n" + kid + "\n").getBytes(StandardCharsets.UTF_8);
        m.write(head, 0, head.length);
        m.write(payload, 0, payload.length);
        return m.toByteArray();
    }

    /** Checks format and signature with one public key; returns the payload bytes. */
    public byte[] verifyWith(byte[] publicKey) throws VerifyException {
        if (!FORMAT.equals(format)) {
            throw new VerifyException(VerifyException.Code.UNSUPPORTED_FORMAT, format);
        }
        byte[] body = payloadBytes();
        byte[] s;
        try {
            s = B64.decode(sig);
        } catch (IllegalArgumentException e) {
            throw new VerifyException(VerifyException.Code.ENCODING, "sig");
        }
        if (s.length != 64 || publicKey.length != 32) {
            throw new VerifyException(VerifyException.Code.ENCODING, "sig or key length");
        }
        Ed25519Signer v = new Ed25519Signer();
        try {
            v.init(false, new Ed25519PublicKeyParameters(publicKey, 0));
        } catch (IllegalArgumentException e) {
            throw new VerifyException(VerifyException.Code.ENCODING, "public key");
        }
        byte[] msg = signedMessage(type, kid, body);
        v.update(msg, 0, msg.length);
        if (!v.verifySignature(s)) {
            throw new VerifyException(VerifyException.Code.BAD_SIGNATURE, "signature does not verify");
        }
        return body;
    }

    /** Sign canonical bytes (tests and tools only; devices never sign envelopes). */
    public static Envelope sign(String type, String kid, byte[] seed32, byte[] payload) {
        Ed25519Signer s = new Ed25519Signer();
        s.init(true, new Ed25519PrivateKeyParameters(seed32, 0));
        byte[] msg = signedMessage(type, kid, payload);
        s.update(msg, 0, msg.length);
        return new Envelope(FORMAT, type, kid, B64.encode(payload), B64.encode(s.generateSignature()));
    }

    public static JSONObject parse(byte[] payload) throws VerifyException {
        try {
            return new JSONObject(new String(payload, StandardCharsets.UTF_8));
        } catch (JSONException e) {
            throw new VerifyException(VerifyException.Code.PAYLOAD, e.getMessage());
        }
    }
}
