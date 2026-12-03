// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.push;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * The few MQTT 3.1.1 packets the agent needs (PLAN.md, "Messaging and push (MQTT)"): CONNECT,
 * SUBSCRIBE, PUBLISH in (QoS 0/1, acknowledged), PUBLISH out (acks), PINGREQ. No library: the
 * agent keeps its dependency list short, and MQTT only nudges it to sync, so persistence, QoS 2 and
 * retained-message handling are not needed.
 */
final class MqttLite {
    interface Listener {
        void onMessage(String topic, byte[] payload);
    }

    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;
    private int pkid = 1;

    MqttLite(Socket socket) throws IOException {
        this.socket = socket;
        this.in = socket.getInputStream();
        this.out = socket.getOutputStream();
    }

    private static void writeString(ByteArrayOutputStream b, String s) {
        byte[] d = s.getBytes(StandardCharsets.UTF_8);
        b.write(d.length >> 8);
        b.write(d.length & 0xff);
        b.write(d, 0, d.length);
    }

    private synchronized void send(int header, byte[] body) throws IOException {
        ByteArrayOutputStream p = new ByteArrayOutputStream();
        p.write(header);
        int len = body.length;
        do {
            int digit = len % 128;
            len /= 128;
            if (len > 0) digit |= 0x80;
            p.write(digit);
        } while (len > 0);
        p.write(body, 0, body.length);
        out.write(p.toByteArray());
        out.flush();
    }

    /** CONNECT, then wait for CONNACK. Username/password only for the interim credential login. */
    void connect(String clientId, int keepAliveSecs, String user, String pass) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        writeString(b, "MQTT");
        b.write(4); // protocol level 3.1.1
        int flags = 0x02; // clean session
        if (user != null) flags |= 0x80;
        if (pass != null) flags |= 0x40;
        b.write(flags);
        b.write(keepAliveSecs >> 8);
        b.write(keepAliveSecs & 0xff);
        writeString(b, clientId);
        if (user != null) writeString(b, user);
        if (pass != null) writeString(b, pass);
        send(0x10, b.toByteArray());
        Packet p = read();
        if (p.type != 2 || p.body.length < 2) throw new IOException("expected CONNACK");
        if (p.body[1] != 0) throw new IOException("connection refused, code " + p.body[1]);
    }

    /** SUBSCRIBE at QoS 1; throws if the broker refuses any filter. */
    void subscribe(List<String> topics) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int id = pkid++;
        b.write(id >> 8);
        b.write(id & 0xff);
        for (String t : topics) {
            writeString(b, t);
            b.write(1);
        }
        send(0x82, b.toByteArray());
        Packet p = read();
        while (p.type != 9) p = read();
        for (int i = 2; i < p.body.length; i++) {
            if ((p.body[i] & 0xff) == 0x80) throw new IOException("subscription refused: " + topics.get(i - 2));
        }
    }

    void publish(String topic, byte[] payload) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        writeString(b, topic);
        b.write(payload, 0, payload.length);
        send(0x30, b.toByteArray()); // QoS 0
    }

    void ping() throws IOException {
        send(0xC0, new byte[0]);
    }

    void disconnect() {
        try {
            send(0xE0, new byte[0]);
            socket.close();
        } catch (IOException ignored) {
            // closing anyway
        }
    }

    /** Read packets until the connection ends, delivering PUBLISH payloads. */
    void loop(Listener l) throws IOException {
        while (true) {
            Packet p = read();
            if (p.type == 3) {
                int qos = (p.flags >> 1) & 3;
                int tl = ((p.body[0] & 0xff) << 8) | (p.body[1] & 0xff);
                String topic = new String(p.body, 2, tl, StandardCharsets.UTF_8);
                int off = 2 + tl;
                if (qos > 0) {
                    int id = ((p.body[off] & 0xff) << 8) | (p.body[off + 1] & 0xff);
                    off += 2;
                    send(0x40, new byte[]{(byte) (id >> 8), (byte) id});
                }
                byte[] payload = new byte[p.body.length - off];
                System.arraycopy(p.body, off, payload, 0, payload.length);
                l.onMessage(topic, payload);
            }
            // PINGRESP (13), SUBACK, PUBACK: nothing to do.
        }
    }

    static final class Packet {
        int type;
        int flags;
        byte[] body;
    }

    private Packet read() throws IOException {
        DataInputStream d = new DataInputStream(in);
        int h = d.readUnsignedByte();
        int mult = 1, len = 0, digit;
        do {
            digit = d.readUnsignedByte();
            len += (digit & 127) * mult;
            mult *= 128;
            if (mult > 128 * 128 * 128 * 128) throw new IOException("bad length");
        } while ((digit & 128) != 0);
        if (len > 1024 * 1024) throw new IOException("packet too large");
        Packet p = new Packet();
        p.type = h >> 4;
        p.flags = h & 0x0f;
        p.body = new byte[len];
        d.readFully(p.body);
        return p;
    }
}
