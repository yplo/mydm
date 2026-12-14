// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.net;

import net.yplo.mydm.core.DeviceAddress;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.Collections;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Connections to a device address that has no DNS record ({@link DeviceAddress}): they go to the
 * console's name, while the TLS server name, the certificate check and the {@code Host} header keep
 * the device's name. With a DNS record everything is as before.
 */
public final class DeviceRoute {
    private DeviceRoute() {}

    /** {@code mdm.agent_config@1} {@code dns_memory_minutes} until a policy says otherwise. */
    public static final int DEFAULT_MEMORY_MINUTES = 60;

    private static volatile long memoryNanos = TimeUnit.MINUTES.toNanos(DEFAULT_MEMORY_MINUTES);
    /** Device addresses found without a DNS record, and when ({@link System#nanoTime}). */
    private static final Map<String, Long> NO_RECORD = new ConcurrentHashMap<>();

    /** How long a missing record is remembered, from the merged policy (0 = not at all). */
    public static void setMemoryMinutes(int minutes) {
        memoryNanos = TimeUnit.MINUTES.toNanos(Math.max(0, Math.min(1440, minutes)));
        if (minutes <= 0) NO_RECORD.clear();
    }

    /** Whether a lookup that found no record at {@code seen} still counts at {@code now}. */
    static boolean stillMissing(Long seen, long now, long memory) {
        return seen != null && now - seen < memory;
    }

    /** Where to connect for {@code host}: itself, or the console's name when it has no record. */
    static String connectHost(String host) {
        String parent = DeviceAddress.dnsFallback(host);
        if (parent == null) return host;
        if (!stillMissing(NO_RECORD.get(host), System.nanoTime(), memoryNanos)) {
            // With a final dot, so the network's search domain isn't added: a wildcard record
            // there would answer for a name that has no record.
            if (resolves(host.endsWith(".") ? host : host + ".")) {
                NO_RECORD.remove(host);
                return host;
            }
            if (memoryNanos > 0) NO_RECORD.put(host, System.nanoTime());
        }
        return resolves(parent) ? parent : host;
    }

    private static boolean resolves(String host) {
        try {
            return InetAddress.getAllByName(host).length > 0;
        } catch (UnknownHostException e) {
            return false;
        }
    }

    /** An HTTPS (or lab HTTP) connection for {@code url}, with {@code tls} as its socket factory. */
    static HttpURLConnection open(URL url, SSLSocketFactory tls) throws IOException {
        String name = url.getHost();
        String to = connectHost(name);
        if (to.equals(name)) {
            HttpURLConnection c = (HttpURLConnection) url.openConnection();
            if (tls != null && c instanceof HttpsURLConnection) ((HttpsURLConnection) c).setSSLSocketFactory(tls);
            return c;
        }
        HttpURLConnection c = (HttpURLConnection) new URL(url.getProtocol(), to, url.getPort(), url.getFile()).openConnection();
        c.setRequestProperty("Host", url.getPort() < 0 ? name : name + ":" + url.getPort());
        if (c instanceof HttpsURLConnection) {
            HttpsURLConnection s = (HttpsURLConnection) c;
            s.setSSLSocketFactory(new Factory(tls == null ? s.getSSLSocketFactory() : tls, name));
            s.setHostnameVerifier((ignored, session) ->
                    HttpsURLConnection.getDefaultHostnameVerifier().verify(name, session));
        }
        return c;
    }

    /** A TLS socket to {@code host} for other protocols (push). */
    static SSLSocket socket(SSLSocketFactory tls, String host, int port, int timeoutMs) throws IOException {
        Socket plain = new Socket();
        try {
            plain.connect(new InetSocketAddress(connectHost(host), port), timeoutMs);
            return (SSLSocket) tls.createSocket(plain, host, port, true);
        } catch (IOException e) {
            plain.close();
            throw e;
        }
    }

    /** Makes TLS sockets that name {@code name}, whatever address they are connected to. */
    private static final class Factory extends SSLSocketFactory {
        private final SSLSocketFactory to;
        private final String name;

        Factory(SSLSocketFactory to, String name) {
            this.to = to;
            this.name = name;
        }

        @Override
        public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
            return new Named((SSLSocket) to.createSocket(s, name, port, autoClose), name);
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            return createSocket(new Socket(host, port), host, port, true);
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
            return createSocket(new Socket(host, port, local, localPort), host, port, true);
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            return createSocket(new Socket(host, port), name, port, true);
        }

        @Override
        public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort) throws IOException {
            return createSocket(new Socket(host, port, local, localPort), name, port, true);
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return to.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return to.getSupportedCipherSuites();
        }
    }

    /**
     * Android's HTTP client sets the server name of a socket to the host it connects to, through
     * {@code setHostname} or the TLS parameters. This socket keeps the device's name.
     */
    @SuppressWarnings("unused")
    private static final class Named extends SSLSocket {
        private final SSLSocket s;
        private final String name;

        Named(SSLSocket s, String name) {
            this.s = s;
            this.name = name;
            setSSLParameters(s.getSSLParameters());
        }

        /** Called by the platform by reflection: the name stays. */
        public void setHostname(String ignored) {}

        @Override
        public void setSSLParameters(SSLParameters p) {
            p.setServerNames(Collections.singletonList(new SNIHostName(name)));
            s.setSSLParameters(p);
        }

        @Override public SSLParameters getSSLParameters() { return s.getSSLParameters(); }
        @Override public String[] getSupportedCipherSuites() { return s.getSupportedCipherSuites(); }
        @Override public String[] getEnabledCipherSuites() { return s.getEnabledCipherSuites(); }
        @Override public void setEnabledCipherSuites(String[] v) { s.setEnabledCipherSuites(v); }
        @Override public String[] getSupportedProtocols() { return s.getSupportedProtocols(); }
        @Override public String[] getEnabledProtocols() { return s.getEnabledProtocols(); }
        @Override public void setEnabledProtocols(String[] v) { s.setEnabledProtocols(v); }
        @Override public SSLSession getSession() { return s.getSession(); }
        @Override public SSLSession getHandshakeSession() { return s.getHandshakeSession(); }
        @Override public void addHandshakeCompletedListener(HandshakeCompletedListener l) { s.addHandshakeCompletedListener(l); }
        @Override public void removeHandshakeCompletedListener(HandshakeCompletedListener l) { s.removeHandshakeCompletedListener(l); }
        @Override public void startHandshake() throws IOException { s.startHandshake(); }
        @Override public void setUseClientMode(boolean v) { s.setUseClientMode(v); }
        @Override public boolean getUseClientMode() { return s.getUseClientMode(); }
        @Override public void setNeedClientAuth(boolean v) { s.setNeedClientAuth(v); }
        @Override public boolean getNeedClientAuth() { return s.getNeedClientAuth(); }
        @Override public void setWantClientAuth(boolean v) { s.setWantClientAuth(v); }
        @Override public boolean getWantClientAuth() { return s.getWantClientAuth(); }
        @Override public void setEnableSessionCreation(boolean v) { s.setEnableSessionCreation(v); }
        @Override public boolean getEnableSessionCreation() { return s.getEnableSessionCreation(); }

        @Override public void connect(SocketAddress a) throws IOException { s.connect(a); }
        @Override public void connect(SocketAddress a, int timeout) throws IOException { s.connect(a, timeout); }
        @Override public InputStream getInputStream() throws IOException { return s.getInputStream(); }
        @Override public OutputStream getOutputStream() throws IOException { return s.getOutputStream(); }
        @Override public void close() throws IOException { s.close(); }
        @Override public void shutdownInput() throws IOException { s.shutdownInput(); }
        @Override public void shutdownOutput() throws IOException { s.shutdownOutput(); }
        @Override public boolean isClosed() { return s.isClosed(); }
        @Override public boolean isConnected() { return s.isConnected(); }
        @Override public boolean isBound() { return s.isBound(); }
        @Override public boolean isInputShutdown() { return s.isInputShutdown(); }
        @Override public boolean isOutputShutdown() { return s.isOutputShutdown(); }
        @Override public InetAddress getInetAddress() { return s.getInetAddress(); }
        @Override public InetAddress getLocalAddress() { return s.getLocalAddress(); }
        @Override public int getPort() { return s.getPort(); }
        @Override public int getLocalPort() { return s.getLocalPort(); }
        @Override public SocketAddress getRemoteSocketAddress() { return s.getRemoteSocketAddress(); }
        @Override public SocketAddress getLocalSocketAddress() { return s.getLocalSocketAddress(); }
        @Override public void setSoTimeout(int ms) throws SocketException { s.setSoTimeout(ms); }
        @Override public int getSoTimeout() throws SocketException { return s.getSoTimeout(); }
        @Override public void setTcpNoDelay(boolean v) throws SocketException { s.setTcpNoDelay(v); }
        @Override public boolean getTcpNoDelay() throws SocketException { return s.getTcpNoDelay(); }
        @Override public void setKeepAlive(boolean v) throws SocketException { s.setKeepAlive(v); }
        @Override public boolean getKeepAlive() throws SocketException { return s.getKeepAlive(); }
        @Override public void setSoLinger(boolean on, int v) throws SocketException { s.setSoLinger(on, v); }
        @Override public int getSoLinger() throws SocketException { return s.getSoLinger(); }
        @Override public void setSendBufferSize(int v) throws SocketException { s.setSendBufferSize(v); }
        @Override public int getSendBufferSize() throws SocketException { return s.getSendBufferSize(); }
        @Override public void setReceiveBufferSize(int v) throws SocketException { s.setReceiveBufferSize(v); }
        @Override public int getReceiveBufferSize() throws SocketException { return s.getReceiveBufferSize(); }
        @Override public String toString() { return s.toString(); }
    }
}
