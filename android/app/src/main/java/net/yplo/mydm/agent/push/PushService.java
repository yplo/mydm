// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.push;

import android.app.Notification;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentApp;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.Backoff;
import net.yplo.mydm.core.SyncEngine;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import javax.net.ssl.SSLSocket;

/**
 * Keeps the MQTT connection in a foreground service (PLAN.md: "the agent keeps the MQTT connection
 * in a foreground service with a 5–15 minute keep-alive"). Any message for this device or its group
 * triggers a sync, which fetches and verifies whatever changed; MQTT never carries anything the
 * agent acts on without that verification. When MQTT is down, the scheduled HTTPS sync keeps working.
 */
public final class PushService extends Service {
    private static final String TAG = "mdm.push";
    private static final int KEEPALIVE_SECS = 300;
    private volatile boolean running;
    private volatile MqttLite client;
    private Thread worker;

    public static void start(Context ctx) {
        Intent i = new Intent(ctx, PushService.class);
        if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i);
        else ctx.startService(i);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        android.content.Context words = net.yplo.mydm.agent.ui.Lang.wrap(this);
        Notification n = new Notification.Builder(this, AgentApp.CHANNEL)
                .setSmallIcon(net.yplo.mydm.agent.R.drawable.ic_stat_shield)
                .setContentTitle(words.getString(net.yplo.mydm.agent.R.string.push_title))
                .setContentText(words.getString(net.yplo.mydm.agent.R.string.push_text))
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
        } else {
            startForeground(1, n);
        }
        if (worker == null) {
            running = true;
            worker = new Thread(this::run, "mdm-push");
            worker.start();
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        running = false;
        MqttLite c = client;
        if (c != null) c.disconnect();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void run() {
        Backoff backoff = new Backoff(60, 3 * 3600);
        Random rng = new Random();
        while (running) {
            try {
                connectAndListen();
                backoff.success();
            } catch (Exception e) {
                Log.w(TAG, "push connection ended: " + e.getMessage());
            }
            if (!running) break;
            try {
                Thread.sleep(1000L * backoff.fail(rng));
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void connectAndListen() throws Exception {
        AgentStore store = AgentStore.get(this);
        if (!store.isEnrolled()) throw new IllegalStateException("not enrolled");
        JSONObject cfg = store.config();
        URI server = URI.create(cfg.getString("server_url"));
        if (!"https".equals(server.getScheme()) || cfg.optString("ca_sha256", "").isEmpty()) {
            throw new IllegalStateException("MQTT needs an https server with a pinned root");
        }
        String host = server.getHost();
        int port = store.backendState().optInt("mqtt_port", cfg.optInt("mqtt_port", 8883));
        String tenant = cfg.getString("tenant_id");
        String device = cfg.getString("device_id");
        // Same pinned TLS and device certificate as the HTTPS client.
        SSLSocket s = (SSLSocket) HttpClient.socketFactory(cfg.getString("ca_sha256")).createSocket(host, port);
        s.setSoTimeout(KEEPALIVE_SECS * 2 * 1000);
        s.startHandshake();
        MqttLite c = new MqttLite(s);
        client = c;
        c.connect(device, KEEPALIVE_SECS, null, null);
        List<String> topics = new ArrayList<>();
        topics.add("mdm/v1/" + tenant + "/dev/" + device + "/cmd");
        topics.add("mdm/v1/" + tenant + "/dev/" + device + "/msg");
        SyncEngine.State st = store.loadState();
        if (st != null) for (String g : st.groupManifests.keySet()) topics.add("mdm/v1/" + tenant + "/grp/" + g + "/notify");
        c.subscribe(topics);
        c.publish("mdm/v1/" + tenant + "/dev/" + device + "/status", "{\"v\":1,\"online\":true}".getBytes(StandardCharsets.UTF_8));
        Log.i(TAG, "connected; listening on " + topics.size() + " topics");
        Thread pinger = new Thread(() -> {
            try {
                while (running) {
                    Thread.sleep(KEEPALIVE_SECS * 800L);
                    c.ping();
                }
            } catch (Exception ignored) {
                // the read loop sees the broken connection
            }
        }, "mdm-push-ping");
        pinger.start();
        try {
            c.loop((topic, payload) -> {
                Log.i(TAG, "nudge on " + topic);
                new Thread(() -> {
                    try {
                        SyncJobService.runOnce(getApplicationContext());
                    } catch (Exception e) {
                        SyncJobService.syncNow(getApplicationContext());
                    }
                }, "mdm-push-sync").start();
            });
        } finally {
            pinger.interrupt();
            c.disconnect();
        }
    }
}
