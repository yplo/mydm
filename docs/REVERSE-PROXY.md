# MyDM behind your own reverse proxy

How to run MyDM behind a reverse proxy such as Nginx Proxy Manager, with the console and the devices both on port 443. Only 443 and the push port 8883 then need to be open to the internet ([all ports, and adding network boot](PORTS.md#only-pxe-https-and-mqtt)). Set this up before the [first run](FIRST-RUN.md), which then works over HTTPS.

The proxy needs two host names:

| Name (example) | Used by | Certificate | DNS record |
| --- | --- | --- | --- |
| `mdm.example.org` | People, and the enrollment script | A public one, e.g. Let's Encrypt in the proxy | Yes |
| `mydm-device.mdm.example.org` | Devices only | MyDM's own, written for the proxy by MyDM | [Not needed](#with-one-dns-name) |

Devices need their own name because they accept only certificates from your MyDM root CA, while browsers need a public one. Nobody types it: devices get it when they enroll.

### With one DNS name

Call the devices' name exactly `mydm-device.` followed by the console's name. When a device can't find that name in DNS, it connects to the console's name instead and still asks the proxy for `mydm-device.mdm.example.org`, so `mdm.example.org` is the only record you need. What devices trust doesn't change. Push on port 8883 works the same way.

People see only `mdm.example.org`: in install commands, enrollment links for personal phones, the agent's windows and its error messages. The install script and the enrollment page put `mydm-device.` back for the agent. The code in the QR for company phones holds the devices' name, which nobody has to read.

Windows Update isn't part of the agent and can't do this. When PCs get their updates from MyDM, MyDM points Windows at the console's name instead, where the proxy already passes everything on, so it needs no record or proxy setting of its own.

Agents remember a missing record for an hour, so they don't look it up for every connection. Change that on the **Settings** page, Agent timing, **Remember a device address without a DNS record for**, where 0 looks it up every time. A record you add later is used within that time.

Agents older than the one DNS name feature don't do this. For them, or if you prefer another name such as `mdm-device.example.org`, add a DNS record that leads to the proxy too.

<!-- toc:begin -->
**Contents**

  - [With one DNS name](#with-one-dns-name)
- [The console](#the-console)
- [Devices on 443](#devices-on-443)
<!-- toc:end -->

## The console

Point `mdm.example.org` at the MyDM container, port 8080, scheme `http`. In Nginx Proxy Manager put this in the Advanced tab:

```nginx
client_max_body_size 0;
proxy_request_buffering off;
proxy_buffering off;
location ~ ^/(mdm|device|pki)/ {
  set $port 8081;
  include conf.d/include/proxy.conf;
}
```

In MyDM's environment:

```sh
MDM_TRUSTED_PROXIES=172.27.0.0/16            # the proxy's network, not the whole LAN
MDM_CONSOLE_URL=https://mdm.example.org
MDM_BOOTSTRAP_URL=https://mdm.example.org
```

After signing in, set **Settings → Unrecognised traffic and bans → Answer to unrecognised traffic** to the bare 404. With the default, the proxy shows "502 Bad Gateway" to callers MyDM doesn't answer.

## Devices on 443

Do this before enrolling devices: a device keeps the address it enrolled with. The certificates must exist first ([first start](FIRST-RUN.md)).

1. Make a folder `mydm` in the proxy's data folder (Nginx Proxy Manager sees it as `/data/mydm`), readable by root only, and in it a folder `certs` that MyDM's user (999 in the image) can write to. Mount `certs` into the MyDM container, e.g. as `/proxy-certs`.
2. Copy [`device.conf`](../deploy/nginx-proxy-manager/device.conf) into `mydm`, and write `key.conf` beside it with a random key of at least 32 characters:

   ```nginx
   proxy_set_header Mdm-Proxy-Key "<key>";
   proxy_set_header Mdm-Client-Cert $ssl_client_escaped_cert;
   ```

3. Set MyDM's environment and restart it:

   ```sh
   MDM_DEVICE_PROXY_KEYS=<key>
   MDM_DEVICE_PROXY_CERT_DIR=/proxy-certs
   MDM_TLS_NAMES=mydm-device.mdm.example.org
   MDM_PUBLIC_URL=https://mydm-device.mdm.example.org
   MDM_CA_SHA256=<hash of your root CA>
   ```

   The log says `wrote the reverse proxy's device certificate`, and the two files appear in `certs`. MyDM renews them by itself, and the proxy needs no restart for that.
4. Add a proxy host for `mydm-device.mdm.example.org`: scheme `http`, the MyDM container, port 8081, SSL certificate **None**, and one line in the Advanced tab:

   ```nginx
   include /data/mydm/device.conf;
   ```

If your MyDM container isn't called `MyDM`, change `set $server MyDM;` in `device.conf`: that line lets devices with an expired certificate renew it.

Push (MQTT) keeps its own port 8883, which goes straight to MyDM and not through the proxy. Where it is blocked, devices still check in over 443.

**To change the key:** put the new one in front in `MDM_DEVICE_PROXY_KEYS` (`new,old`) and restart MyDM, change `key.conf` and reload the proxy, then remove the old one.

**Keep the key private.** Whoever has it and can reach MyDM from the proxy's network can act as any device. The proxy also sees device traffic in clear, so use only a proxy you run yourself.
