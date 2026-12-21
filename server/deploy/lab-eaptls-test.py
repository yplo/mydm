# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Company Wi-Fi certificates against a real RADIUS server (docs/contracts/v1.md section 54).

A stand-in for a phone enrolls, gets its network certificate from the lab server and signs in with
it (EAP-TLS, `eapol_test`) to FreeRADIUS set up as docs/ANDROID-MANAGEMENT.md "Company Wi-Fi" says:
it trusts the root and the network CA and reads MyDM's list of revoked certificates.

  sh server/deploy/lab.sh build wifi && sh server/deploy/lab.sh up wifi
  python -X utf8 server/deploy/lab-eaptls-test.py

Everything runs in the throwaway container mydm-eaptls (Debian 12), which is removed at the end. The
device records stay in the lab's own database: `sh server/deploy/lab.sh drop wifi`.
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
LAB = os.path.join(ROOT, ".lab-wifi")
API = "http://127.0.0.1:21740"
DEVICE = "http://127.0.0.1:21741"
TLS = "https://127.0.0.1:21743"
CT = "mydm-eaptls"
passed = failed = 0

EAP = """eap {
  default_eap_type = tls
  timer_expire = 60
  max_sessions = 4096
  tls-config tls-common {
    certificate_file = /w/radius.pem
    private_key_file = /w/radius.key
    ca_file = /etc/freeradius/mydm-trust.pem
    check_crl = yes
    cipher_list = "DEFAULT"
    tls_min_version = "1.2"
    tls_max_version = "1.2"
  }
  tls {
    tls = tls-common
  }
}
"""


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def podman(*args, stdin=None, timeout=900):
    r = subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--",
                        "podman", *args], input=stdin.encode() if stdin is not None else None,
                       stdin=subprocess.DEVNULL if stdin is None else None, capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def ct(script, timeout=900):
    """A shell script in the test container, given on standard input (no quoting on the way)."""
    return podman("exec", "-i", CT, "sh", stdin=script, timeout=timeout)


def put(path, text):
    ct(f"cat > {path} <<'END_OF_FILE'\n{text.rstrip()}\nEND_OF_FILE\n")


def call(url, body=None, method=None, token=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, method=method or ("POST" if body is not None else "GET"), headers=h,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            t = r.read()
            return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def api(path, body=None, method=None):
    with open(os.path.join(LAB, "admin.txt")) as f:
        return call(API + "/api/v1" + path, body, method, f.read().strip())


def as_phone(method, body=None):
    """/device/v1/network-certificate with the device certificate (mutual TLS)."""
    data = ""
    if body is not None:
        put("/w/body.json", json.dumps(body))
        data = "-H 'Content-Type: application/json' --data @/w/body.json"
    out = ct(f"curl -sS --cacert /w/root.pem --cert /w/device.pem --key /w/device.key -X {method} {data} "
             f"{TLS}/device/v1/network-certificate")
    try:
        return json.loads(out)
    except ValueError:
        return {"error": out}


def new_request(name):
    """A P-256 key /w/<name>.key and its certificate request."""
    return ct(f"openssl ecparam -name prime256v1 -genkey -noout -out /w/{name}.key && "
              f"openssl req -new -key /w/{name}.key -subj /CN=ignored")


def network_certificate(name):
    a = as_phone("POST", {"csr": new_request(name)})
    if "certificate_chain" in a:
        put(f"/w/{name}.pem", "".join(a["certificate_chain"]))
    return a


def radius_up(ca_id):
    """(Re)start FreeRADIUS with the current list of revoked certificates, as its own timer would."""
    ct(f"curl -sS {DEVICE}/pki/crl/{ca_id} | openssl crl -inform DER -out /w/crl.pem; "
       "cat /w/root.pem /w/network.pem /w/crl.pem > /etc/freeradius/mydm-trust.pem; "
       "pkill freeradius; sleep 1; nohup freeradius -X > /w/radius.log 2>&1 &")
    for _ in range(30):
        if "Ready to process requests" in ct("grep -a Ready /w/radius.log"):
            return True
        time.sleep(1)
    print(ct("tail -n 15 /w/radius.log"))
    return False


def joins(name, identity, server="radius.lab.test"):
    """Whether eapol_test gets in with the certificate /w/<name>.pem; it checks the server by `server`."""
    put("/w/eapol.conf", f"""network={{
  key_mgmt=WPA-EAP
  eap=TLS
  identity="{identity}"
  ca_cert="/w/radius-ca.pem"
  domain_suffix_match="{server}"
  client_cert="/w/{name}.pem"
  private_key="/w/{name}.key"
}}""")
    out = ct("eapol_test -c /w/eapol.conf -a 127.0.0.1 -p 1812 -s testing123 -t 15 2>&1 | tail -n 1")
    return out.strip() == "SUCCESS"


try:
    podman("rm", "-f", CT)
    podman("run", "-d", "--name", CT, "--network", "host", "docker.io/library/debian:bookworm", "sleep", "infinity")
    ct("mkdir -p /w; apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
       "freeradius eapoltest curl openssl procps >/dev/null 2>&1", timeout=1800)
    ok("FreeRADIUS Version 3" in ct("freeradius -v | head -1") and ct("command -v eapol_test"), "FreeRADIUS 3 and eapol_test")

    # The RADIUS server's own certificate, from a CA MyDM has nothing to do with.
    ct("cd /w && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj '/CN=Lab RADIUS CA' "
       "-keyout radius-ca.key -out radius-ca.pem && openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
       "-subj /CN=radius.lab.test -keyout radius.key -out radius.csr && "
       "printf 'subjectAltName=DNS:radius.lab.test\\nextendedKeyUsage=serverAuth\\n' > ext && "
       "openssl x509 -req -in radius.csr -CA radius-ca.pem -CAkey radius-ca.key -CAcreateserial -days 30 -extfile ext -out radius.pem; "
       "chmod 644 radius.key")
    with open(os.path.join(LAB, "root-ca.json")) as f:
        put("/w/root.pem", json.load(f)["certificate_pem"])
    with open(os.path.join(LAB, "network.pem")) as f:
        put("/w/network.pem", f.read())
    cas = api("/pki")["authorities"]
    ca = next(c for c in cas if c["role"] == "network" and c["status"] == "active")
    ct("rm -f /etc/freeradius/3.0/mods-enabled/eap")
    put("/etc/freeradius/3.0/mods-enabled/eap", EAP)

    # A policy with the company network, and the phone's stand-in in its group.
    stamp = str(int(time.time()))
    gid = api("/device-groups", {"name": f"eap-tls-{stamp}"})["id"]
    pid = api("/policies", {"name": f"Office Wi-Fi {stamp}"})["id"]
    der = "".join(line for line in ct("cat /w/radius-ca.pem").splitlines() if "-----" not in line)
    value = {"GUID": "office", "Type": "WiFi", "WiFi": {"SSID": "Office", "Security": "WPA-EAP", "EAP": {
        "Outer": "EAP-TLS", "ServerCAPEMs": [der], "DomainSuffixMatch": "radius.lab.test"}}}
    v = api(f"/policies/{pid}/versions", {"settings": [{"type": "android.wifi@1", "id": "office", "value": value}]})
    ok("http_error" not in v, f"company network published ({v.get('body', 'ok')})")
    api(f"/device-groups/{gid}/policies", {"assignments": [{"policy_id": pid, "version": v.get("version", 1), "priority": 10}]}, "PUT")

    def enroll(key):
        tok = api("/enrollment-tokens", {"platform": "android", "device_group_id": gid})["token"]
        return call(DEVICE + "/device/v1/enroll",
                    {"token": tok, "platform": "android", "serial": "EAP" + stamp, "csr": new_request(key)})

    e = enroll("device")
    dev = e.get("device_id")
    ok(dev is not None, f"enrolled ({dev or e})")
    put("/w/device.pem", "".join(e["certificate_chain"]))

    first = network_certificate("first")
    ok("certificate_chain" in first, f"network certificate issued ({first.get('error', 'ok')})")
    text = ct("openssl x509 -in /w/first.pem -noout -subject -issuer -ext subjectAltName,extendedKeyUsage,crlDistributionPoints")
    print("  " + text.replace("\n", "\n  "))
    ok(dev in text and "TLS Web Client Authentication" in text and f"/pki/crl/{ca['id']}" in text,
       "it names the phone, only signs in clients, and says where the list of revoked ones is")
    ok(radius_up(ca["id"]), "FreeRADIUS trusts the network CA and reads the list")
    ok(joins("first", dev), "the phone joins with its certificate")
    ok(not joins("first", dev, "other.lab.test"), "a RADIUS server with another name is refused")
    ct("cd /w && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 "
       f"-subj /CN={dev} -keyout forged.key -out forged.pem")
    ok(not joins("forged", dev), "a certificate MyDM didn't make is refused")
    sha = first["sha256"]
    ok(dev in json.dumps(api(f"/nac/lookup?cert_sha256={sha}")), "a RADIUS server can look the phone up by the certificate")

    second = network_certificate("second")
    ok(radius_up(ca["id"]) and joins("first", dev) and joins("second", dev),
       "after a renewal the new certificate works, and the old one still does")
    ok(as_phone("GET").get("certificate_sha256") == second.get("sha256"), "the server counts on the new one")

    again = enroll("device2")
    old = api(f"/devices/{dev}")
    ok("device_id" in again and "retired" in json.dumps(old), "the same phone enrolled again: its old record is retired")
    ok(radius_up(ca["id"]), "FreeRADIUS read the new list")
    ok(not joins("second", dev) and not joins("first", dev), "the retired record's certificates no longer get in")
    ok("revoked" in ct("grep -ai revoked /w/radius.log | tail -n 2").lower(), "because its certificate is revoked")
except Exception as e:  # noqa: BLE001 (a lab script reports and cleans up)
    ok(False, f"the run stopped: {e!r}")
finally:
    podman("rm", "-f", CT)
    print(f"{passed}/{passed + failed} passed", flush=True)
    sys.exit(1 if failed else 0)
