#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab bootstrap of signing against a running mdm-api (README test lab; server/README.md "Setting up signing").
# Creates an offline trust root in $LAB/root-1.json (lab only: a real root lives on offline media),
# registers it, generates policy and command keys, signs key manifest v1 and activates the keys;
# then the X.509 side: an offline root CA in $LAB/root-ca.json and the device identity and server TLS
# intermediates it signs.
# EXTRA_ROLES="staging edge" makes those intermediates too. Idempotent: skips steps already done.
#
#   API=http://127.0.0.1:8080 ADMIN=<token> LAB=.lab sh server/deploy/lab-setup.sh
set -eu
API=${API:-http://127.0.0.1:8080}
LAB=${LAB:-.lab}
: "${ADMIN:?set ADMIN to an admin token}"
KEYTOOL=${KEYTOOL:-server/target/debug/mdm-keytool}
H="Authorization: Bearer $ADMIN"
J="Content-Type: application/json"
mkdir -p "$LAB"

jget() { # jget <json> <field> : first "field":"value" string
  printf '%s' "$1" | tr -d '\n' | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" | head -n1
}

keys=$(curl -fsS -H "$H" "$API/api/v1/keys")
if ! printf '%s' "$keys" | grep -q '"role":"trust_root"'; then
  [ -f "$LAB/root-1.json" ] || "$KEYTOOL" root-new --version 1 --out "$LAB/root-1.json" >/dev/null
  pk=$(jget "$(cat "$LAB/root-1.json")" public_key)
  curl -fsS -H "$H" -H "$J" -d "{\"public_key\":\"$pk\"}" "$API/api/v1/key-manifests/trust-roots" >/dev/null
  echo "registered trust root"
fi
for role in policy command vault; do
  if ! printf '%s' "$keys" | grep -q "\"role\":\"$role\""; then
    curl -fsS -H "$H" -H "$J" -d "{\"role\":\"$role\"}" "$API/api/v1/keys" >/dev/null
    echo "generated $role key"
  fi
done
keys=$(curl -fsS -H "$H" "$API/api/v1/keys")
if printf '%s' "$keys" | grep -q '"status":"next"'; then
  curl -fsS -H "$H" "$API/api/v1/key-manifests/draft" > "$LAB/draft.json"
  "$KEYTOOL" manifest-sign --key "$LAB/root-1.json" --in "$LAB/draft.json" --out "$LAB/signed.json" 2>/dev/null
  printf '{"envelope":%s}' "$(cat "$LAB/signed.json")" | curl -fsS -H "$H" -H "$J" -d @- "$API/api/v1/key-manifests"
  echo
  # Activate every online key still in `next`.
  printf '%s' "$keys" | tr '}' '\n' | grep '"status":"next"' | grep -v trust_root | sed -n 's/.*"kid":"\([^"]*\)".*/\1/p' |
    while read -r kid; do
      curl -fsS -X POST -H "$H" "$API/api/v1/keys/$kid/activate" >/dev/null && echo "activated $kid"
    done
fi

# ---- X.509 PKI (lab): offline root CA in $LAB/root-ca.json, device identity and server TLS intermediates
pki=$(curl -fsS -H "$H" "$API/api/v1/pki")
if ! printf '%s' "$pki" | grep -q '"role":"root"'; then
  [ -f "$LAB/root-ca.json" ] || "$KEYTOOL" ca-root-new --name "MyDM Lab Root CA" --out "$LAB/root-ca.json" >/dev/null
  pem=$(tr -d '\n' < "$LAB/root-ca.json" | sed -n 's/.*"certificate_pem": *"\([^"]*\)".*/\1/p')
  printf '{"certificate_pem":"%s"}' "$pem" | curl -fsS -H "$H" -H "$J" -d @- "$API/api/v1/pki/roots" >/dev/null
  echo "registered root CA"
fi
tr -d '\n' < "$LAB/root-ca.json" | sed -n 's/.*"sha256": *"\([0-9a-f]*\)".*/\1/p' > "$LAB/ca_sha256.txt"
for role in device_identity server_tls ${EXTRA_ROLES:-}; do
  pki=$(curl -fsS -H "$H" "$API/api/v1/pki")
  if printf '%s' "$pki" | tr '}' '\n' | grep "\"role\":\"$role\"" | grep -q '"status":"active"'; then continue; fi
  ca=$(curl -fsS -H "$H" -H "$J" -d "{\"role\":\"$role\"}" "$API/api/v1/pki/intermediates")
  id=$(jget "$ca" id)
  printf '%s' "$ca" | tr -d '\n' | sed -n 's/.*"csr_pem":"\([^"]*\)".*/\1/p' | sed 's/\\n/\n/g' > "$LAB/$role.csr"
  "$KEYTOOL" ca-sign-intermediate --key "$LAB/root-ca.json" --csr "$LAB/$role.csr" --out "$LAB/$role.pem" 2>/dev/null
  cert=$(awk '{printf "%s\\n", $0}' "$LAB/$role.pem")
  printf '{"certificate_pem":"%s"}' "$cert" | curl -fsS -H "$H" -H "$J" -d @- "$API/api/v1/pki/intermediates/$id/certificate" >/dev/null
  echo "activated $role intermediate"
done
echo "PKI ready (root sha256 in $LAB/ca_sha256.txt)"
