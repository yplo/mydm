#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Makes the CA files src/formats.rs reads in its tests, with OpenSSL 3. Throwaway keys.
set -eu
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1
subj="/O=Example Corp/CN=Fixture Root CA"
printf '[req]\ndistinguished_name=dn\n[dn]\n' > min.cnf
ext="-config min.cnf -addext subjectKeyIdentifier=hash -addext basicConstraints=critical,CA:TRUE,pathlen:1 -addext keyUsage=critical,keyCertSign,cRLSign"
openssl ecparam -name secp384r1 -genkey -noout -out ec.key
openssl req -x509 -new -key ec.key -subj "$subj" -days 14600 $ext -out root.pem
openssl x509 -in root.pem -outform DER -out root.der
openssl pkcs12 -export -inkey ec.key -in root.pem -passout pass:fixture -out root.p12
openssl pkcs12 -export -legacy -inkey ec.key -in root.pem -passout pass:fixture -out root-legacy.p12
cat ec.key root.pem > root-sec1.pem
for bits in 4096 2048; do
  openssl genrsa -traditional -out rsa.key $bits
  openssl req -x509 -new -key rsa.key -subj "$subj" -days 14600 $ext -out rsa.pem
  cat rsa.key rsa.pem > rsa$bits.pem
done
mv rsa4096.pem rsa-pkcs1.pem
rm -f min.cnf ec.key root.pem rsa.key rsa.pem

# text files with LF everywhere
for f in *.pem; do tr -d "\r" < "$f" > t.tmp && mv t.tmp "$f"; done
