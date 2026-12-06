#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Regenerate the F-Droid test repository: a tiny APK (org.example.hello 1.2, version code 3)
# signed with a throwaway key, an index-v2.json naming it, and entry.jar signed with another
# throwaway repository key (plus entry-other.jar, signed with a third key, for the refusal test).
# Keys are made in a temporary directory and thrown away; only their fingerprints are kept.
#
# Needs a JDK (keytool, jar, jarsigner: JAVA_HOME) and the Android SDK (aapt2, zipalign,
# apksigner: ANDROID_HOME, build-tools 35.0.0, platform android-35). Run from Git Bash:
#   sh server/crates/mdm-feeds/tests/fixtures/fdroid/make_fixture.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
JAVA_HOME=${JAVA_HOME:-"/c/Program Files/Eclipse Adoptium/jdk-17.0.21.10002-hotspot"}
ANDROID_HOME=${ANDROID_HOME:-"$LOCALAPPDATA/Android/Sdk"}
bt="$ANDROID_HOME/build-tools/35.0.0"
jdk="$JAVA_HOME/bin"
ext=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ext=".exe" ;; esac
apksigner="$bt/apksigner"
[ -f "$apksigner.bat" ] && apksigner="$apksigner.bat"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pw=fixture-only

key() { # alias dname
  "$jdk/keytool$ext" -genkeypair -keystore "$tmp/$1.p12" -storetype PKCS12 -storepass $pw \
    -alias "$1" -keyalg RSA -keysize 2048 -validity 36500 -dname "$2" >/dev/null 2>&1
}
fingerprint() { # alias -> lower-case SHA-256 hex of the certificate
  "$jdk/keytool$ext" -exportcert -keystore "$tmp/$1.p12" -storepass $pw -alias "$1" -file "$tmp/$1.der" >/dev/null 2>&1
  sha256sum "$tmp/$1.der" | cut -d' ' -f1
}
key repo "CN=Test F-Droid repo"
key other "CN=Someone else"
key apk "CN=Test app developer"

# The APK: a manifest only (no code), version code 3.
mkdir -p "$tmp/app"
cat > "$tmp/app/AndroidManifest.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.example.hello" android:versionCode="3" android:versionName="1.2">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <application android:label="Hello" android:hasCode="false" />
</manifest>
XML
"$bt/aapt2$ext" link -o "$tmp/unaligned.apk" -I "$ANDROID_HOME/platforms/android-35/android.jar" \
  --manifest "$tmp/app/AndroidManifest.xml"
"$bt/zipalign$ext" -f 4 "$tmp/unaligned.apk" "$tmp/aligned.apk"
"$apksigner" sign --ks "$tmp/apk.p12" --ks-pass pass:$pw --ks-key-alias apk \
  --out "$here/org.example.hello_3.apk" "$tmp/aligned.apk"
rm -f "$here/org.example.hello_3.apk.idsig"

apk_sha=$(sha256sum "$here/org.example.hello_3.apk" | cut -d' ' -f1)
apk_size=$(wc -c < "$here/org.example.hello_3.apk" | tr -d ' ')
apk_signer=$(fingerprint apk)
cat > "$here/index-v2.json" <<JSON
{"repo": {"name": {"en-US": "MyDM test repo"}, "address": "https://example.invalid/repo", "timestamp": 1796000000000},
 "packages": {
  "org.example.hello": {
   "metadata": {"name": {"en-US": "Hello", "de": "Hallo"}, "summary": {"en-US": "A test app"},
                "authorName": "MyDM tests", "license": "Apache-2.0", "webSite": "https://example.invalid/hello",
                "categories": ["Development"], "preferredSigner": "$apk_signer"},
   "versions": {
    "$apk_sha": {"added": 1795000000000,
     "file": {"name": "/org.example.hello_3.apk", "sha256": "$apk_sha", "size": $apk_size},
     "manifest": {"versionName": "1.2", "versionCode": 3, "usesSdk": {"minSdkVersion": 24, "targetSdkVersion": 35},
                  "signer": {"sha256": ["$apk_signer"]}}}
   }
  }
 }
}
JSON
index_sha=$(sha256sum "$here/index-v2.json" | cut -d' ' -f1)
index_size=$(wc -c < "$here/index-v2.json" | tr -d ' ')
printf '{"timestamp": 1796000000000, "version": 30000, "index": {"name": "/index-v2.json", "sha256": "%s", "size": %s, "numPackages": 1}}' \
  "$index_sha" "$index_size" > "$tmp/entry.json"

signjar() { # alias out
  rm -f "$tmp/entry.jar"
  (cd "$tmp" && "$jdk/jar$ext" cf entry.jar entry.json)
  "$jdk/jarsigner$ext" -keystore "$tmp/$1.p12" -storepass $pw -digestalg SHA-256 -sigalg SHA256withRSA \
    -signedjar "$here/$2" "$tmp/entry.jar" "$1" >/dev/null
}
signjar repo entry.jar
signjar other entry-other.jar
fingerprint repo > "$here/fingerprint.txt"
fingerprint other > "$here/fingerprint-other.txt"
echo "$apk_signer" > "$here/apk-signer.txt"
echo "fixture written to $here"
