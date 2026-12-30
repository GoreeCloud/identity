#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run on the unsigned release and again after signing the same build.
set -euo pipefail
apk=${1:?provide the release APK}
aapt=${2:?provide the path to aapt}
info=$("$aapt" dump badging "$apk")
grep -F "package: name='com.goreecloud.identity.admin'" <<<"$info"
grep -x "application-label:'Identity Admin'" <<<"$info"
grep -x "sdkVersion:'34'" <<<"$info"
if grep -q 'application-debuggable' <<<"$info"; then exit 1; fi
requested=$("$aapt" dump permissions "$apk" | sed -n "s/^[[:space:]]*uses-permission: name='\([^']*\)'.*/\1/p" | sort)
expected=$(printf '%s\n' android.permission.ACCESS_NETWORK_STATE android.permission.INTERNET android.permission.POST_NOTIFICATIONS android.permission.RECEIVE_BOOT_COMPLETED android.permission.USE_BIOMETRIC android.permission.USE_FINGERPRINT com.goreecloud.identity.admin.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION | sort)
diff <(echo "$expected") <(echo "$requested")
python3 - "$apk" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as apk:
    found = False
    for path in apk.namelist():
        if not path.endswith(".dex"):
            continue
        data = apk.read(path)
        if any(name in data for name in (b"FixtureActivity", b"FixtureOffice", b"WidgetsActivity")):
            sys.exit("Test code in release")
        found |= b"Lcom/goreecloud/identity/AdminActivity;" in data
    if not found:
        sys.exit("Missing AdminActivity")
PY
