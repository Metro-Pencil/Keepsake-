#!/usr/bin/env bash
set -euo pipefail
VER_NAME="${1:?Usage: ./build-update.sh <versionName> <versionCode>  (e.g. ./build-update.sh 1.18.0 11800)}"
VER_CODE="${2:?Usage: ./build-update.sh <versionName> <versionCode>  (e.g. ./build-update.sh 1.18.0 11800)}"

sed -i "s/versionCode [0-9]\+/versionCode ${VER_CODE}/" android/app/build.gradle
sed -i "s/versionName \"[^\"]*\"/versionName \"${VER_NAME}\"/" android/app/build.gradle
sed -i "s/o.put(\"version\", \"[^\"]*\")/o.put(\"version\", \"${VER_NAME}\")/" android/app/src/main/java/com/keepsake/notes/MainActivity.java
sed -i "s/o.put(\"versionCode\", [0-9]\+)/o.put(\"versionCode\", ${VER_CODE})/" android/app/src/main/java/com/keepsake/notes/MainActivity.java

npx cap copy android
(cd android && ./gradlew assembleRelease --no-daemon)
cp android/app/build/outputs/apk/release/app-release.apk "Keepsake-${VER_NAME}.apk"
echo "Built upgrade-ready signed APK: Keepsake-${VER_NAME}.apk (versionCode=${VER_CODE})"
