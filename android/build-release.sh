#!/usr/bin/env sh
set -eu

fail() {
    echo "Release build stopped: $*" >&2
    exit 1
}

step() {
    echo "$*"
}

cd "$(dirname "$0")"
android_dir=$(pwd)
repo_dir=$(cd .. && pwd)
frontend_dir="$repo_dir/frontend"

step "Checking Android release version"
# The number of the server and the Windows app: pyproject.toml's, and one more for every commit since it was set.
base=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\.[0-9]*\)".*$/\1/p' "$repo_dir/pyproject.toml" | head -n 1)
[ -n "$base" ] || fail "pyproject.toml has no three-part version"
[ "$(git -C "$repo_dir" rev-parse --is-shallow-repository)" = false ] || fail "The version needs the whole history: git fetch --unshallow"
chosen=$(git -C "$repo_dir" log -1 --format=%H -G '^version = ' -- pyproject.toml)
version="${base%.*}.$((${base##*.} + $(git -C "$repo_dir" rev-list --count "$chosen..HEAD")))"
step "Version $version"

version_number() {
    major=${1%%.*}
    rest=${1#*.}
    minor=${rest%%.*}
    patch=${rest#*.}
    echo "$((10#$major)) $((10#$minor)) $((10#$patch))"
}

set -- $(version_number "$version")
version_major=$1
version_minor=$2
version_patch=$3

highest=
highest_major=0
highest_minor=0
highest_patch=0
for tag in $(git -C "$repo_dir" tag --list 'android-v*'); do
    tag_version=${tag#android-v}
    printf '%s\n' "$tag_version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || continue
    set -- $(version_number "$tag_version") || continue
    tag_major=$1
    tag_minor=$2
    tag_patch=$3
    if [ -z "$highest" ] ||
       [ "$tag_major" -gt "$highest_major" ] ||
       { [ "$tag_major" -eq "$highest_major" ] && [ "$tag_minor" -gt "$highest_minor" ]; } ||
       { [ "$tag_major" -eq "$highest_major" ] && [ "$tag_minor" -eq "$highest_minor" ] && [ "$tag_patch" -gt "$highest_patch" ]; }; then
        highest=$tag_version
        highest_major=$tag_major
        highest_minor=$tag_minor
        highest_patch=$tag_patch
    fi
done

if [ -n "$highest" ]; then
    newer=false
    if [ "$version_major" -gt "$highest_major" ] ||
       { [ "$version_major" -eq "$highest_major" ] && [ "$version_minor" -gt "$highest_minor" ]; } ||
       { [ "$version_major" -eq "$highest_major" ] && [ "$version_minor" -eq "$highest_minor" ] && [ "$version_patch" -gt "$highest_patch" ]; }; then
        newer=true
    fi
    [ "$newer" = true ] || fail "version $version is not higher than the newest android-v$highest tag"
else
    step "No android-v tag found; checking the configured signing key"
fi

signing_file=${OPSDESK_ANDROID_SIGNING:-}
if [ -z "$signing_file" ]; then
    signing_file=${HOME}/.opsdesk-android/signing.properties
fi
[ -f "$signing_file" ] || fail "Signing key properties not found outside the repository"
case "$(cd "$(dirname "$signing_file")" && pwd)/$(basename "$signing_file")" in
    "$repo_dir"|"$repo_dir"/*) fail "Signing key properties must be outside the repository" ;;
esac

property() {
    sed -n "s/^${1}=//p" "$signing_file" | head -n 1 | tr -d '\r'
}
store_file=$(property storeFile)
key_alias=$(property keyAlias)
store_password=$(property storePassword)
[ -n "$store_file" ] || fail "Signing properties has no storeFile"
[ -n "$key_alias" ] || fail "Signing properties has no keyAlias"
[ -n "$store_password" ] || fail "Signing properties has no storePassword"
case "$store_file" in
    /* | [A-Za-z]:*) signing_store=$store_file ;;
    *) signing_store=$(cd "$(dirname "$signing_file")" && pwd)/$store_file ;;
esac
[ -f "$signing_store" ] || fail "Signing keystore file was not found"

step "Building the desktop screens"
cd "$frontend_dir"
npm ci || fail "npm ci failed"
npm run build:desktop || fail "Desktop screen build failed"
[ -f "$repo_dir/desktop/internal/desk/page/dist/index.html" ] ||
    fail "Desktop screen build did not create index.html"

step "Running Android unit tests"
cd "$android_dir"
./gradlew "-Popsdesk.version=$version" :app:testDebugUnitTest || fail "Android unit tests failed"

step "Running Android release lint"
./gradlew "-Popsdesk.version=$version" :app:lintRelease || fail "Android release lint failed"

step "Building the signed release APK"
./gradlew "-Popsdesk.version=$version" :app:assembleRelease || fail "Android release build failed"

apk_dir="$android_dir/app/build/outputs/apk/release"
apk=$(find "$apk_dir" -maxdepth 1 -type f -name '*.apk' ! -name 'OpsDesk-VPN-*.apk' | head -n 1)
[ -n "$apk" ] || fail "Release build produced no APK"

if command -v jar >/dev/null 2>&1; then
    jar tf "$apk" | grep -q '^assets/desktop/index\.html$' ||
        fail "Built APK does not contain assets/desktop/index.html"
else
    fail "The JDK jar tool is required to check APK contents"
fi

# apksigner, not jarsigner: Android's own signature (v2 and up) is not a jar signature.
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || sdk=$(sed -n 's/^sdk\.dir=//p' "$android_dir/local.properties" 2>/dev/null | sed 's/\\\(.\)/\1/g')
signer=$(find "$sdk/build-tools" -path '*/lib/apksigner.jar' 2>/dev/null | sort -V | tail -n 1)
[ -n "$signer" ] || fail "apksigner was not found in the Android SDK (set ANDROID_HOME)"
java -jar "$signer" verify --min-sdk-version 26 "$apk" >/dev/null ||
    fail "Built APK signature verification failed"

named="$apk_dir/OpsDesk-VPN-$version.apk"
cp "$apk" "$named" || fail "Could not rename the release APK"
cd "$apk_dir"
sha256sum "OpsDesk-VPN-$version.apk" > SHA256SUMS || fail "Could not create SHA256SUMS"

echo "$named"
