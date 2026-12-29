#!/bin/sh
# next-version.sh REGISTRY/NAME: the number of the next release, for the server and all apps together. It is the one in .github/version while that
# is not out yet, and else the one after the highest that is. So every push can be published, and every app takes it: they only install a higher
# number than their own. Needs the tags of the releases, and docker to look at the image.
set -eu
cd "$(dirname "$0")/.."
image=$1
number='(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){2}' # as the apps read it
version=$(cat .github/version)
printf '%s\n' "$version" | grep -qxE "$number" || { echo "not a version in .github/version: $version" >&2; exit 1; }

after() { echo "${1%.*}.$((${1##*.} + 1))"; }

last=$(git tag -l 'desktop-v*' 'android-v*' 'linux-v*' | sed 's/^[a-z]*-v//' | grep -xE "$number" | sort -V | tail -n 1)
if [ -n "$last" ] && [ "$(printf '%s\n%s\n' "$version" "$last" | sort -V | tail -n 1)" = "$last" ]; then version=$(after "$last"); fi

# An image can be out without its apps, when a release broke off. Its number never changes again (go-live.sh), so it is used up too.
while found=$(docker buildx imagetools inspect "$image:$version" 2>&1); do version=$(after "$version"); done
case $found in *"not found"*) ;; *) echo "$found" >&2; exit 1 ;; esac # no answer is not "no"

printf '%s\n' "$version" | grep -qxE "$number" || { echo "the numbers after $last are used up: put a higher one in .github/version" >&2; exit 1; }
echo "$version"
