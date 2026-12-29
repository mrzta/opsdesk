#!/bin/sh
# Put a tested image in place for everybody: go-live.sh IMAGE VERSION REGISTRY/NAME [ANOTHER/NAME]
# "latest" first and the number last: a number that is there means that all of it was done, and it never changes again.
set -eu
image=$1 version=$2 name=$3 also=${4:-}
if found=$(docker buildx imagetools inspect "$name:$version" 2>&1); then
  echo "$name:$version is out already, and stays as it is"
  exit 0
fi
case $found in *"not found"*) ;; *) echo "$found" >&2; exit 1 ;; esac # no answer is not "no"
for to in "$name:latest" ${also:+"$also:latest"} "$name:$version"; do
  docker tag "$image" "$to"
  docker push -q "$to"
done
