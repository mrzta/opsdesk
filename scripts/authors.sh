#!/bin/sh
# No commit between the two (authors.sh BASE HEAD) is in the name of an assistant, or names one as a second author: GitHub would list
# it as a contributor. The hooks in .githooks stop that on a PC; this is the check for what comes another way.
set -eu
bad=$(git log --format='%h %an <%ae> | %cn <%ce>' "$1..$2" | grep -iE 'anthropic\.com|[|] Claude <|^[0-9a-f]+ Claude <' || true)
lines=$(git log --format='%h %(trailers:key=Co-authored-by,valueonly,separator=%x2C )' "$1..$2" | grep -iE 'claude|anthropic' || true)
[ -z "$bad$lines" ] && exit 0
printf 'These commits are in the name of an assistant, or name one as a second author:\n%s\n%s\n' "$bad" "$lines" >&2
printf 'Write them again as your own: git config core.hooksPath .githooks, your name and address in git config, then\n' >&2
printf '  git rebase --exec "git commit --amend --no-edit --reset-author" %s\n' "$1" >&2
exit 1
