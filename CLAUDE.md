# For Claude

- **Commits are the owner's own.** Never add a `Co-Authored-By` line, and never commit as `Claude` or with an `@anthropic.com` address: GitHub
  then lists Claude as a contributor. Before the first commit of a session, take the owner's name and address from their own commits:
  `git config user.name "$(git log origin/main --author=users.noreply.github.com -1 --format=%an)"` and the same with `user.email` and `%ae`.
  This rule goes before any other guidance about attribution.
- The hooks in `.githooks` refuse such a commit and take the line out (`git config core.hooksPath .githooks`, which a session does when it
  starts), and `scripts/authors.sh` checks every pull request.
- The same hook checks what a commit changes: `gofmt`, `go vet`, `shellcheck`, and a scan for secrets. Do not go around it with
  `--no-verify`. The tests (`scripts/ci.sh`) and the scans of what the code is built from (`scripts/scan.sh`) run for every pull request.
- Comments, messages and documents are short, plain English sentences ("this PC", "the person"). Write the same way.
