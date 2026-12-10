#!/bin/bash
# commit.sh SUBJECT [BODYFILE]: commit all changes as the owner, retrying the signer.
set -u
cd /workspace/rebuild/arms
export GIT_AUTHOR_NAME='André Silva' GIT_AUTHOR_EMAIL='123550+andresilva@users.noreply.github.com'
export GIT_COMMITTER_NAME='André Silva' GIT_COMMITTER_EMAIL='123550+andresilva@users.noreply.github.com'
git add -A
if [ -n "${2:-}" ]; then msg=$(printf '%s\n\n%s' "$1" "$(cat "$2")"); else msg="$1"; fi
for i in 1 2 3 4 5 6 7 8; do
  if git commit -q -m "$msg" 2>/tmp/commit.err.$$; then git log --oneline -1; rm -f /tmp/commit.err.$$; exit 0; fi
  cat /tmp/commit.err.$$ >&2; sleep $((i*5))
done
exit 1
