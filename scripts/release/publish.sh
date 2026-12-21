#!/usr/bin/env bash
# Releases AgentGuard end to end, from a maintainer's machine (macOS, Linux,
# or Git Bash on Windows):
#
#   scripts/release/publish.sh 1.1.0 [commit]
#
#   1. tags the commit (default: the tip of the release branch) and pushes
#      the tag, which starts the Release workflow;
#   2. waits for the workflow: reproducible build, 6 native smoke tests and
#      a draft GitHub release;
#   3. publishes the GitHub release and moves the major tag (v1);
#   4. downloads the npm tarballs the workflow built and tested, and
#      publishes them with your own npm login (2FA prompts as usual).
#
# It asks before each public step. Needs git, gh (gh auth login) and npm.
set -euo pipefail

VERSION=${1:?usage: publish.sh VERSION [COMMIT]}
REPO=NamanSharma2112/AgentGuard
BRANCH=claude/practical-rubin-4qtgnv
TAG="v$VERSION"
MAJOR="v${VERSION%%.*}"
here=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)

confirm() { read -r -p "$1 [y/N] " a; case "$a" in y|Y) ;; *) echo "Stopped."; exit 1 ;; esac; }

echo "== Checks"
cd "$(git rev-parse --show-toplevel)"
gh auth status >/dev/null 2>&1 || { echo "Not logged in to GitHub. Run: gh auth login"; exit 1; }
git fetch -q origin "$BRANCH" --tags
COMMIT=$(git rev-parse --verify "${2:-origin/$BRANCH}^{commit}")
git show "$COMMIT:Makefile" | grep -qx "VERSION   ?= $VERSION" \
  || { echo "Makefile at $COMMIT is not version $VERSION"; exit 1; }
echo "Releasing $TAG from commit $(git log -1 --format='%h %s' "$COMMIT")"

echo "== 1. Tag and push $TAG"
if git ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null 2>&1; then
  echo "$TAG is already on GitHub; continuing."
else
  confirm "Create and push tag $TAG?"
  git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || git tag -a "$TAG" -m "AgentGuard $TAG" "$COMMIT"
  git push origin "$TAG"
fi

echo "== 2. Wait for the Release workflow (about 10 minutes)"
RUN=""
for _ in $(seq 1 60); do
  RUN=$(gh run list -R "$REPO" -w Release -b "$TAG" -L 1 --json databaseId -q '.[0].databaseId' 2>/dev/null || true)
  [ -n "$RUN" ] && break
  sleep 10
done
[ -n "$RUN" ] || { echo "The Release workflow did not start for $TAG"; exit 1; }
gh run watch "$RUN" -R "$REPO" --exit-status >/dev/null \
  || { echo "The Release workflow failed. Details: gh run view $RUN -R $REPO --log-failed"; exit 1; }
echo "Workflow passed."

echo "== 3. Publish the GitHub release and move $MAJOR"
if [ "$(gh release view "$TAG" -R "$REPO" --json isDraft -q .isDraft)" = true ]; then
  confirm "Publish GitHub release $TAG publicly?"
  gh release edit "$TAG" -R "$REPO" --draft=false --latest >/dev/null
fi
git fetch -q origin --tags --force
git tag -fa "$MAJOR" -m "AgentGuard $MAJOR" "$TAG^{commit}"
git push --force origin "$MAJOR"

echo "== 4. Publish to npm"
gh run download "$RUN" -R "$REPO" -n release-assets -D "$WORK/release-assets"
npm whoami >/dev/null 2>&1 || npm login
echo "npm user: $(npm whoami)"
if [ "$(npm view "agentguard@$VERSION" version 2>/dev/null || true)" = "$VERSION" ]; then
  echo "agentguard@$VERSION is already on npm; skipping."
else
  "$here/npm-publish.sh" "$WORK/release-assets" --dry-run >/dev/null
  confirm "Publish agentguard@$VERSION and its 6 platform packages to npm?"
  "$here/npm-publish.sh" "$WORK/release-assets"
fi

echo "== 5. Check"
sleep 15
mkdir "$WORK/check"
npm install -g --prefix "$WORK/check" "agentguard@$VERSION" >/dev/null
if [ -x "$WORK/check/bin/agentguard" ]; then ag="$WORK/check/bin/agentguard"; else ag="$WORK/check/agentguard.cmd"; fi
"$ag" --version
"$ag" doctor | sed -n '1,3p'
echo
echo "Done. Anyone can now run:  npm install -g agentguard  &&  agentguard scan ."
