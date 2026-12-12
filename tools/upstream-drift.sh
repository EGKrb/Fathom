#!/usr/bin/env bash
# How far is Fathom behind x64dbg's development branch? Run weekly by .github/workflows/upstream-drift.yml.
#
# Counts the upstream commits that are not in HEAD and the age of the oldest one. Past MAX_COMMITS commits
# or MAX_DAYS days, it opens an issue labelled upstream-sync (or updates the open one) listing them, with
# the update procedure; once Fathom has merged everything, it closes that issue. DRY_RUN=true prints the
# issue instead of writing it.
#
# Needs: a clone of Fathom with its history (commits only is enough: --filter=tree:0), gh authenticated
# (GH_TOKEN) for the issue, GITHUB_REPOSITORY (owner/name).
# Locally: DRY_RUN=true GITHUB_REPOSITORY=EGKrb/Fathom bash tools/upstream-drift.sh
set -euo pipefail

REPO=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY (owner/name) is required}
UPSTREAM_URL=${UPSTREAM_URL:-https://github.com/x64dbg/x64dbg}
UPSTREAM_BRANCH=${UPSTREAM_BRANCH:-development}
MAX_COMMITS=${MAX_COMMITS:-20}
MAX_DAYS=${MAX_DAYS:-21}
DRY_RUN=${DRY_RUN:-false}
BASE=${BASE:-HEAD}      # the Fathom commit compared (a test: an older one)
LABEL=upstream-sync
UPSTREAM_WEB=${UPSTREAM_URL%.git}

git fetch --quiet --filter=tree:0 "$UPSTREAM_URL" "$UPSTREAM_BRANCH"
upstream=$(git rev-parse FETCH_HEAD)
behind=$(git rev-list --count "$BASE..$upstream")
behind_no_merges=$(git rev-list --count --no-merges "$BASE..$upstream")
echo "Fathom $(git rev-parse --short "$BASE") is $behind commits ($behind_no_merges without merges) behind x64dbg $UPSTREAM_BRANCH ($(git rev-parse --short "$upstream"))"

existing=""
if [ "$DRY_RUN" != true ]; then
    existing=$(gh issue list -R "$REPO" --label "$LABEL" --state open --json number -q '.[0].number // empty' 2>/dev/null || true)
fi

if [ "$behind" -eq 0 ]; then
    if [ -n "$existing" ]; then
        gh issue close "$existing" -R "$REPO" -c "Fathom is in sync with x64dbg \`$UPSTREAM_BRANCH\` again ($UPSTREAM_WEB/commit/$upstream)."
        echo "closed issue #$existing"
    fi
    exit 0
fi

# Since when development has moved on without Fathom: its oldest missing commit on the first-parent line (a
# branch merged into development late can hold much older commits). tail, not head: head would end git log
# early, a failure under pipefail
oldest_date=$(git log --first-parent --format=%cI "$BASE..$upstream" | tail -n 1)
age_days=$(( ( $(date -u +%s) - $(date -u -d "$oldest_date" +%s) ) / 86400 ))
base=$(git merge-base "$BASE" "$upstream")
echo "oldest missing commit: $oldest_date ($age_days days); merge base $(git rev-parse --short "$base")"

if [ "$behind" -lt "$MAX_COMMITS" ] && [ "$age_days" -lt "$MAX_DAYS" ] && [ -z "$existing" ]; then
    echo "within the limits ($MAX_COMMITS commits, $MAX_DAYS days): no issue"
    exit 0
fi

# The upstream subjects go into an issue of this repository: a zero-width space after @ and # so that
# they mention nobody and link nothing (an "#1234" would point at this repository's issue 1234)
neutralize() { sed -e 's/@/@\xe2\x80\x8b/g' -e 's/#/#\xe2\x80\x8b/g'; }

title="x64dbg upstream: $behind commits behind development ($age_days days)"
body=$(mktemp)
{
    echo "Fathom's \`main\` is **$behind commits** ($behind_no_merges without merges) behind x64dbg's \`$UPSTREAM_BRANCH\`;"
    echo "the oldest one is from $(date -u -d "$oldest_date" +%Y-%m-%d) ($age_days days)."
    echo
    echo "- Upstream head: $UPSTREAM_WEB/commit/$upstream"
    echo "- All the changes since the last merge: $UPSTREAM_WEB/compare/$base...$upstream"
    echo
    echo "### Commits (without merges, newest first)"
    echo
    git log --no-merges --max-count=60 --format="- [\`%h\`]($UPSTREAM_WEB/commit/%H) %s (%as)" "$BASE..$upstream" | neutralize
    if [ "$behind_no_merges" -gt 60 ]; then echo "- ... and $((behind_no_merges - 60)) more (see the comparison above)"; fi
    echo
    echo "### Updating"
    echo
    echo '```bat'
    echo "git remote add upstream $UPSTREAM_URL"
    echo "git fetch upstream $UPSTREAM_BRANCH"
    echo "git switch -c merge-upstream-$(date -u +%Y-%m-%d) main"
    echo "git merge upstream/$UPSTREAM_BRANCH"
    echo "git submodule update --init --recursive"
    echo "py src\\tests\\run.py --arch x64 && py src\\tests\\run.py --arch x32"
    echo '```'
    echo
    echo "_Updated weekly by the \`Upstream drift\` workflow (limits: $MAX_COMMITS commits or $MAX_DAYS days); closed once Fathom is in sync._"
} > "$body"

if [ "$DRY_RUN" = true ]; then
    echo "--- dry run: the issue would be"
    echo "title: $title"
    cat "$body"
    exit 0
fi

if [ -n "$existing" ]; then
    gh issue edit "$existing" -R "$REPO" --title "$title" --body-file "$body"
    echo "updated issue #$existing"
else
    gh label create "$LABEL" -R "$REPO" --color 0E8A16 --description "Fathom behind x64dbg's development branch" --force
    gh issue create -R "$REPO" --title "$title" --body-file "$body" --label "$LABEL"
fi
