#!/usr/bin/env bash
# Keeps, of each artifact group named (the name without a "-<number>" end),
# only this run's artifacts: the account's artifact storage stays at about
# one copy of each published build. Needs GH_TOKEN with actions: write.
set -u
for g in "$@"; do
  gh api -X GET "repos/$GITHUB_REPOSITORY/actions/artifacts?per_page=100" --paginate \
    -q ".artifacts[] | select((.name | sub(\"-[0-9]+$\"; \"\")) == \"$g\") | select(.workflow_run.id != $GITHUB_RUN_ID) | .id" |
  while read -r id; do
    gh api -X DELETE "repos/$GITHUB_REPOSITORY/actions/artifacts/$id" >/dev/null && echo "deleted old $g ($id)"
  done
done
true
