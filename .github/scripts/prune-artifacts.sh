#!/usr/bin/env bash
# Keeps the account's artifact storage small (quota):
#   --older G...  deletes group G's artifacts from older runs (run ids grow,
#                 so a newer run still going is never touched)
#   --own G...    deletes this run's own G (used only inside the run)
# A group is the artifact name without a "-<number>" end. GH_TOKEN needs
# actions: write.
set -u
mode=older
list() {
  gh api -X GET "repos/$GITHUB_REPOSITORY/actions/artifacts?per_page=100" --paginate \
    -q ".artifacts[] | select((.name | sub(\"-[0-9]+$\"; \"\")) == \"$1\") | [.id, .workflow_run.id] | @tsv"
}
for a in "$@"; do
  case "$a" in
    --older) mode=older; continue ;;
    --own) mode=own; continue ;;
  esac
  list "$a" | while IFS=$'\t' read -r id run; do
    if { [ "$mode" = older ] && [ "$run" -lt "$GITHUB_RUN_ID" ]; } || { [ "$mode" = own ] && [ "$run" = "$GITHUB_RUN_ID" ]; }; then
      gh api -X DELETE "repos/$GITHUB_REPOSITORY/actions/artifacts/$id" >/dev/null && echo "deleted $a ($id, run $run)"
    fi
  done
done
true
