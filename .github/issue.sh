#!/bin/sh
# Opens an issue, unless there is one with this title already:
#   .github/issue.sh <title> <text>
set -eu
if ! gh issue list --state open --limit 100 --json title --jq '.[].title' | grep -Fxq "$1"; then
    gh issue create --title "$1" --body "$2"
fi
