#!/bin/sh
# Prints "true" if the changes between two commits touch macOS-specific code,
# otherwise "false". CI uses it to decide whether a pull request needs a macOS
# runner.
#
# Usage: needs-macos-tests.sh <base commit> <head commit>
set -eu

base=$1
head=$2
pattern='target_os *= *"macos"|target_vendor *= *"apple"'

files=$(git diff --name-only --no-renames "$base" "$head")
while IFS= read -r file; do
	case "$file" in
	*macos* | *darwin* | .github/workflows/ci.yml) echo true; exit 0 ;;
	*.rs | *.toml) ;;
	*) continue ;;
	esac
	# Look at both sides, so removing the last macOS code counts too.
	for commit in "$base" "$head"; do
		if git cat-file -e "$commit:$file" 2>/dev/null &&
			git show "$commit:$file" | grep -E "$pattern" >/dev/null; then
			echo true
			exit 0
		fi
	done
done <<EOF
$files
EOF
echo false
