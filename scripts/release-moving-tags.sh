#!/usr/bin/env bash
# release-moving-tags.sh: which moving tags a release may take.
#
#   git ls-remote --tags --refs origin 'v*' | release-moving-tags.sh 1.8.3
#   release-moving-tags.sh --self-test
#
# Prints "X.Y latest", "X.Y" or nothing. A moving tag only moves forward: latest
# goes to the highest stable release there is a tag for, X.Y to the highest of
# its line. So a back-port published after a newer release, or a job approved
# late, leaves the newer one where it is. A pre-release takes no moving tag.
# Standard input is the repository's tags, one per line or as ls-remote prints them.
set -euo pipefail

STABLE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

moving_tags() { # <version>, tags on stdin
    local version="$1" line released highest latest_in_line
    [[ "$version" =~ $STABLE ]] || return 0
    released="$({ printf '%s\n' "$version"
        while read -r line; do
            line="${line##*refs/tags/}"
            [[ "$line" == v* && "${line#v}" =~ $STABLE ]] && printf '%s\n' "${line#v}"
        done
        true; } | sort -V)"
    line="${version%.*}"
    latest_in_line="$(grep -E "^${line//./\\.}\." <<<"$released" | tail -n1)"
    [[ "$latest_in_line" == "$version" ]] || return 0
    highest="$(tail -n1 <<<"$released")"
    if [[ "$highest" == "$version" ]]; then echo "$line latest"; else echo "$line"; fi
}

self_test() {
    local fail=0 tags
    check() { # <name> <version> <expected> <tags...>
        local got name="$1" version="$2" want="$3"
        shift 3
        got="$(printf '%s\n' "$@" | moving_tags "$version")"
        [[ "$got" == "$want" ]] || { echo "FAIL $name: $version gave '$got', not '$want'"; fail=1; }
    }
    tags=(v1.8.0 v1.8.2 v1.9.0)
    check "newest release"            1.9.0  "1.9 latest" "${tags[@]}"
    check "the same version again"    1.9.0  "1.9 latest" "${tags[@]}" v1.9.0
    check "back-port of an older line" 1.8.3 "1.8"        "${tags[@]}" v1.8.3
    check "older patch of its line"   1.8.1  ""           "${tags[@]}"
    check "late approval"             1.9.0  ""           "${tags[@]}" v1.9.1
    check "pre-release"               2.0.0-rc.1 ""       "${tags[@]}" v2.0.0-rc.1
    check "newer pre-release exists"  1.9.1  "1.9 latest" "${tags[@]}" v2.0.0-rc.1
    check "numeric, not text, order"  1.10.0 "1.10 latest" "${tags[@]}" v1.10.0
    check "text order would be wrong" 1.9.1  "1.9"        "${tags[@]}" v1.10.0
    check "1.1 is not 1.10"           1.1.5  "1.1"        v1.1.4 v1.10.0
    check "ls-remote lines"           1.9.0  ""           $'abc\trefs/tags/v1.9.1'
    check "other tags are ignored"    1.9.0  "1.9 latest" axiam-opaque-v2.0.0 v1.9 vX
    check "no tags"                   1.0.0  "1.0 latest" ""
    ((fail == 0)) || return 1
    echo "release-moving-tags: self-test passed"
}

case "${1:-}" in
    --self-test) self_test ;;
    "") echo "usage: $0 <version> | --self-test" >&2; exit 2 ;;
    *) moving_tags "$1" ;;
esac
