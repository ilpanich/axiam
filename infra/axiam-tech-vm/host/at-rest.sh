# shellcheck shell=bash
# Sourced by install.sh: the form of the values AXIAM encrypts itself
# (AT_REST_FORMAT). Releases before 1.9 read the 1.8 form only, so the VM
# remembers in <conf dir>/at-rest-new that it was switched, and no such release is
# configured while that file is there. `axiam-tech-data format verify old`
# removes it, after `rekey --status` shows that nothing new is left.

at_rest_capable() { # at_rest_capable <image tag>: 1.9.0 or later
    [[ "$1" =~ ^([0-9]+)\.([0-9]+)\. ]] || return 1
    (( BASH_REMATCH[1] > 1 || (BASH_REMATCH[1] == 1 && BASH_REMATCH[2] >= 9) ))
}

at_rest_configured() { # at_rest_configured <compose.override.yml>: its value, or nothing
    [[ -f "$1" ]] || return 0
    sed -n 's/^ *AXIAM__AUTH__AT_REST_FORMAT: "\([a-z0-9_]*\)".*/\1/p' "$1"
}

at_rest_check() { # at_rest_check <format> <image tag>
    case "$1" in
        ""|compat_1_8) ;;
        envelope|envelope_only)
            at_rest_capable "$2" || { printf 'AT_REST_FORMAT: %s needs release 1.9.0 or later, not %s\n' "$1" "$2" >&2; return 1; } ;;
        *) printf 'AT_REST_FORMAT: %q is not compat_1_8, envelope or envelope_only\n' "$1" >&2; return 1 ;;
    esac
}

at_rest_guard() { # at_rest_guard <conf dir> <image tag>
    [[ ! -f "$1/at-rest-new" ]] || at_rest_capable "$2" || {
        printf 'Stored values are in the new encryption format, which AXIAM %s cannot read.\nFirst: ./run.sh upgrade --encrypt-old-format (UPGRADE.md).\n' "$2" >&2
        return 1
    }
}

at_rest_mark() { # at_rest_mark <conf dir> <format>
    [[ "$2" != envelope* ]] || touch "$1/at-rest-new"
}
