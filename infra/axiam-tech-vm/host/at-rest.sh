# shellcheck shell=bash
# Sourced by install.sh and axiam-tech-data: the form of the values AXIAM
# encrypts itself (AT_REST_FORMAT). Releases before 1.9 read the 1.8 form only.
# So this file answers one question for both, at_rest_new: may the database hold
# new values? Yes while the VM is configured to write them, and yes while
# <conf dir>/at-rest-new is there. That mark is set before anything can write a
# new value. It goes when `rekey --status` shows that none is left, or when a
# database without any was put in place, and only if none will be written.

at_rest_capable() { # at_rest_capable <image tag>: 1.9.0 or later
    [[ "$1" =~ ^([0-9]+)\.([0-9]+)\. ]] || return 1
    (( BASH_REMATCH[1] > 1 || (BASH_REMATCH[1] == 1 && BASH_REMATCH[2] >= 9) ))
}

at_rest_default_new() { # at_rest_default_new <image tag>: does it give a new database the new form?
    [[ "$1" =~ ^([0-9]+)\.([0-9]+)\. ]] || return 1
    (( BASH_REMATCH[1] > 1 || (BASH_REMATCH[1] == 1 && BASH_REMATCH[2] >= 10) ))
}

at_rest_configured() { # at_rest_configured <conf dir>: its AT_REST_FORMAT, or nothing
    [[ -f "$1/compose.override.yml" ]] || return 0
    sed -n 's/^ *AXIAM__AUTH__AT_REST_FORMAT: "\([a-z0-9_]*\)".*/\1/p' "$1/compose.override.yml"
}

at_rest_configure() { # at_rest_configure <conf dir> <format>; without a line there, it is compat_1_8
    sed -i 's/^\( *AXIAM__AUTH__AT_REST_FORMAT: "\)[a-z0-9_]*"/\1'"$2"'"/' "$1/compose.override.yml"
}

at_rest_new() { # at_rest_new <conf dir>: may the database hold new values?
    [[ -f "$1/at-rest-new" || "$(at_rest_configured "$1")" == envelope* ]]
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
    ! at_rest_new "$1" || at_rest_capable "$2" || {
        printf 'Stored values may be in the new encryption format, which AXIAM %s cannot read.\nFirst: ./run.sh upgrade --encrypt-old-format (UPGRADE.md).\n' "$2" >&2
        return 1
    }
}

at_rest_mark() { # at_rest_mark <conf dir> <format>
    [[ "$2" != envelope* ]] || touch "$1/at-rest-new"
}
