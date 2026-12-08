#!/bin/bash
set -euo pipefail

PATH=/bin:/usr/bin:/sbin:/usr/sbin
export PATH

if [ "$EUID" -ne 0 ]; then
    exec sudo /bin/bash "$0" "$@"
fi

# RHEL's sshd configuration is managed elsewhere.
# shellcheck disable=SC1091
test -f /etc/os-release && . /etc/os-release
os_id=${ID:-unknown}
os_ver=${VERSION_ID:-unknown}
os_ver=${os_ver%%.*}
if [ "$os_id" = rhel ]; then
    echo "sshd hardening not applicable for $os_id"
    exit 0
fi

SSHD_CONF=/etc/ssh/sshd_config
SSHD=$(command -v sshd)
if [ -L "$SSHD_CONF" ] || [ ! -f "$SSHD_CONF" ]; then
    echo "Refusing to replace missing or symlinked $SSHD_CONF" >&2
    exit 1
fi

# Keep temporary files alongside the config so the final rename is atomic.
base=$(mktemp "${SSHD_CONF}.imagebuilder.XXXXXX")
candidate=
trap 'rm -f -- "$base" "$candidate"' EXIT
candidate=$(mktemp "${SSHD_CONF}.imagebuilder.XXXXXX")

# Remove our managed block and the exact blocks written by older versions.
# Repeated runs of the old script commented out earlier blocks. Refuse to
# discard unexpected edits within either block.
awk '
    function fail(message) {
        print message > "/dev/stderr"
        failed = 1
        exit 1
    }
    /^# BEGIN NREC SSH hardening$/ {
        if (managed || legacy) fail("Nested NREC sshd configuration block")
        managed = 1
        next
    }
    /^# END NREC SSH hardening$/ {
        if (!managed) fail("Unexpected end of NREC sshd configuration block")
        managed = 0
        next
    }
    /^# Host Keys \[NREC\]$/ {
        if (managed || legacy) fail("Nested NREC sshd configuration block")
        legacy = 1
        next
    }
    managed {
        if ($0 ~ /^KexAlgorithms [^[:space:]]+$/ ||
            $0 ~ /^HostKeyAlgorithms [^[:space:]]+$/) next
        fail("Unexpected edit inside NREC sshd configuration block")
    }
    legacy {
        if ($0 == "" || $0 == "# OpenSSH hardening [NREC]" ||
            $0 ~ /^#?HostKey \/etc\/ssh\/ssh_host_(rsa|ed25519)_key$/ ||
            $0 == "KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256" ||
            $0 == "#KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256" ||
            $0 == "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr" ||
            $0 == "#Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr" ||
            $0 == "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256,umac-128@openssh.com" ||
            $0 == "#MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256,umac-128@openssh.com") next
        if ($0 == "HostkeyAlgorithms ssh-ed25519,ssh-rsa" ||
            $0 == "#HostkeyAlgorithms ssh-ed25519,ssh-rsa") {
            legacy = 0
            next
        }
        fail("Unexpected edit inside legacy NREC sshd configuration block")
    }
    { print }
    END {
        if (!failed && (managed || legacy)) {
            print "Incomplete NREC sshd configuration block" > "/dev/stderr"
            exit 1
        }
    }
' "$SSHD_CONF" > "$base"

# RHEL-derived distributions and Fedora use system-wide crypto policies.
# In particular, EL8 can supply policy via sshd command-line options, which
# a plain sshd -T does not show. Do not override those policies here.
case " $os_id ${ID_LIKE:-} " in
    *" almalinux "*|*" rocky "*|*" centos "*|*" fedora "*|*" rhel "*|*" ol "*|*" amzn "*)
        echo "$os_id $os_ver: leaving existing SSH configuration and crypto policy unchanged"
        if [ "$os_ver" = 8 ] && [ "$os_id" != fedora ]; then
            echo "Check the sshd service options for the effective crypto policy"
            # Older versions of this script uncommented this line. Do not
            # change it automatically: it might also be an operator decision.
            if [ -f /etc/sysconfig/sshd ] && grep -Eq '^[[:space:]]*CRYPTO_POLICY[[:space:]]*=[[:space:]]*(#.*)?$' /etc/sysconfig/sshd; then
                echo "WARNING: /etc/sysconfig/sshd opts out of the system SSH crypto policy" >&2
            fi
        else
            effective=$("$SSHD" -T -f "$base")
            kex=$(printf '%s\n' "$effective" | awk '$1 == "kexalgorithms" { print $2; exit }')
            if [ -z "$kex" ]; then
                echo "Could not determine effective sshd key exchange algorithms" >&2
                exit 1
            fi
            case ",$kex," in
                *,mlkem*|*,sntrup*) echo "Effective sshd configuration offers hybrid key exchange" ;;
                *) echo "No hybrid key exchange in the effective sshd configuration" ;;
            esac
        fi
        ;;
    *)
        # The effective list includes distribution defaults and any existing
        # configuration. Do not freeze it: a KexAlgorithms override would
        # prevent future updates from adding new algorithms. SSH selects the
        # first mutually supported algorithm in the client's preference order.
        effective=$("$SSHD" -T -f "$base")
        kex=$(printf '%s\n' "$effective" | awk '$1 == "kexalgorithms" { print $2; exit }')
        hostkeys=$(printf '%s\n' "$effective" | awk '$1 == "hostkeyalgorithms" { print $2; exit }')
        if [ -z "$kex" ] || [ -z "$hostkeys" ]; then
            echo "Could not determine effective sshd algorithms" >&2
            exit 1
        fi

        # ssh-rsa and its certificate form use SHA-1; RSA/SHA-2 remains allowed.
        safe_hostkeys=$(printf '%s\n' "$hostkeys" | awk '
            {
                n = split($0, algorithms, ",")
                for (i = 1; i <= n; i++)
                    if (algorithms[i] != "ssh-rsa" && algorithms[i] != "ssh-rsa-cert-v01@openssh.com") {
                        result = result separator algorithms[i]
                        separator = ","
                    }
                print result
            }
        ')
        if [ -z "$safe_hostkeys" ]; then
            echo "No host key signature algorithms remain after removing ssh-rsa" >&2
            exit 1
        fi
        case ",$kex," in
            *,mlkem*|*,sntrup*)
                echo "$os_id $os_ver: offering post-quantum hybrid key exchange"
                ;;
            *) echo "$os_id $os_ver: no post-quantum key exchange in the effective configuration" ;;
        esac
        if [ "$safe_hostkeys" != "$hostkeys" ]; then
            # Preserve all other effective host algorithms rather than
            # replacing an administrator's list with sshd's defaults.
            {
                echo '# BEGIN NREC SSH hardening'
                printf 'HostKeyAlgorithms %s\n' "$safe_hostkeys"
                echo '# END NREC SSH hardening'
                cat "$base"
            } > "$candidate"
        fi
        ;;
esac

if [ ! -s "$candidate" ]; then
    cat "$base" > "$candidate"
fi

# Validate the complete candidate and, when we changed host algorithms,
# verify that sshd actually applies the intended list without changing KEX.
"$SSHD" -t -f "$candidate"
if [ -n "${safe_hostkeys:-}" ] && [ "$safe_hostkeys" != "$hostkeys" ]; then
    effective=$("$SSHD" -T -f "$candidate")
    actual_hostkeys=$(printf '%s\n' "$effective" | awk '$1 == "hostkeyalgorithms" { print $2; exit }')
    actual_kex=$(printf '%s\n' "$effective" | awk '$1 == "kexalgorithms" { print $2; exit }')
    if [ "$actual_hostkeys" != "$safe_hostkeys" ] || [ "$actual_kex" != "$kex" ]; then
        echo "Candidate sshd configuration does not have the expected algorithms" >&2
        exit 1
    fi
fi

# Avoid replacing the file or changing its metadata when nothing changed.
if cmp -s -- "$SSHD_CONF" "$candidate"; then
    echo "sshd configuration is already up to date"
    exit 0
fi

# Preserve the original file's ownership and mode before the atomic rename.
cp --attributes-only --preserve=all "$SSHD_CONF" "$candidate"
mv -f -- "$candidate" "$SSHD_CONF"
if command -v restorecon >/dev/null 2>&1; then
    restorecon "$SSHD_CONF"
fi
