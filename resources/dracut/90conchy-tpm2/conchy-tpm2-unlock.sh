#!/bin/sh
# POSIX sh hook (Void dracut uses dash): attempt TPM2+PIN unlock before cryptroot-ask.

[ -f /run/conchy-tpm2-tried ] && return 0
[ -c /dev/tpmrm0 ] || return 0

luks_uuid=""
luks_name=""

# shellcheck disable=SC2013
for tok in $(cat /proc/cmdline 2>/dev/null); do
    case "$tok" in
        rd.luks.uuid=*)
            luks_uuid="${tok#rd.luks.uuid=}"
            luks_uuid="${luks_uuid#luks-}"
            ;;
        rd.luks.name=*)
            pair="${tok#rd.luks.name=}"
            case "$pair" in
                *=*)
                    luks_uuid="${pair%%=*}"
                    luks_name="${pair#*=}"
                    ;;
            esac
            ;;
    esac
done

[ -n "$luks_uuid" ] || return 0
[ -n "$luks_name" ] || luks_name="luks-$luks_uuid"

[ -b "/dev/mapper/$luks_name" ] && return 0

luks_dev="/dev/disk/by-uuid/$luks_uuid"
[ -b "$luks_dev" ] || return 0

# Only prompt if the LUKS2 header actually contains a conchy-tpm2 token.
if ! cryptsetup luksDump "$luks_dev" 2>/dev/null | grep -q 'conchy-tpm2'; then
    : > /run/conchy-tpm2-tried
    return 0
fi

: > /run/conchy-tpm2-tried

attempt=1
while [ "$attempt" -le 3 ]; do
    printf '\nEnter TPM2 PIN for %s (empty for recovery passphrase): ' "$luks_name" > /dev/console 2>/dev/null || :
    stty -echo < /dev/console 2>/dev/null || :
    IFS= read -r pin < /dev/console 2>/dev/null || pin=""
    stty echo < /dev/console 2>/dev/null || :
    printf '\n' > /dev/console 2>/dev/null || :

    if [ -z "$pin" ]; then
        printf 'conchy-tpm2: falling back to LUKS recovery passphrase.\n' > /dev/console 2>/dev/null || :
        break
    fi

    if CONCHY_TPM2_PIN="$pin" conchy-system tpm unseal \
        --device "$luks_dev" \
        --pin-env CONCHY_TPM2_PIN \
        --unlock-name "$luks_name" > /dev/console 2>&1; then
        printf 'conchy-tpm2: unlocked %s via TPM2+PIN.\n' "$luks_name" > /dev/console 2>/dev/null || :
        unset pin
        return 0
    fi

    unset pin
    printf 'conchy-tpm2: unlock failed (attempt %s/3).\n' "$attempt" > /dev/console 2>/dev/null || :
    attempt=$((attempt + 1))
done

return 0
