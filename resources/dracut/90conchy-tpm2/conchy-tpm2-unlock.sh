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

# Isolate terminal state, traps and variables from dracut's sourced hook.
(
    # rd.debug may enable shell tracing. Never trace PIN bytes or the unlock command.
    set +x
    exec 3<>/dev/console || exit 0
    original_tty=""
    tty_mode=plain
    old_font=""
    vt_device=""
    umask 077

    boot_mark() {
        [ -w /dev/kmsg ] || return 0
        printf '<6>conchy-tpm2: %s\n' "$1" >/dev/kmsg 2>/dev/null || :
    }

    restore_tty() {
        [ -n "$original_tty" ] || return 0
        stty "$original_tty" <&3 2>/dev/null || :
    }

    stop_plymouth() {
        if command -v plymouth >/dev/null 2>&1 && plymouth --ping >/dev/null 2>&1; then
            plymouth quit >/dev/null 2>&1 || :
        fi
    }

    restore_font() {
        if [ -n "$old_font" ] && [ -s "$old_font" ]; then
            setfont -C "$vt_device" "$old_font" 2>/dev/null || :
            rm -f "$old_font"
        fi
        old_font=""
    }

    finish_screen() {
        restore_tty
        restore_font
        if [ "$tty_mode" = tui ]; then
            printf '\033[0m\033[?25h\033[2J\033[H' >&3
            tty_mode=plain
        fi
    }

    trap finish_screen 0
    trap 'if [ "$tty_mode" = plymouth ]; then stop_plymouth; fi; exit 0' HUP INT TERM

    console_size() {
        size=""
        # /dev/console may retain stale geometry after a font change. Query
        # the concrete VT as well, using the console fd only as a fallback.
        if [ -n "$vt_device" ] && [ -c "$vt_device" ]; then
            size=$(stty size <"$vt_device" 2>/dev/null) || size=""
        fi
        [ -n "$size" ] || size=$(stty size <&3 2>/dev/null) || return 1
        rows=${size%% *}
        cols=${size#* }
        case "$rows" in ''|*[!0-9]*) return 1 ;; esac
        case "$cols" in ''|*[!0-9]*) return 1 ;; esac
        [ "$rows" -ge 18 ] && [ "$cols" -ge 58 ]
    }

    prepare_console() {
        tty_mode=plain
        original_tty=$(stty -g <&3 2>/dev/null) || return 1
        # An actual Linux VT can support cursor positioning and a larger font.
        # Keep the original line prompt on serial/mixed consoles or small screens.
        case "$active_console" in
            tty[0-9]|tty[1-9][0-9])
                vt_device="/dev/$active_console"
                if [ "$active_console" = tty0 ]; then
                    current_vt=$(cat /sys/class/tty/tty0/active 2>/dev/null) || current_vt=""
                    case "$current_vt" in
                        tty[0-9]|tty[1-9][0-9]) vt_device="/dev/$current_vt" ;;
                    esac
                fi
                if console_size && command -v dd >/dev/null 2>&1; then
                    tty_mode=tui
                    font=/usr/share/kbd/consolefonts/latarcyrheb-sun32.psfu.gz
                    # Preserve the font and Unicode map before changing anything.
                    if [ "$rows" -ge 40 ] && [ "$cols" -ge 120 ] && [ -r "$font" ] &&
                        command -v setfont >/dev/null 2>&1; then
                        old_font=/run/conchy-tpm2-original-font.psfu
                        if ! setfont -C "$vt_device" -O "$old_font" "$font" 2>/dev/null; then
                            restore_font
                        fi
                        if ! console_size; then
                            restore_font
                            console_size || tty_mode=plain
                        fi
                    fi
                fi
                ;;
        esac
        return 0
    }

    active_console=$(cat /sys/class/tty/console/active 2>/dev/null) || active_console=""
    case "$active_console" in
        tty[0-9]|tty[1-9][0-9])
            if command -v plymouth >/dev/null 2>&1 &&
                plymouth --ping >/dev/null 2>&1 && plymouth --has-active-vt >/dev/null 2>&1; then
                tty_mode=plymouth
            fi
            ;;
    esac
    if [ "$tty_mode" != plymouth ]; then
        # A daemon on a mixed/serial console must not compete for PIN input.
        stop_plymouth
        prepare_console || exit 0
    fi

    move_to() { printf '\033[%s;%sH' "$1" "$2" >&3; }

    # A centered 54-column card; ASCII borders also work with the stock VT font.
    card_row() {
        move_to "$(($top + $1))" "$left"
        printf '\033[90m|\033[0m \033[%sm%-50.50s\033[0m \033[90m|\033[0m' \
            "$2" "$3" >&3
    }

    render_card() {
        top=$(((rows - 13) / 2 + 1))
        left=$(((cols - 54) / 2 + 1))
        printf '\033[?25l\033[2J\033[H' >&3
        move_to "$top" "$((left + 22))"
        printf '\033[1;36mCONCHY OS\033[0m' >&3
        move_to "$((top + 2))" "$left"
        printf '\033[90m+----------------------------------------------------+\033[0m' >&3
        card_row 3 '1;37' 'Unlock encrypted system volume'
        card_row 4 '36' "Enter TPM2 PIN for $luks_name"
        card_row 5 '37' "TPM2 + PIN  |  Attempt $attempt of 3"
        if [ "$attempt" -gt 1 ]; then
            card_row 6 '1;31' 'Incorrect PIN or TPM unlock failed. Try again.'
        else
            card_row 6 '37' ''
        fi
        card_row 7 '1;37' 'PIN  [                            ]'
        card_row 8 '37' ''
        card_row 9 '90' 'Enter to unlock  |  Empty PIN for recovery'
        card_row 10 '90' 'Esc cancels and uses the recovery passphrase.'
        move_to "$((top + 11))" "$left"
        printf '\033[90m+----------------------------------------------------+\033[0m' >&3
        field_row=$((top + 7))
        field_col=$((left + 8))
    }

    render_mask() {
        mask_count=${#pin}
        [ "$mask_count" -lt 28 ] || mask_count=27
        mask=""
        while [ "${#mask}" -lt "$mask_count" ]; do mask="${mask}*"; done
        move_to "$field_row" "$field_col"
        printf '\033[1;36m%-28s\033[0m' "$mask" >&3
        move_to "$field_row" "$((field_col + mask_count))"
        printf '\033[?25h' >&3
    }

    read_pin_tui() {
        # Read bytes rather than echoing characters. Canonical serial input is
        # unchanged; disabling ISIG here lets Escape/Ctrl-C return to recovery
        # without killing dracut or leaving the terminal in raw mode.
        stty -echo -icanon -isig min 1 time 0 <&3 2>/dev/null || return 1
        pin=""
        render_card
        render_mask
        newline=$(printf '\n.'); newline=${newline%.}
        carriage=$(printf '\r')
        backspace=$(printf '\b')
        delete=$(printf '\177')
        escape=$(printf '\033')
        interrupt=$(printf '\003')
        eof=$(printf '\004')
        while :; do
            # A sentinel preserves a trailing newline in command substitution.
            key=$(dd bs=1 count=1 <&3 2>/dev/null; printf '.')
            key=${key%.}
            case "$key" in
                "$newline"|"$carriage") break ;;
                ''|"$escape"|"$interrupt"|"$eof") pin=""; break ;;
                "$backspace"|"$delete") pin=${pin%?} ;;
                *) pin="$pin$key" ;;
            esac
            render_mask
        done
        stty "$original_tty" -echo <&3 2>/dev/null || :
        unset key
        printf '\033[?25l' >&3
    }

    read_pin_plain() {
        stty -echo <&3 2>/dev/null || return 1
        printf '\nEnter TPM2 PIN for %s (empty for recovery passphrase): ' "$luks_name" >&3
        IFS= read -r pin <&3 2>/dev/null || pin=""
        printf '\n' >&3
    }

    read_pin_plymouth() {
        prompt="TPM2 PIN | Attempt $attempt/3 | Empty PIN for recovery"
        if [ "$attempt" -gt 1 ]; then
            prompt="Unlock failed. Retry $attempt/3 | Empty PIN for recovery"
        fi
        # Without --command the Plymouth client returns the secret on stdout.
        # Capture it directly; neither the theme nor the console gets its bytes.
        pin=$(plymouth ask-for-password --prompt="$prompt" 2>/dev/null)
    }

    attempt=1
    while [ "$attempt" -le 3 ]; do
        pin=""
        boot_mark 'PIN prompt ready'
        if [ "$tty_mode" = plymouth ] && ! read_pin_plymouth; then
            # Renderer/daemon failure should never make the disk unbootable.
            pin=""
            stop_plymouth
            prepare_console || exit 0
        fi
        if [ "$tty_mode" = tui ]; then
            read_pin_tui || pin=""
        elif [ "$tty_mode" != plymouth ]; then
            read_pin_plain || pin=""
        fi

        if [ -z "$pin" ]; then
            finish_screen
            printf 'conchy-tpm2: falling back to LUKS recovery passphrase.\n' >&3
            exit 0
        fi

        boot_mark 'PIN entered; attempting TPM2 unseal'
        if [ "$tty_mode" = tui ]; then
            card_row 6 '1;36' 'Unlocking disk...'
            move_to "$((top + 13))" 1
        elif [ "$tty_mode" = plymouth ]; then
            plymouth display-message --text='Unlocking disk...' >/dev/null 2>&1 || :
        fi
        if CONCHY_TPM2_PIN="$pin" conchy-system tpm unseal \
            --device "$luks_dev" \
            --pin-env CONCHY_TPM2_PIN \
            --unlock-name "$luks_name" >&3 2>&1; then
            unset pin
            boot_mark 'Encrypted volume unlocked'
            finish_screen
            printf 'conchy-tpm2: unlocked %s via TPM2+PIN.\n' "$luks_name" >&3
            exit 0
        fi

        unset pin
        if [ "$tty_mode" = plymouth ]; then
            plymouth hide-message --text='Unlocking disk...' >/dev/null 2>&1 || :
        fi
        printf 'conchy-tpm2: unlock failed (attempt %s/3).\n' "$attempt" >&3
        attempt=$((attempt + 1))
    done

    finish_screen
    printf 'conchy-tpm2: falling back to LUKS recovery passphrase.\n' >&3
) || :

return 0
