#!/bin/bash
# Dracut module 90conchy-tpm2: TPM2 + PIN LUKS2 unlocking for Conchy OS.

check() {
    require_binaries conchy-system cryptsetup tpm2_unseal tpm2_createprimary || return 1
    if [[ $hostonly ]]; then
        [[ -c /dev/tpmrm0 ]] || return 1
    fi
    return 0
}

depends() {
    echo crypt dm
    return 0
}

installkernel() {
    instmods tpm tpm_tis_core tpm_tis tpm_crb
}

install() {
    inst_multiple \
        conchy-system \
        cryptsetup \
        stty \
        dd \
        blkid \
        grep \
        tpm2_createprimary \
        tpm2_load \
        tpm2_startauthsession \
        tpm2_policypcr \
        tpm2_policyauthvalue \
        tpm2_unseal \
        tpm2_flushcontext

    # Optional larger console font for HiDPI Linux VTs. Serial consoles remain
    # plain and the hook restores the original font before boot continues.
    local font=/usr/share/kbd/consolefonts/latarcyrheb-sun32.psfu.gz
    if [[ -f $font ]]; then
        inst_multiple -o setfont gzip
        inst_simple "$font"
    fi

    # tpm2-tools dlopen()s libtss2-tcti-device.so.0 at runtime via libtss2-tctildr.
    inst_libdir_file \
        "libtss2-tcti-device.so*" \
        "libtss2-tctildr.so*" \
        "libtss2-esys.so*" \
        "libtss2-sys.so*" \
        "libtss2-mu.so*" \
        "libtss2-rc.so*"

    inst_hook initqueue/settled 10 "$moddir/conchy-tpm2-unlock.sh"
    if dracut_module_included plymouth; then
        # Void tags graphics devices for Plymouth with this package-specific
        # rule. Without it the daemon falls back to the text renderer.
        if [[ -f /usr/lib/udev/rules.d/71-plymouth-seat.rules ]]; then
            inst_rules 71-plymouth-seat.rules
        fi
        # Older plymouth-populate-initrd releases omit the script plugin's
        # dynamically loaded text renderer and its fonts.
        inst_multiple -o /usr/lib/plymouth/label.so /usr/lib/plymouth/label-pango.so
        inst_multiple -o /etc/fonts/fonts.conf \
            /usr/share/fonts/TTF/DejaVuSans.ttf \
            /usr/share/fonts/TTF/DejaVuSans-Bold.ttf
    fi
    # Void/runit has no plymouth-quit.service. Release the VT after dracut's
    # new-root handoff (including the standard LUKS recovery path).
    if dracut_module_included plymouth && ! dracut_module_included systemd; then
        inst_hook pre-pivot 95 "$moddir/conchy-plymouth-quit.sh"
    fi
}
