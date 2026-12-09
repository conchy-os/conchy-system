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
        blkid \
        grep \
        tpm2_createprimary \
        tpm2_load \
        tpm2_startauthsession \
        tpm2_policypcr \
        tpm2_policyauthvalue \
        tpm2_unseal \
        tpm2_flushcontext

    # tpm2-tools dlopen()s libtss2-tcti-device.so.0 at runtime via libtss2-tctildr.
    inst_libdir_file \
        "libtss2-tcti-device.so*" \
        "libtss2-tctildr.so*" \
        "libtss2-esys.so*" \
        "libtss2-sys.so*" \
        "libtss2-mu.so*" \
        "libtss2-rc.so*"

    inst_hook initqueue/settled 10 "$moddir/conchy-tpm2-unlock.sh"
}
