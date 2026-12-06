# [2026-12-04] THE LOAD IS DONE BY qosmocon, started by the module qemu (40-qemu.sh) with QEMU:
# osmocon's options (-m, -i, -d, -s) and sockets. This module only checks and waits for it:
# the L1CTL socket, then « your code is running now » in osmocon.log.
MOD_REGISTER osmocon "Chargement du firmware (qosmocon)"
MOD_REQUIRED[osmocon]=1
MOD_DEPS[osmocon]="qemu pty"
MOD_TIMEOUT[osmocon]=30

: "${OSMOCON_MODEL:=romload}"
: "${L1CTL_SOCK_PATH:=/tmp/osmocom_l2}"

_osmocon_log() { printf '%s\n' "${LOG_DIR}/osmocon.log"; }
_osmocon_vivant() {   # no pid (or 0) = not alive: « kill -0 0 » would answer for the process group
    local p; p="$(cat "${RUN_DIR:-/tmp/calypso}/osmocon.pid" 2>/dev/null)"
    case "$p" in ''|0|*[!0-9]*) return 1 ;; esac
    kill -0 "$p" 2>/dev/null
}

mod_osmocon_check() {
    [ -x "${QOSMOCON:-}" ] || {
        mod_hint "ninja -C ${QEMU_TREE:-.}/build qosmocon"
        mod_fail "qosmocon introuvable : ${QOSMOCON:-<non défini>}"; return $MOD_RC_FAIL; }
    mod_ok
}

mod_osmocon_status() { _osmocon_vivant && have_unix "$L1CTL_SOCK_PATH"; }

mod_osmocon_start() {
    _osmocon_vivant || { mod_fail "qosmocon ne tourne pas (module qemu)"; return $MOD_RC_FAIL; }
    mod_say "qosmocon pid $(cat "${RUN_DIR:-/tmp/calypso}/osmocon.pid") : chargement sur ${OSMOCON_PTY:-$(cat "${RUN_DIR:-/tmp/calypso}/modem.pty" 2>/dev/null)}"
    mod_ok
}

mod_osmocon_wait() {
    local log; log="$(_osmocon_log)"
    if ! wait_until "${MOD_TIMEOUT[osmocon]}" "socket L1CTL $L1CTL_SOCK_PATH" \
         have_unix "$L1CTL_SOCK_PATH"; then
        modb_tail "$log" 15
        if _osmocon_vivant; then
            mod_hint "qosmocon vit mais n'a pas fini son romload : modèle inadapté (OSMOCON_MODEL=$OSMOCON_MODEL — « romload » attendu sous QEMU)"
            mod_fail "aucune socket L1CTL : le firmware n'a pas été chargé"
        else
            mod_hint "regardez $log"
            mod_fail "qosmocon est mort pendant le chargement"
        fi
        return $MOD_RC_FAIL
    fi
    wait_until "${MOD_TIMEOUT[osmocon]}" "fin du romload" grep -aq "your code is running now" "$log" || {
        modb_tail "$log" 15; mod_fail "romload non termine (voir $log)"; return $MOD_RC_FAIL; }
    mod_say "firmware chargé, socket L1CTL ouverte"
    mod_ok
}

# qosmocon stops with QEMU (module qemu): nothing more here than the socket
mod_osmocon_stop() {
    rm -f "$L1CTL_SOCK_PATH" "$L1CTL_SOCK_PATH"_[0-9]*
    return 0
}
