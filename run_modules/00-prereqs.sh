#!/bin/bash
# run_modules/00-prereqs.sh - what qosmocon needs: QEMU, qosmocon, the firmware, a run directory.
#
# [2026-12-04] qosmo/run.sh starts ONLY the emulated Calypso: qosmocon (qemu-system-arm -M calypso
# and the romload of the firmware), its PTY, its gdb console. The operator (core network, BTS,
# side-car, tmux) moved to operator/operateur/run.sh (command operator), which calls this run.sh (module calypso).

MOD_REGISTER prereqs "Prérequis de qosmocon (QEMU, firmware, répertoires)"
MOD_REQUIRED[prereqs]=1
MOD_TIMEOUT[prereqs]=5

: "${QEMU_MON_SOCK:=${RUN_DIR}/qemu-monitor.sock}"
: "${L1CTL_SOCK_PATH:=/tmp/osmocom_l2}"

mod_prereqs_check() {
    local missing="" v p
    for v in QEMU_BIN QOSMOCON FIRMWARE_ELF FIRMWARE_BIN; do
        p="${!v:-}"
        [ -n "$p" ] && [ -e "$p" ] || missing="$missing $v"
    done
    if [ -n "$missing" ]; then
        mod_hint "ninja -C ${QEMU_TREE}/build qemu-system-arm qosmocon ; chemins : environnement/bench.env, ./run.sh --check-paths"
        mod_fail "dépendances introuvables :$missing"
        return $MOD_RC_FAIL
    fi
    mod_ok
}

mod_prereqs_status() { return $MOD_RC_FAIL; }

mod_prereqs_start() {
    mkdir -p "$RUN_DIR" "$LOG_DIR/mod" || { mod_fail "création impossible : $RUN_DIR / $LOG_DIR"; return $MOD_RC_FAIL; }
    # the romload is read in osmocon.log: the one of a previous run would answer for this one
    # alive only with a real pid: « kill -0 0 » would answer for the process group
    _op="$(cat "$RUN_DIR/osmocon.pid" 2>/dev/null)"; _op_vivant=0
    case "$_op" in ''|0|*[!0-9]*) ;; *) kill -0 "$_op" 2>/dev/null && _op_vivant=1 ;; esac
    if [ -s "$LOG_DIR/osmocon.log" ] && [ "$_op_vivant" = 0 ]; then
        mv -f "$LOG_DIR/osmocon.log" "$LOG_DIR/osmocon.$(date +%Y%m%d_%H%M%S).log"
        ls -1t "$LOG_DIR"/osmocon.2*.log 2>/dev/null | tail -n +11 | xargs -r rm -f
    fi
    mod_say "qemu      : $QEMU_BIN"
    mod_say "qosmocon  : $QOSMOCON"
    mod_say "firmware  : $FIRMWARE_ELF"
    mod_say "exécution : $RUN_DIR   journaux : $LOG_DIR"
    mod_say "L1CTL     : $L1CTL_SOCK_PATH   moniteur : $QEMU_MON_SOCK"
    export QEMU_MON_SOCK L1CTL_SOCK_PATH
    mod_ok
}
