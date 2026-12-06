# [2026-12-04] QEMU IS STARTED BY qosmocon (tools/qosmocon): qemu-system-arm -M calypso AND the
# romload of the firmware on its modem pty, one process (osmocon's options and sockets). The
# modules pty and osmocon only wait for what it publishes. QOSMO_LAUNCHER is no longer used.
MOD_REGISTER qemu "Émulateur Calypso (QEMU, par qosmocon)"
MOD_REQUIRED[qemu]=1
MOD_DEPS[qemu]="prereqs"
MOD_TIMEOUT[qemu]=30

: "${QEMU_LOG_MAX:=$((64 * 1024 * 1024))}"
: "${QEMU_LOG_HEAD:=$((8 * 1024 * 1024))}"

# [2026-12-04] QEMU's datadir. QEMU relocates its build-time datadir (<prefix>/share/qemu)
# against the directory the binary runs from: build/qemu-system-arm reads
# $QEMU_TREE/share/qemu, and dies without it (« could not read keymap file: 'en-us' »).
# That link used to be VERSIONED, absolute (/opt/GSM/qemu-install/share/qemu): broken for
# whoever cloned elsewhere. It is made here, on this machine: the installed datadir if
# there is one, else the build's own bundle (build/qemu-bundle/<prefix>/share/qemu,
# written by every ninja), as a relative link.
qemu_datadir() {
    local d="$QEMU_TREE/share/qemu" c
    [ -e "$d/keymaps/en-us" ] && return 0
    c="${QEMU_PREFIX:-/opt/GSM/qemu-install}/share/qemu"
    if [ ! -e "$c/keymaps/en-us" ]; then
        c="$(cd "$QEMU_TREE" && find build/qemu-bundle -type d -path '*/share/qemu' 2>/dev/null | head -1)"
        [ -n "$c" ] && c="../$c"     # relative to $QEMU_TREE/share
    fi
    if [ -z "$c" ] || ! ( cd "$QEMU_TREE/share" 2>/dev/null || mkdir -p "$QEMU_TREE/share" && cd "$QEMU_TREE/share" && [ -e "$c/keymaps/en-us" ] ); then
        mod_fail "datadir QEMU introuvable ($QEMU_TREE/share/qemu)"
        mod_hint "ninja -C ${QEMU_TREE}/build (cree build/qemu-bundle), ou QEMU_PREFIX=<prefix d installation>"
        return 1
    fi
    { [ -L "$d" ] || [ ! -e "$d" ]; } && ln -sfn "$c" "$d" && mod_say "datadir QEMU : $d -> $c"
    [ -e "$d/keymaps/en-us" ]
}

mod_qemu_check() {
    [ -x "${QEMU_BIN:-}" ] || { mod_fail "binaire QEMU absent : ${QEMU_BIN:-<non défini>}"
                                mod_hint "compilez-le : ./configure --target-list=arm-softmmu && ninja -C build qemu-system-arm"
                                return $MOD_RC_FAIL; }
    qemu_datadir || return $MOD_RC_FAIL
    [ -r "${FIRMWARE_ELF:-}" ] || { mod_fail "firmware ARM introuvable : ${FIRMWARE_ELF:-<non défini>}"; return $MOD_RC_FAIL; }
    [ -r "${FIRMWARE_BIN:-}" ] || { mod_fail "image firmware illisible : ${FIRMWARE_BIN:-<non défini>}"; return $MOD_RC_FAIL; }
    [ -x "${QOSMOCON:-}" ] || { mod_fail "qosmocon absent : ${QOSMOCON:-<non défini>}"
                                mod_hint "compilez-le : ninja -C ${QEMU_TREE:-.}/build qosmocon"
                                return $MOD_RC_FAIL; }
    mod_ok
}

mod_qemu_status() { have_proc "qemu-system-arm.*calypso"; }

_qemu_save_head() {
    local src="$1" dst="$2" taille="$3" i=0
    while [ "$i" -lt 120 ]; do
        if [ -s "$src" ] && [ "$(stat -c %s "$src" 2>/dev/null || echo 0)" -ge "$taille" ]; then
            head -c "$taille" "$src" > "$dst" 2>/dev/null
            return 0
        fi
        sleep 1; i=$(( i + 1 ))
    done
    [ -s "$src" ] && head -c "$taille" "$src" > "$dst" 2>/dev/null
    return 0
}

_qemu_log_guard() {
    local f="$1" max="$2" qpid="$3" n=0
    while kill -0 "$qpid" 2>/dev/null; do
        if [ -f "$f" ] && [ "$(stat -c %s "$f" 2>/dev/null || echo 0)" -gt "$max" ]; then
            n=$((n+1))
            printf '\n--- journal remis à zéro (%d fois) : plafond de %s octets atteint.\n--- La tête du journal est conservée dans qemu-tete.log ---\n' \
                   "$n" "$max" > "$f"
        fi
        sleep 5
    done
}

mod_qemu_start() {
    local qlog="${LOG_DIR}/qemu.log" qpid
    mod_say "machine  : calypso"
    mod_say "journal  : $qlog (plafond ${QEMU_LOG_MAX} o)"
    # qosmocon (tools/qosmocon): QEMU with -M calypso -cpu arm946 -display none
    # -parallel none -serial pty x2 -kernel, its stdout+stderr in qemu.log (41-pty
    # keeps reading "redirected to /dev/pts/N"), $RUN_DIR/modem.pty, and the
    # romload of FIRMWARE_BIN on that pty. SIGTERM to qosmocon stops QEMU.
    # ARM gdbstub ACTIVE here too (tcp::$CALYPSO_GDB_PORT, 1234): QEMU only
    # stops when a client connects, so no cost as long as it is unused. This
    # is what 44-gdb-telnet.sh attaches on demand (telnet localhost 44444,
    # target running). CALYPSO_GDB_PORT=off to disable.
    : "${CALYPSO_GDB_PORT:=1234}"
    # -display none -parallel none (set by qosmocon).
    # The calypso machine has no screen. Without -display, QEMU takes its
    # graphical default (SDL is compiled in) and wires its default devices to
    # virtual consoles; both serial ports being taken (-serial pty) and the
    # monitor too, only the parallel port is left: an empty SDL window titled
    # "parallel0", which grabs the keyboard, while the boot happens on the
    # ptys. -parallel none also removes the chardev (`info chardev` still shows
    # it as `vc` with -display none alone).
    # icount / in_asm trace, off by default (./run.sh --icount / --asm):
    #   QEMU_ICOUNT=auto|shift=N,…   -> -icount
    #   QEMU_ASM=1|FILE              -> -d in_asm -D FILE (default $LOG_DIR/qemu-asm.log)
    #   QEMU_ASM_FLAGS=…             replaces in_asm (in_asm,exec,nochain: every execution, too slow for attach)
    #   QEMU_ASM_FILTRE=…            adds -dfilter
    # Passed to QEMU after `--`.
    local -a qx=()
    case "${QEMU_ICOUNT:-}" in ''|0|off) ;; *) qx+=(-icount "$QEMU_ICOUNT") ;; esac
    case "${QEMU_ASM:-}" in
        ''|0|off) ;;
        1) qx+=(-d "${QEMU_ASM_FLAGS:-in_asm}" -D "${LOG_DIR}/qemu-asm.log") ;;
        *) qx+=(-d "${QEMU_ASM_FLAGS:-in_asm}" -D "$QEMU_ASM") ;;
    esac
    [ -n "${QEMU_ASM:-}" ] && [ -n "${QEMU_ASM_FILTRE:-}" ] && qx+=(-dfilter "$QEMU_ASM_FILTRE")
    [ "$CALYPSO_GDB_PORT" = off ] || qx+=(-gdb "tcp::$CALYPSO_GDB_PORT")
    [ "${#qx[@]}" -gt 0 ] && mod_say "extra    : ${qx[*]}"
    : "${OSMOCON_MODEL:=romload}" "${OSMOCON_INTER_BYTE_DELAY:=100}" "${OSMOCON_DEBUG:=tr}"
    : "${L1CTL_SOCK_PATH:=/tmp/osmocom_l2}" "${L1CTL_SOCK_N:=1}"   # + ${L1CTL_SOCK_PATH}_1.._N (qosmocon -N)
    mod_say "qosmocon : $QOSMOCON (QEMU $QEMU_BIN, gdbstub ARM : $CALYPSO_GDB_PORT)"
    mod_say "firmware : $FIRMWARE_BIN (-m $OSMOCON_MODEL, L1CTL $L1CTL_SOCK_PATH + ${L1CTL_SOCK_N} : ${L1CTL_SOCK_PATH}_1..)"
    rm -f "${RUN_DIR}/qemu.pid" "$L1CTL_SOCK_PATH" "$L1CTL_SOCK_PATH"_[0-9]* 2>/dev/null
    QEMU_CPU=arm946 setsid stdbuf -oL -eL "$QOSMOCON" -Q "$QEMU_BIN" -L "$qlog" -P "${RUN_DIR}/qemu.pid" \
        -o "${RUN_DIR}/modem.pty" -m "$OSMOCON_MODEL" -i "$OSMOCON_INTER_BYTE_DELAY" -d "$OSMOCON_DEBUG" \
        -s "$L1CTL_SOCK_PATH" -N "$L1CTL_SOCK_N" -D "${CALYPSO_DSP_EXTERN:-none}" -k "$FIRMWARE_ELF" "$FIRMWARE_BIN" \
        -- -monitor "unix:${RUN_DIR}/qemu-monitor.sock,server,nowait" "${qx[@]}" \
        >>"${LOG_DIR}/osmocon.log" 2>&1 </dev/null &
    printf '%s\n' "$!" > "${RUN_DIR}/osmocon.pid"
    wait_until 10 "QEMU lancé par qosmocon" test -s "${RUN_DIR}/qemu.pid" || {
        modb_tail "${LOG_DIR}/osmocon.log" 15; mod_fail "qosmocon n'a pas lancé QEMU"; return $MOD_RC_FAIL; }
    qpid="$(cat "${RUN_DIR}/qemu.pid")"
    ( trap '' HUP; _qemu_save_head "$qlog" "${LOG_DIR}/qemu-tete.log" "${QEMU_LOG_HEAD}" ) >/dev/null 2>&1 </dev/null &
    ( trap '' HUP; _qemu_log_guard "$qlog" "$QEMU_LOG_MAX" "$qpid" ) >/dev/null 2>&1 </dev/null &
    mod_say "tête     : ${LOG_DIR}/qemu-tete.log"
    mod_ok
}

_qemu_running() {
    local sock="$1"
    printf 'info status\n' \
        | timeout 3 socat -t 1 - "UNIX-CONNECT:$sock" 2>/dev/null \
        | grep -q 'VM status: running'
}

mod_qemu_wait() {
    local sock="${RUN_DIR}/qemu-monitor.sock" qlog="${LOG_DIR}/qemu.log"
    wait_until "${MOD_TIMEOUT[qemu]}" "socket du moniteur QEMU" have_unix "$sock" || return $MOD_RC_FAIL
    local qpid; qpid="$(cat "${RUN_DIR}/qemu.pid" 2>/dev/null || echo 0)"
    if ! kill -0 "$qpid" 2>/dev/null; then
        modb_tail "$qlog" 20
        mod_hint "cause typique : machine type ou firmware invalide"
        mod_fail "QEMU a démarré puis s'est arrêté"
        return $MOD_RC_FAIL
    fi
    if command -v socat >/dev/null 2>&1; then
        wait_until "${MOD_TIMEOUT[qemu]}" "machine virtuelle en marche" _qemu_running "$sock" || {
            modb_tail "$qlog" 20
            mod_hint "socat - UNIX-CONNECT:$sock puis « info status » pour voir l'état de la machine"
            return $MOD_RC_FAIL
        }
    else
        wait_until "${MOD_TIMEOUT[qemu]}" "PTY série alloués" grep -aq 'label serial1' "$qlog" || {
            modb_tail "$qlog" 20
            return $MOD_RC_FAIL
        }
    fi
    mod_ok
}

mod_qemu_stop() {
    # A pid file read as empty or 0 must never reach kill: « kill 0 » sends SIGTERM to the whole
    # process group, start.sh and the osmo-banc service included (2026-12-04: the red phone died on
    # « Arret de la pile avant demarrage », before any start, when osmocon.pid did not exist).
    local f p
    for f in qemu.pid osmocon.pid; do
        p="$(cat "${RUN_DIR}/$f" 2>/dev/null)"
        case "$p" in ''|0|*[!0-9]*) ;; *) kill "$p" 2>/dev/null ;; esac
    done
    # Its own QEMU only (the pid files above): never pkill qemu-system-arm, the QEMU of
    # c54x_exe/run.sh (another launcher, other pid files) would go with it.
    rm -f "${RUN_DIR}/qemu.pid" "${RUN_DIR}/osmocon.pid" "${RUN_DIR}/qemu-monitor.sock"
    rm -f /dev/shm/calypso_kc /dev/shm/calypso_kc_l1     # written by its qosmocon (Kc filter)
    return 0
}
