# qosmocon : osmocon for qosmo. Without -p it starts qemu-system-arm
# (machine calypso) itself and loads the firmware on its modem pty; same
# options as osmocon otherwise. See qosmocon.c.
#
# [2026-12-04] Sources taken from osmocom-bb (src/host/osmocon/osmocon.c with
# the bench's Kc filter, tpu_debug.c, target/firmware/comm/sercomm.c): qosmo
# no longer needs an osmocom-bb checkout to load a firmware.
# `ninja install` puts it in <prefix>/bin/qosmocon, next to qemu-system-arm.
libosmocore_qc = dependency('libosmocore', required: false)
if libosmocore_qc.found()
  qosmocon_exe = executable('qosmocon',
    files('qosmocon.c', 'tpu_debug.c', 'sercomm.c'),
    c_args: [
      '-DHOST_BUILD',
      '-DPACKAGE_VERSION="' + qosmo_version + '"',
      '-Wno-unused-result', '-Wno-error', '-Wno-discarded-qualifiers',
      '-Wno-vla', '-Wno-missing-prototypes', '-Wno-missing-declarations',
    ],
    include_directories: include_directories('.'),
    dependencies: [libosmocore_qc],
    install: true,
    install_dir: get_option('bindir'),
  )
  # `ninja qosmocon` from build/ (the target itself is tools/qosmocon/qosmocon)
  alias_target('qosmocon', qosmocon_exe)
  # [2026-12-06] `make install` / `ninja install` also links it into /usr/local/bin,
  # so that `qosmocon` is typed without its path. It finds qemu-system-arm next to
  # its real file (/proc/self/exe), so through the link too.
  install_symlink('qosmocon',
    pointing_to: get_option('prefix') / get_option('bindir') / 'qosmocon',
    install_dir: '/usr/local/bin')
else
  message('qosmocon : libosmocore absent, qosmocon non construit')
endif
