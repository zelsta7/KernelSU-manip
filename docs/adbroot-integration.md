# ADB-root integration

`CONFIG_KSU_FEATURE_ADBROOT=y` must be present in the final rooted kernel
configuration. The Kconfig default does not override an explicit disabled
entry in a saved configuration. Disabled builds do not register the feature
and managers correctly report it as unsupported.

Run `python3 scripts/check-adbroot-config.py /path/to/rooted.config` to check
the integration and each supplied rooted profile. Use `--kernel` to check a
vendored driver directory. This is a source/config check, not a boot test.

Compiling support does not enable root automatically: the runtime feature
starts disabled and remains manager-controlled. Userspace installation of
`libadbroot.so`, the manager toggle and restarting adbd are also required.
SELinux should remain enforcing.

The custom BakaSU driver version is now 35350 (32748 + 2602), as requested.
This is a downstream version label, not an assertion that all changes from
an upstream build numbered 35350 have been imported. The published upstream
v1.0.0 release has manager assets numbered 35341.
