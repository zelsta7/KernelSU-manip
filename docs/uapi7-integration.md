# UAPI 7 integration contract (2026-12-22)

The fixed-width UAPI 7 UID policy snapshot/event commands are unchanged from
the inspected KernelSU, KernelSU-Next and BakaSU source contracts. The public
and kernel-side headers must remain wire-identical. Permission checks, signed
certificate identities, allowed package names and real SELinux SID/AVC checks
are not relaxed by this integration.

## Deliberate safe behavior

- Mount-list modes 107/200 return the calling task's `size_t` (4 bytes for an
  ARM32 compat task, 8 bytes for native ARM64). Overflow rejects before copying.
- Pointer-only GETLIST modes 108/201 return `-EOPNOTSUPP` on both native and
  compat, without writing the buffer. They carry neither capacity nor a
  generation; a previous size query cannot bound a concurrent fetch. No new
  meaning is assigned to flags or to an existing command. Add/delete/wipe are
  unaffected. Callers must handle this failure; an unbounded fallback is unsafe.
  Official UAPI-7 manager operations do not use this extension. The inspected
  Baka UAPI-7 source does use mode201 for optional live mount-list display, so
  that display is unsupported even with a matching API-7 manager; persistent
  configuration and add/delete/wipe remain separate supported operations.
- GET_MANAGERS returns actual copied entries in `count`, and the full current
  count in `total_count`; its existing packed layout and command are unchanged.
- A complete empty manager scan revokes removed managers. Incomplete package
  reads, directory scans, APK I/O/crypto-service failures or inconsistent
  package-to-UID data do not publish a partial list or prune profiles. Explicit
  malformed/unsupported/untrusted APKs still reject. Retry on a later boot or
  package event; preservation on I/O failure is not permission to trust a new APK.
- Dynamic-manager commands retain the existing package-name restrictions.
  Kaze's exact package additionally requires its pinned built-in certificate,
  not a dynamic certificate. Custom-package dynamic registration is not supported here; it must not be
  treated as working because SET succeeds. There is no certificate bypass.
- Hook strings describe build configuration only; this driver does not assert
  hook-ready/tracepoint flag bits it cannot attest. Version-tag queries select
  the caller's configured family tag. Neither strings nor hidden audit output
  replace real credential/SELinux checks.
  The inspected official signed API-7 manager checks its manager bit, exact API
  and actual root availability, not HOOK_READY; clearing unproven flags does not
  itself force that manager inactive. Real hook installation still needs runtime
  validation.

## Manager/source availability

Locally inspected signed APKs: official KernelSU 32767 and latest BakaSU v1.0.0
35341 return UAPI **7**. Baka35341's actual manifest applicationId is
`com.resukisu.resukisu`, matching the release tag's default applicationId and
the existing exact package filter. `org.bakasu.bakasu` is its code/JNI namespace,
not this APK's package identity. No Baka package or certificate was added.
The actual APK SHA-256 is
`5c6bcda2f965bdefbdbb80ed4e9ebe0999c8619985beef4aee1c37bc4932a8da`;
release source tag v1.0.0 is `5a0e8dd6cbfe62690d8060a3c3e98d35fe686eac`.
It passes the unchanged actual APK parser as built-in Baka signature index 0.
The configured backend tag/version labels remain unchanged, not upgraded merely
to match a manager UI. Live pointer-only GETLIST stays unsupported as above.

Older Next33355 returns 5; Baka35309 returns 6. They remain recognition tests,
not compatible UAPI-7 clients. **Next API-5 compatibility is deferred by user
decision**; no per-family API-5 selector is retained.
No manager was rebuilt, re-signed or installed for this kernel correction.

## KazeSU v1.0.2 standard compatibility

The official ARM64 release APK `KazeSU_v1.0.2_35418-arm64-v8a-release.apk`
has SHA-256 `afce744ec8ad4b528431155d437a9cab5973c2da1b5e1143af2e8072c1b89248`.
Android apksigner verifies its single v2 signer. Its actual manifest package is
`com.kazesu.manager`; its certificate is 1308 bytes with SHA-256
`d91ed440459ff575f9bbdb0b294f8d679b1591a37538aafcf1d0073da5dbe968`.
That exact package/certificate pair is recognized as distinct manager signature
index 3; neither another built-in/dynamic certificate on that package nor the
Kaze certificate on another package may crown a manager. Existing manager
certificate/package handling is otherwise unchanged; no development alias is added.

Pinned release source tag v1.0.2 is
`6b9209f5d76b38c5f91ac28fa151c9736ec0da09`. The actual release JNI reports UAPI7,
matching its ksud's strict equality gate and the implemented common contract.
Standard root, module and v4 profile operations use the existing implementation;
Kaze gets the actual core version/tag, not a claimed Kaze build version. Event4
services retains the first-call return1/subsequent-call return0 behavior.

Fork API numbers alone do not establish equivalence: Kaze uses one-byte
`STEALTH_GET=0x80014b17` and `STEALTH_SET=0x40014b18`, unlike local nr23 fastbootd
and nr24 UID snapshot. Dispatch must compare complete command words. Both Kaze
stealth commands remain `-ENOTTY`; the release disables the unsupported toggle
and its ksud status prints `unsupported`. Kaze-only extension commands and
feature16 mount hiding remain unsupported as well. No readiness, stealth success,
API check bypass or global API override is introduced. Safe pointer-only GETLIST
failure remains unchanged. Host checks do not establish on-device compatibility
or support for Kaze-specific extras.

Available source references with matching UAPI 7 headers:

- official: `dc48a9d7b929957d5d0204390aaa1d4f6e37f8e6`;
- Next: `637c18ba359ea6e63bb7d32e1876853513dc447c`;
- Baka: `fa2d5e6d9b12ad1afea5e3c36463aca3ef6b42cd`.

The latest Baka release now supplies the authenticated API-7 APK noted above.
Source-header compatibility alone does not supply an officially signed APK.
Use an authenticated, verified exact-7 release when available, or keep the
release gate open. A locally built/re-signed app is not automatically trusted
by the existing production certificate policy. Do not change trust policy or
advertised UAPI to hide this limitation.

## Recommended ARM64 final variant gates

All enabled variants: `CONFIG_KSU=y`, `CONFIG_SECURITY_SELINUX=y`,
`CONFIG_KSU_TAMPER_SYSCALL_TABLE=y`, `CONFIG_KSU_LSM_SECURITY_HOOKS=y`,
`CONFIG_KSU_ENABLE_FULL_UID_CHECKS=y`; disable KSU debug, shell-always-su,
branch-link alternative and `KSU_DISABLE_32BIT_HOOKS`. Retain `CONFIG_COMPAT=y`
when the Android system uses ARM32. These are recommendations, not generated
or built final configs. Keep normal platform kernel security hardening.

- KSU-only baseline and KSU-only FPSGO: `CONFIG_KSU_SUSFS=n`.
- KSU+SUSFS: `CONFIG_KSU_SUSFS=y`, `CONFIG_THREAD_INFO_IN_TASK=y`; explicitly
  record each selected SUSFS subfeature. Optional experimental hiding and
  presentation features need separate testing; enabling them is not a security
  validation. Do not enable all hiding features just for a label.
- KSU-off baseline stays separate; it provides no enabled-KSU build evidence.

For each variant, record the complete config, compiler, source manifest and
manager/ksud hashes. Compile/link the actual imported directory; then verify
on-device native/compat behavior, permissions, manager replacement/removal,
snapshot events, rescue input and real policy enforcement. Never infer success
from a hook string, claimed version, UI status or a different tree's build log.

Host checks: `python3 scripts/check-uapi7.py` and
`python3 scripts/check-manager-apks.py /path/to/apks`. These use actual extracted
function bodies plus host shims and sanitizers; they do not prove kernel
locking, hardware operation or device policy behavior.
