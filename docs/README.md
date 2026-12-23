## *xxKSU*

KernelSU driver tree used by the **selene** (Redmi 10, mt6769) kernel.

Fork of [KernelSU](https://github.com/tiann/KernelSU) carrying the
[Backslashxx/BakaSU](https://github.com/Baka-SU/BakaSU) kernel-side improvements plus
multi-manager support, so one kernel image accepts several manager APKs.

<p align="center">
  <a href="https://github.com/zelsta7/KernelSU-manip">
    <img src="https://img.shields.io/badge/GitHub-KernelSU--manip-181717?style=flat&logo=github&logoColor=white" />
  </a>
</p>

---

## 🔧 Integration

Select and review an exact corrected commit before integration. `main` is not
implicitly upgraded by checking out the separate UAPI 7 development worktree.
Run the downloaded and inspected setup script from the kernel root with that
explicit commit:

```sh
sh /path/to/reviewed/kernel/setup.sh <verified-commit>
```

This creates `<kernel-root>/KernelSU`, symlinks `drivers/kernelsu` to its `kernel`
directory, and edits driver build wiring. It does not update an existing tracked
copy safely: do not run it over a tracked `drivers/kernelsu` import. For copied
imports, compare the complete directory against the reviewed source manifest.

Other invocations:

```sh
sh setup.sh                 # update to the latest main
sh setup.sh <commit-or-tag> # pin a specific revision
sh setup.sh --cleanup       # revert everything
```

---

## 🌿 Source selection

The current release validation targets official KernelSU 32767, BakaSU 35341
and KazeSU 35418 for their common root/module/profile operations.
Next API-5 compatibility is deferred by user decision. Kaze-specific stealth,
extensions, spoofing and guard-module features are not implemented by enrollment.
Other branches and historical tags can implement different contracts.
Neither a branch name nor a displayed version proves a copied kernel directory
contains the selected revision. See [UAPI 7 integration](uapi7-integration.md).

---

## ✅ Manager contract and release evidence

The implemented API remains **7**. A certificate match is not
an API compatibility test. Do not suppress API mismatch checks or change APK
version/signature checks to make older release managers appear compatible.

| manager | UAPI reported | version reported |
|---|---|---|
| [KernelSU](https://github.com/tiann/KernelSU) | 7 | `v3.3.1-32748` |
| [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next) | 7 | `v3.4.2-33355` |
| [BakaSU / ReSukiSU](https://github.com/Baka-SU/BakaSU) | 7 | `v4.2.0-rc3-35350` (downstream label; see [integration notes](adbroot-integration.md)) |
| [KazeSU](https://github.com/KazeSU/KazeSU) | 7 | Actual core `v3.3.1-32748`, not a Kaze build claim |

These inherited version labels identify the configured downstream build, not
proof that all code or any manager APK matches that upstream revision. They do
not override the implemented UAPI. Official 32767 and latest Baka v1.0.0 **35341**
APKs implement **7**. Baka35341's actual applicationId is still
`com.resukisu.resukisu`, already allowed; `org.bakasu.bakasu` is its JNI/code
namespace, not its installed package ID. Its unchanged APK passes the existing
Baka certificate matcher. No package/certificate trust expansion or backend
version-label bump is needed for Baka. Kaze v1.0.2 **35418** also reports API7
in its actual release JNI. Its exact `com.kazesu.manager` package and verified
release signer are enrolled together as distinct signature index3. Other
package/signer pairings reject. Runtime validation remains required for all three.

Older Baka35309 implements 6; Next33355 implements 5. Neither is an exact-7
client. Next compatibility is **deferred**, with no API-5 selector retained.
Baka's optional live mount-list GETLIST remains deliberately unsupported;
persistent config and add/delete/wipe operations are separate.

The December 11, 2026 [upstream audit](upstream-20261211.md) is historical and
describes a different released-manager update, not this corrected UAPI 7 tree.

---

## ⚙️ Requirements

Before building your kernel:

- Remove all other hook implementations (to avoid conflicts)
- Enable one of:

```config
CONFIG_KSU=y
CONFIG_KSU_TAMPER_SYSCALL_TABLE=y
```

```config
CONFIG_KSU=y
# CONFIG_KSU_TAMPER_SYSCALL_TABLE is not set
CONFIG_KSU_HACK_ARM64_BRANCH_LINK=y
```

Hook queries describe the configured mechanism (`Syscall table`, `ARM64 branch`,
or `Manual`), not successful runtime installation. This tree does not implement
tracepoint hooking merely because the kernel supports tracepoints. Do not
disable unrelated kernel KPROBES support or use an undefined KSU hook option.

- Optional: implant the latest SUSFS into your kernel source

```config
CONFIG_KSU_SUSFS=y
```

---

## 📝 Integration notes

- Recommended to use a clean kernel source
- Do not mix with other hooking methods
- The driver tree is built as a single unit (`kernel/ksu.o`), not per-file objects
- Always perform a full rebuild after changing configs

## Credits

- [tiann/KernelSU](https://github.com/tiann/KernelSU) — base project
- [backslashxx](https://github.com/backslashxx) / [Baka-SU](https://github.com/Baka-SU/BakaSU) — kernel-side improvements
- [manipvlator](https://github.com/manipvlator) — tree this fork was cut from
