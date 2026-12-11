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

Run this from the root of your kernel source:

```sh
curl -LSs "https://raw.githubusercontent.com/zelsta7/KernelSU-manip/refs/heads/main/kernel/setup.sh" | sh -s main
```

This clones the driver tree next to your kernel source (`../KernelSU`), symlinks it to
`drivers/kernelsu` and adds the `Makefile` / `Kconfig` entries. The kernel tree itself
stays clean.

Other invocations:

```sh
sh setup.sh                 # update to the latest main
sh setup.sh kazesu          # KazeSU-only tree (UAPI 7)
sh setup.sh <commit-or-tag> # pin a specific revision
sh setup.sh --cleanup       # revert everything
```

---

## 🌿 Branches

| branch | purpose | managers accepted |
|---|---|---|
| `main` | universal build | KernelSU, KernelSU-Next, BakaSU/ReSukiSU |
| `kazesu` | KazeSU only | KazeSU (UAPI 7) |

Both branches are the same tree; `kazesu` only narrows which manager is crowned as the
root manager.

---

## ✅ Supported managers

Pick one, whichever you like. Do **not** use spoofed versions — the kernel reports each
fork's own UAPI level, and a spoofed manager will show bogus compatibility warnings.

| manager | UAPI reported | version reported |
|---|---|---|
| [KernelSU](https://github.com/tiann/KernelSU) | 6 | `v3.3.1-32748` |
| [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next) | 5 | `v3.4.2-33355` |
| [BakaSU / ReSukiSU](https://github.com/Baka-SU/BakaSU) | 6 | `v4.2.0-rc3-35307-backslashxx` |
| [KazeSU](https://github.com/KazeKSU/KernelSU) | 7 | `v1.0.1-35056` (on `kazesu`) |
| [FinaSU](https://github.com/FinaSU/KernelSU) | — | `v1.7.0-33291` |
| [SukiSU](https://github.com/SukiSU-Ultra/SukiSU-Ultra) | — | `v3.0.0-35091` |

Versions are computed as `KSU_VERSION + <fork>_OFFSET` in `kernel/Makefile`, so bumping
the KernelSU base moves every fork together. Change an individual `*_OFFSET` only when
that fork releases a build that needs a different number.

The December 11, 2026 [upstream audit](upstream-20261211.md) records source
revisions, released APKs, signing certificates and API compatibility limits.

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

Both map to hook type **Hookless**. For kprobes-based hooking use
`CONFIG_KSU_KPROBES_KSUD=y` instead.

- Disable:

```config
# CONFIG_KPROBES is not set
```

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
