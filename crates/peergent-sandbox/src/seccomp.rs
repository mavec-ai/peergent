//! Classic-BPF seccomp filter generation for the Linux bubblewrap backend.
//!
//! The filter verifies the syscall ABI, denies x32 syscalls, returns EPERM for a
//! closed blocklist (namespace/mount API, io_uring, ptrace, keyctl, bpf, ...),
//! returns ENOSYS for `clone3` (so libc falls back to `clone`), rejects
//! `clone(CLONE_NEW*)`, and allowlists socket families (UNIX/INET/INET6/NETLINK).
//! The filter is pure safe Rust and loaded by `bwrap --seccomp FD` before exec.

use crate::error::SandboxError;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO_EPERM: u32 = 0x0005_0001;
const RET_ERRNO_ENOSYS: u32 = 0x0005_0000 | 38;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const SECCOMP_DATA_ARG0_LOW_OFFSET: u32 = 16;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const CLONE_NEW_MASK: u32 = 0x7e02_0080;
const ALLOWED_SOCKET_DOMAINS: &[u32] = &[1, 2, 10, 16]; // UNIX, INET, INET6, NETLINK

const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

/// Supported Linux seccomp ABI architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompArch {
    Aarch64,
    X86_64,
}

impl SeccompArch {
    /// Detect the host process architecture for filter generation.
    pub fn current() -> Result<Self, SandboxError> {
        match std::env::consts::ARCH {
            "aarch64" => Ok(SeccompArch::Aarch64),
            "x86_64" => Ok(SeccompArch::X86_64),
            _ => Err(SandboxError::Seccomp(
                "unsupported architecture for seccomp filter".to_string(),
            )),
        }
    }

    const fn audit_arch(self) -> u32 {
        match self {
            SeccompArch::Aarch64 => AUDIT_ARCH_AARCH64,
            SeccompArch::X86_64 => AUDIT_ARCH_X86_64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DenyAction {
    Eperm,
    Enosys,
}

struct SyscallRule {
    name: &'static str,
    nr: u32,
    action: DenyAction,
}

const fn rule(name: &'static str, nr: u32) -> SyscallRule {
    SyscallRule {
        name,
        nr,
        action: DenyAction::Eperm,
    }
}

// Syscall numbers from Linux UAPI headers (libc crate gnu/b64 tables).
const X86_64_RULES: &[SyscallRule] = &[
    rule("io_uring_setup", 425),
    rule("io_uring_enter", 426),
    rule("io_uring_register", 427),
    rule("ptrace", 101),
    rule("process_vm_readv", 310),
    rule("process_vm_writev", 311),
    rule("kcmp", 312),
    rule("process_mrelease", 448),
    rule("pidfd_getfd", 438),
    rule("pidfd_open", 434),
    rule("keyctl", 250),
    rule("add_key", 248),
    rule("request_key", 249),
    rule("bpf", 321),
    rule("perf_event_open", 298),
    rule("userfaultfd", 323),
    rule("mount", 165),
    rule("umount2", 166),
    rule("pivot_root", 155),
    rule("chroot", 161),
    rule("open_tree", 428),
    rule("move_mount", 429),
    rule("fsopen", 430),
    rule("fsconfig", 431),
    rule("fsmount", 432),
    rule("fspick", 433),
    rule("mount_setattr", 442),
    rule("unshare", 272),
    rule("setns", 308),
    rule("kexec_load", 246),
    rule("kexec_file_load", 320),
    rule("init_module", 175),
    rule("finit_module", 313),
    rule("delete_module", 176),
    rule("open_by_handle_at", 304),
    rule("name_to_handle_at", 303),
    rule("swapon", 167),
    rule("swapoff", 168),
    rule("reboot", 169),
    rule("acct", 163),
    SyscallRule {
        name: "clone3",
        nr: 435,
        action: DenyAction::Enosys,
    },
];

const AARCH64_RULES: &[SyscallRule] = &[
    rule("io_uring_setup", 425),
    rule("io_uring_enter", 426),
    rule("io_uring_register", 427),
    rule("ptrace", 117),
    rule("process_vm_readv", 270),
    rule("process_vm_writev", 271),
    rule("kcmp", 272),
    rule("process_mrelease", 448),
    rule("pidfd_getfd", 438),
    rule("pidfd_open", 434),
    rule("keyctl", 219),
    rule("add_key", 217),
    rule("request_key", 218),
    rule("bpf", 280),
    rule("perf_event_open", 241),
    rule("userfaultfd", 282),
    rule("mount", 40),
    rule("umount2", 39),
    rule("pivot_root", 41),
    rule("chroot", 51),
    rule("open_tree", 428),
    rule("move_mount", 429),
    rule("fsopen", 430),
    rule("fsconfig", 431),
    rule("fsmount", 432),
    rule("fspick", 433),
    rule("mount_setattr", 442),
    rule("unshare", 97),
    rule("setns", 268),
    rule("kexec_load", 104),
    rule("kexec_file_load", 294),
    rule("init_module", 105),
    rule("finit_module", 273),
    rule("delete_module", 106),
    rule("open_by_handle_at", 265),
    rule("name_to_handle_at", 264),
    rule("swapon", 224),
    rule("swapoff", 225),
    rule("reboot", 142),
    rule("acct", 89),
    SyscallRule {
        name: "clone3",
        nr: 435,
        action: DenyAction::Enosys,
    },
];

const X86_64_CLONE: u32 = 56;
const X86_64_SOCKET: u32 = 41;
const AARCH64_CLONE: u32 = 220;
const AARCH64_SOCKET: u32 = 198;

fn rules_for(arch: SeccompArch) -> &'static [SyscallRule] {
    match arch {
        SeccompArch::Aarch64 => AARCH64_RULES,
        SeccompArch::X86_64 => X86_64_RULES,
    }
}

fn syscall_numbers(arch: SeccompArch) -> (u32, u32) {
    match arch {
        SeccompArch::Aarch64 => (AARCH64_CLONE, AARCH64_SOCKET),
        SeccompArch::X86_64 => (X86_64_CLONE, X86_64_SOCKET),
    }
}

enum Sym {
    Raw {
        code: u16,
        k: u32,
    },
    /// Conditional jump: `jt` target label (or fallthrough if None), `jf`
    /// target label (or fallthrough if None). All targets must be forward.
    Jmp {
        code: u16,
        k: u32,
        jt: Option<&'static str>,
        jf: Option<&'static str>,
    },
    Ja(Option<&'static str>),
    Ret(u32),
    Label(&'static str),
}

fn build_program(arch: SeccompArch) -> Vec<Sym> {
    let (clone_nr, socket_nr) = syscall_numbers(arch);
    let mut items = vec![
        Sym::Raw {
            code: BPF_LD_W_ABS,
            k: SECCOMP_DATA_ARCH_OFFSET,
        },
        Sym::Jmp {
            code: BPF_JMP_JEQ_K,
            k: arch.audit_arch(),
            jt: Some("arch_ok"),
            jf: Some("deny_eperm"),
        },
        Sym::Label("arch_ok"),
        Sym::Raw {
            code: BPF_LD_W_ABS,
            k: SECCOMP_DATA_NR_OFFSET,
        },
        // Reject x32 syscalls (bit 30) on x86_64; harmless on aarch64.
        Sym::Jmp {
            code: BPF_JMP_JGE_K,
            k: X32_SYSCALL_BIT,
            jt: Some("deny_eperm"),
            jf: None,
        },
    ];
    for entry in rules_for(arch) {
        let target = match entry.action {
            DenyAction::Eperm => "deny_eperm",
            DenyAction::Enosys => "deny_enosys",
        };
        let _ = entry.name;
        items.push(Sym::Jmp {
            code: BPF_JMP_JEQ_K,
            k: entry.nr,
            jt: Some(target),
            jf: None,
        });
    }
    items.push(Sym::Jmp {
        code: BPF_JMP_JEQ_K,
        k: clone_nr,
        jt: Some("clone_check"),
        jf: None,
    });
    items.push(Sym::Jmp {
        code: BPF_JMP_JEQ_K,
        k: socket_nr,
        jt: Some("socket_check"),
        jf: None,
    });
    items.push(Sym::Ja(Some("allow")));

    items.push(Sym::Label("clone_check"));
    items.push(Sym::Raw {
        code: BPF_LD_W_ABS,
        k: SECCOMP_DATA_ARG0_LOW_OFFSET,
    });
    items.push(Sym::Raw {
        code: BPF_ALU_AND_K,
        k: CLONE_NEW_MASK,
    });
    items.push(Sym::Jmp {
        code: BPF_JMP_JEQ_K,
        k: 0,
        jt: Some("allow"),
        jf: Some("deny_eperm"),
    });

    items.push(Sym::Label("socket_check"));
    items.push(Sym::Raw {
        code: BPF_LD_W_ABS,
        k: SECCOMP_DATA_ARG0_LOW_OFFSET,
    });
    for domain in ALLOWED_SOCKET_DOMAINS {
        items.push(Sym::Jmp {
            code: BPF_JMP_JEQ_K,
            k: *domain,
            jt: Some("allow"),
            jf: None,
        });
    }
    items.push(Sym::Ret(RET_ERRNO_EPERM));

    items.push(Sym::Label("allow"));
    items.push(Sym::Ret(RET_ALLOW));
    items.push(Sym::Label("deny_eperm"));
    items.push(Sym::Ret(RET_ERRNO_EPERM));
    items.push(Sym::Label("deny_enosys"));
    items.push(Sym::Ret(RET_ERRNO_ENOSYS));
    items
}

fn assemble(items: &[Sym]) -> Result<Vec<u8>, SandboxError> {
    let mut labels = std::collections::HashMap::new();
    let mut pc = 0usize;
    for item in items {
        match item {
            Sym::Label(name) => {
                if labels.insert(*name, pc).is_some() {
                    return Err(SandboxError::Seccomp(
                        "duplicate seccomp BPF label".to_string(),
                    ));
                }
            }
            _ => pc += 1,
        }
    }
    let mut out = Vec::with_capacity(pc * 8);
    let mut index = 0usize;
    for item in items {
        let target_offset =
            |from: usize, label: Option<&'static str>| -> Result<u8, SandboxError> {
                let Some(label) = label else {
                    return Ok(0);
                };
                let target = labels.get(label).copied().ok_or_else(|| {
                    SandboxError::Seccomp("missing seccomp BPF label".to_string())
                })?;
                if target < from + 1 {
                    return Err(SandboxError::Seccomp(
                        "seccomp BPF jump must be forward".to_string(),
                    ));
                }
                let offset = target - (from + 1);
                u8::try_from(offset).map_err(|_| {
                    SandboxError::Seccomp("seccomp BPF jump offset exceeds u8".to_string())
                })
            };
        match item {
            Sym::Label(_) => continue,
            Sym::Raw { code, k } => {
                out.extend_from_slice(&code.to_le_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&k.to_le_bytes());
            }
            Sym::Jmp { code, k, jt, jf } => {
                let jt_offset = target_offset(index, *jt)?;
                let jf_offset = target_offset(index, *jf)?;
                out.extend_from_slice(&code.to_le_bytes());
                out.extend_from_slice(&[jt_offset, jf_offset]);
                out.extend_from_slice(&k.to_le_bytes());
            }
            Sym::Ja(label) => {
                let offset = target_offset(index, *label)?;
                out.extend_from_slice(&BPF_JMP_JA.to_le_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&u32::from(offset).to_le_bytes());
            }
            Sym::Ret(k) => {
                out.extend_from_slice(&BPF_RET_K.to_le_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&k.to_le_bytes());
            }
        }
        index += 1;
    }
    Ok(out)
}

/// Build the raw classic-BPF filter bytes accepted by `bwrap --seccomp FD`.
pub fn seccomp_filter_bytes_for(arch: SeccompArch) -> Result<Vec<u8>, SandboxError> {
    assemble(&build_program(arch))
}

/// Build the seccomp filter for the current architecture.
pub fn seccomp_filter_bytes() -> Result<Vec<u8>, SandboxError> {
    seccomp_filter_bytes_for(SeccompArch::current()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Decoded {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    fn decode(bytes: &[u8]) -> Vec<Decoded> {
        let (chunks, remainder) = bytes.as_chunks::<8>();
        assert!(remainder.is_empty());
        chunks
            .iter()
            .map(|chunk| Decoded {
                code: u16::from_le_bytes([chunk[0], chunk[1]]),
                jt: chunk[2],
                jf: chunk[3],
                k: u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            })
            .collect()
    }

    #[test]
    fn filters_for_both_arches_encode_arch_checks_and_balanced_returns() {
        for (arch, audit) in [
            (SeccompArch::Aarch64, AUDIT_ARCH_AARCH64),
            (SeccompArch::X86_64, AUDIT_ARCH_X86_64),
        ] {
            let bytes = seccomp_filter_bytes_for(arch).unwrap();
            let insns = decode(&bytes);
            assert!(insns.len() > 40 && insns.len() < 256);
            assert_eq!(insns[0].code, BPF_LD_W_ABS);
            assert_eq!(insns[0].k, SECCOMP_DATA_ARCH_OFFSET);
            assert_eq!(insns[1].code, BPF_JMP_JEQ_K);
            assert_eq!(insns[1].k, audit);
            // Every conditional branch must stay inside the program and target a RET.
            for (index, insn) in insns.iter().enumerate() {
                match insn.code {
                    BPF_JMP_JEQ_K | BPF_JMP_JGE_K => {
                        for (offset, is_true) in [(insn.jt, true), (insn.jf, false)] {
                            let target = index + 1 + usize::from(offset);
                            assert!(target < insns.len(), "branch out of range");
                            if is_true && offset != 0 {
                                assert!(
                                    matches!(insns[target].code, BPF_RET_K | BPF_LD_W_ABS),
                                    "unexpected true-branch target at {target}: {:?}",
                                    insns[target]
                                );
                            }
                        }
                    }
                    BPF_JMP_JA => {
                        let target = index + 1 + insn.k as usize;
                        assert!(target < insns.len());
                        assert_eq!(insns[target].code, BPF_RET_K);
                    }
                    _ => {}
                }
            }
            // Last instruction is a return; program has all three return actions.
            assert_eq!(insns.last().unwrap().code, BPF_RET_K);
            let rets: Vec<u32> = insns
                .iter()
                .filter(|i| i.code == BPF_RET_K)
                .map(|i| i.k)
                .collect();
            assert!(rets.contains(&RET_ALLOW));
            assert!(rets.contains(&RET_ERRNO_EPERM));
            assert!(rets.contains(&RET_ERRNO_ENOSYS));
        }
    }

    #[test]
    fn blocklist_clone3_enosys_socket_allowlist_and_clone_flags_are_present() {
        for arch in [SeccompArch::Aarch64, SeccompArch::X86_64] {
            let bytes = seccomp_filter_bytes_for(arch).unwrap();
            let insns = decode(&bytes);
            let rets_peer = |nr: u32, expected: u32| -> bool {
                insns.iter().enumerate().any(|(i, insn)| {
                    if insn.code != BPF_JMP_JEQ_K || insn.k != nr {
                        return false;
                    }
                    let target = i + 1 + usize::from(insn.jt);
                    insns
                        .get(target)
                        .is_some_and(|t| t.code == BPF_RET_K && t.k == expected)
                })
            };
            for entry in rules_for(arch) {
                let expected = match entry.action {
                    DenyAction::Eperm => RET_ERRNO_EPERM,
                    DenyAction::Enosys => RET_ERRNO_ENOSYS,
                };
                assert!(
                    rets_peer(entry.nr, expected),
                    "missing rule {} ({}) for {arch:?}",
                    entry.name,
                    entry.nr
                );
            }
            let (clone_nr, socket_nr) = syscall_numbers(arch);
            assert!(
                insns
                    .iter()
                    .any(|i| i.code == BPF_JMP_JEQ_K && i.k == clone_nr)
            );
            assert!(
                insns
                    .iter()
                    .any(|i| i.code == BPF_JMP_JEQ_K && i.k == socket_nr)
            );
            assert!(
                insns
                    .iter()
                    .any(|i| i.code == BPF_ALU_AND_K && i.k == CLONE_NEW_MASK)
            );
            for domain in [1u32, 2, 10, 16] {
                assert!(
                    insns
                        .iter()
                        .any(|i| i.code == BPF_JMP_JEQ_K && i.k == domain)
                );
            }
            // x32 guard exists.
            assert!(
                insns
                    .iter()
                    .any(|i| i.code == BPF_JMP_JGE_K && i.k == X32_SYSCALL_BIT)
            );
        }
    }

    #[test]
    fn duplicate_or_backward_labels_are_rejected() {
        let dup = [Sym::Label("a"), Sym::Label("a"), Sym::Ret(RET_ALLOW)];
        assert!(assemble(&dup).is_err());
        let backward = [
            Sym::Label("start"),
            Sym::Ja(Some("start")),
            Sym::Ret(RET_ALLOW),
        ];
        assert!(assemble(&backward).is_err());
    }

    #[test]
    fn filter_bytes_are_multiple_of_sock_filter_size() {
        for arch in [SeccompArch::Aarch64, SeccompArch::X86_64] {
            let bytes = seccomp_filter_bytes_for(arch).unwrap();
            assert_eq!(bytes.len() % 8, 0);
        }
    }
}
