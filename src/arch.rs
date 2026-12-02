//! x86_64 GDT, 64-bit TSS, IDT (exceptions + INT 0x80 + IRQ0), 8259 PIC, and 100 Hz PIT.

use core::sync::atomic::{AtomicU64, Ordering};

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3;
pub const USER_CS: u16 = 0x20 | 3;
pub const TSS_SEL: u16 = 0x28;

pub const SYS_EXIT: u64 = 0;
pub const SYS_ACTUATE: u64 = 1;
pub const SYS_IPC_SEND: u64 = 2;
pub const SYS_IPC_RECV: u64 = 3;

pub type ActuateSyscallFn = fn(u64, u64, u64) -> i64;
pub type IpcSyscallFn = fn(u64, u64, u64, u64) -> i64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserExitReason {
    Exited(u64),
    Fault {
        vector: u64,
        error_code: u64,
        cr2: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserExit {
    pub reason: UserExitReason,
    pub arg0: u64,
    pub arg1: u64,
}

static TICKS: AtomicU64 = AtomicU64::new(0);

pub fn ticks() -> u64 {
    TICKS.load(Ordering::Acquire)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
pub fn halt_until_interrupt() {
    unsafe {
        core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub fn halt_until_interrupt() {}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod hw {
    use super::{UserExit, UserExitReason, TICKS, TSS_SEL, USER_CS, USER_DS};
    use core::arch::global_asm;
    use core::sync::atomic::Ordering;

    const PIC1_CMD: u16 = 0x20;
    const PIC1_DATA: u16 = 0x21;
    const PIC2_CMD: u16 = 0xA0;
    const PIC2_DATA: u16 = 0xA1;
    const PIT_CMD: u16 = 0x43;
    const PIT_CH0: u16 = 0x40;
    const PIT_DIVISOR_100HZ: u16 = 11932; // 1,193,182 Hz / 100 Hz

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct Tss64 {
        reserved0: u32,
        rsp0: u64,
        rsp1: u64,
        rsp2: u64,
        reserved1: u64,
        ist: [u64; 7],
        reserved2: u64,
        reserved3: u16,
        iomap_base: u16,
    }

    impl Tss64 {
        const fn new() -> Self {
            Self {
                reserved0: 0,
                rsp0: 0,
                rsp1: 0,
                rsp2: 0,
                reserved1: 0,
                ist: [0; 7],
                reserved2: 0,
                reserved3: 0,
                iomap_base: core::mem::size_of::<Self>() as u16,
            }
        }
    }

    #[repr(C, packed)]
    struct GdtPtr {
        limit: u16,
        base: u64,
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct IdtEntry {
        offset_low: u16,
        selector: u16,
        ist: u8,
        type_attr: u8,
        offset_mid: u16,
        offset_high: u32,
        zero: u32,
    }

    impl IdtEntry {
        const fn empty() -> Self {
            Self {
                offset_low: 0,
                selector: 0,
                ist: 0,
                type_attr: 0,
                offset_mid: 0,
                offset_high: 0,
                zero: 0,
            }
        }

        fn set_gate(&mut self, handler: u64, type_attr: u8) {
            self.offset_low = handler as u16;
            self.selector = 0x08;
            self.ist = 0;
            self.type_attr = type_attr;
            self.offset_mid = (handler >> 16) as u16;
            self.offset_high = (handler >> 32) as u32;
            self.zero = 0;
        }
    }

    #[repr(C, packed)]
    struct IdtPtr {
        limit: u16,
        base: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SyscallState {
        pub active: bool,
        pub kernel_cr3: u64,
        pub kernel_resume_rsp: u64,
        pub exit_kind: u64, // 0 = running, 1 = exit, 2 = fault
        pub arg0: u64,
        pub arg1: u64,
        pub fault_vec: u64,
        pub fault_err: u64,
        pub fault_cr2: u64,
        pub actuate_handler: Option<super::ActuateSyscallFn>,
        pub ipc_handler: Option<super::IpcSyscallFn>,
    }

    #[repr(C, align(16))]
    struct Ring0Stack([u8; 16384]);

    static mut RING0_STACK: Ring0Stack = Ring0Stack([0; 16384]);
    static mut TSS: Tss64 = Tss64::new();
    static mut GDT: [u64; 7] = [
        0x0000_0000_0000_0000, // 0x00: Null
        0x00AF_9A00_0000_FFFF, // 0x08: Kernel CS (64-bit, DPL=0)
        0x00AF_9200_0000_FFFF, // 0x10: Kernel DS (DPL=0)
        0x00AF_F200_0000_FFFF, // 0x18: User DS (DPL=3)
        0x00AF_FA00_0000_FFFF, // 0x20: User CS (64-bit, DPL=3)
        0,                     // 0x28: TSS low
        0,                     // 0x30: TSS high
    ];
    static mut IDT: [IdtEntry; 256] = [IdtEntry::empty(); 256];

    #[no_mangle]
    static mut SYSCALL_STATE: SyscallState = SyscallState {
        active: false,
        kernel_cr3: 0,
        kernel_resume_rsp: 0,
        exit_kind: 0,
        arg0: 0,
        arg1: 0,
        fault_vec: 0,
        fault_err: 0,
        fault_cr2: 0,
        actuate_handler: None,
        ipc_handler: None,
    };

    extern "sysv64" {
        fn isr_timer_stub();
        fn isr_spurious_stub();
        fn isr_ud_stub();
        fn isr_df_stub();
        fn isr_gp_stub();
        fn isr_pf_stub();
        fn isr_syscall_stub();
        fn enter_user_asm(entry: u64, user_rsp: u64, user_cr3: u64, user_cs: u64, user_ds: u64);
        fn return_to_kernel_asm(resume_rsp: u64, kernel_cr3: u64) -> !;
    }

    global_asm!(
        r#"
.global isr_timer_stub
isr_timer_stub:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    call timer_irq_handler
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    iretq

.global isr_spurious_stub
isr_spurious_stub:
    iretq

.global isr_ud_stub
isr_ud_stub:
    mov rdi, 6
    xor rsi, rsi
    mov rdx, [rsp + 8]
    jmp fault_common

.global isr_df_stub
isr_df_stub:
    mov rdi, 8
    mov rsi, [rsp]
    mov rdx, [rsp + 16]
    jmp fault_common

.global isr_gp_stub
isr_gp_stub:
    mov rdi, 13
    mov rsi, [rsp]
    mov rdx, [rsp + 16]
    jmp fault_common

.global isr_pf_stub
isr_pf_stub:
    mov rdi, 14
    mov rsi, [rsp]
    mov rdx, [rsp + 16]
    jmp fault_common

fault_common:
    # rdi = vec, rsi = err_code, rdx = cs
    call fault_rust_handler
    # Should never return unless kernel fault halts
1:
    cli
    hlt
    jmp 1b

.global isr_syscall_stub
isr_syscall_stub:
    # User passes: rax = num, rdi = arg0, rsi = arg1, rdx = arg2
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov rcx, rdx
    mov rdx, rsi
    mov rsi, rdi
    mov rdi, rax
    # Rust: syscall_rust_handler(num, arg0, arg1, arg2) -> i64 in rax
    call syscall_rust_handler
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    iretq

.global enter_user_asm
enter_user_asm:
    # rdi = entry, rsi = user_rsp, rdx = user_cr3, rcx = user_cs, r8 = user_ds
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    # Save current kernel RSP into SYSCALL_STATE.kernel_resume_rsp (offset 16)
    lea rax, [rip + SYSCALL_STATE]
    mov [rax + 16], rsp

    # Switch to user CR3
    mov cr3, rdx

    # Build iretq frame on kernel stack: SS, RSP, RFLAGS, CS, RIP
    push r8
    push rsi
    pushfq
    pop rax
    or rax, 0x200
    push rax
    push rcx
    push rdi
    iretq

.global return_to_kernel_asm
return_to_kernel_asm:
    # rdi = resume_rsp, rsi = kernel_cr3
    mov cr3, rsi
    mov rsp, rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    sti
    ret
"#
    );

    #[no_mangle]
    extern "sysv64" fn timer_irq_handler() {
        TICKS.fetch_add(1, Ordering::Release);
        unsafe { outb(PIC1_CMD, 0x20) };
    }

    #[no_mangle]
    extern "sysv64" fn fault_rust_handler(vec: u64, err_code: u64, cs: u64) -> ! {
        let cr2: u64;
        unsafe {
            core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
        }
        unsafe {
            let st = core::ptr::addr_of_mut!(SYSCALL_STATE);
            if (*st).active && (cs & 3) == 3 {
                (*st).active = false;
                (*st).exit_kind = 2;
                (*st).fault_vec = vec;
                (*st).fault_err = err_code;
                (*st).fault_cr2 = cr2;
                let resume_rsp = (*st).kernel_resume_rsp;
                let kcr3 = (*st).kernel_cr3;
                return_to_kernel_asm(resume_rsp, kcr3);
            }
        }
        crate::serial::write_str("[exploidus-nano] KERNEL FAULT: fail-closed halt\n");
        loop {
            unsafe {
                core::arch::asm!("cli; hlt", options(nomem, nostack, preserves_flags));
            }
        }
    }

    #[no_mangle]
    extern "sysv64" fn syscall_rust_handler(num: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
        unsafe {
            let st = core::ptr::addr_of_mut!(SYSCALL_STATE);
            match num {
                super::SYS_EXIT => {
                    (*st).active = false;
                    (*st).exit_kind = 1;
                    (*st).arg0 = arg0;
                    (*st).arg1 = arg1;
                    let resume_rsp = (*st).kernel_resume_rsp;
                    let kcr3 = (*st).kernel_cr3;
                    return_to_kernel_asm(resume_rsp, kcr3);
                }
                super::SYS_ACTUATE => {
                    if let Some(handler) = (*st).actuate_handler {
                        handler(arg0, arg1, arg2)
                    } else {
                        -1
                    }
                }
                super::SYS_IPC_SEND | super::SYS_IPC_RECV => {
                    if let Some(handler) = (*st).ipc_handler {
                        handler(num, arg0, arg1, arg2)
                    } else {
                        -1
                    }
                }
                _ => -1,
            }
        }
    }

    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }

    #[inline]
    unsafe fn io_wait() {
        outb(0x80, 0);
    }

    pub fn current_cr3() -> u64 {
        let cr3: u64;
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        }
        cr3
    }

    pub fn enable_nxe() {
        unsafe {
            let mut lo: u32;
            let mut hi: u32;
            core::arch::asm!(
                "rdmsr",
                in("ecx") 0xC000_0080u32,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
            lo |= 1 << 11; // EFER.NXE
            core::arch::asm!(
                "wrmsr",
                in("ecx") 0xC000_0080u32,
                in("eax") lo,
                in("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    pub fn init_gdt_tss() {
        unsafe {
            let stack_top =
                core::ptr::addr_of!(RING0_STACK) as u64 + core::mem::size_of::<Ring0Stack>() as u64;
            let tss_ptr = core::ptr::addr_of_mut!(TSS);
            (*tss_ptr).rsp0 = stack_top;

            let tss_base = tss_ptr as u64;
            let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;

            let low = (tss_limit & 0xFFFF)
                | ((tss_base & 0x00FF_FFFF) << 16)
                | (0x89u64 << 40)
                | (((tss_limit >> 16) & 0xF) << 48)
                | (((tss_base >> 24) & 0xFF) << 56);
            let high = tss_base >> 32;

            let gdt_ptr = core::ptr::addr_of_mut!(GDT);
            (*gdt_ptr)[5] = low;
            (*gdt_ptr)[6] = high;

            let gdtr = GdtPtr {
                limit: (core::mem::size_of::<[u64; 7]>() - 1) as u16,
                base: gdt_ptr as u64,
            };
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push 0x08",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ax, 0x10",
                "mov ds, ax",
                "mov es, ax",
                "mov fs, ax",
                "mov gs, ax",
                "mov ss, ax",
                "ltr {tss_sel:x}",
                gdtr = in(reg) &gdtr,
                tss_sel = in(reg) TSS_SEL,
                out("rax") _,
                options(nostack, preserves_flags)
            );
        }
    }

    pub fn init_100hz_timer() {
        unsafe {
            // Remap 8259 PIC: IRQ0..7 -> 32..39, IRQ8..15 -> 40..47
            outb(PIC1_CMD, 0x11);
            io_wait();
            outb(PIC2_CMD, 0x11);
            io_wait();
            outb(PIC1_DATA, 0x20);
            io_wait();
            outb(PIC2_DATA, 0x28);
            io_wait();
            outb(PIC1_DATA, 0x04);
            io_wait();
            outb(PIC2_DATA, 0x02);
            io_wait();
            outb(PIC1_DATA, 0x01);
            io_wait();
            outb(PIC2_DATA, 0x01);
            io_wait();

            // Unmask only IRQ0 (timer)
            outb(PIC1_DATA, 0xFE);
            outb(PIC2_DATA, 0xFF);

            // Install IDT handlers for CPU exceptions, INT 0x80 syscall, and IRQ0
            let idt_ptr = core::ptr::addr_of_mut!(IDT);
            (*idt_ptr)[6].set_gate(isr_ud_stub as *const () as usize as u64, 0x8E);
            (*idt_ptr)[8].set_gate(isr_df_stub as *const () as usize as u64, 0x8E);
            (*idt_ptr)[13].set_gate(isr_gp_stub as *const () as usize as u64, 0x8E);
            (*idt_ptr)[14].set_gate(isr_pf_stub as *const () as usize as u64, 0x8E);
            (*idt_ptr)[32].set_gate(isr_timer_stub as *const () as usize as u64, 0x8E);
            (*idt_ptr)[39].set_gate(isr_spurious_stub as *const () as usize as u64, 0x8E);
            (*idt_ptr)[47].set_gate(isr_spurious_stub as *const () as usize as u64, 0x8E);
            // Syscall gate: DPL=3 (0xEE = present, ring 3, interrupt gate)
            (*idt_ptr)[0x80].set_gate(isr_syscall_stub as *const () as usize as u64, 0xEE);

            let idtr = IdtPtr {
                limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
                base: idt_ptr as u64,
            };
            core::arch::asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));

            // Program PIT Channel 0 to 100 Hz mode 2 (rate generator)
            outb(PIT_CMD, 0x34);
            outb(PIT_CH0, (PIT_DIVISOR_100HZ & 0xFF) as u8);
            outb(PIT_CH0, (PIT_DIVISOR_100HZ >> 8) as u8);

            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }

    pub fn run_ring3(
        entry: u64,
        user_rsp: u64,
        user_cr3: u64,
        actuate_handler: Option<super::ActuateSyscallFn>,
        ipc_handler: Option<super::IpcSyscallFn>,
    ) -> UserExit {
        let kcr3 = current_cr3();
        unsafe {
            let st = core::ptr::addr_of_mut!(SYSCALL_STATE);
            (*st).active = true;
            (*st).kernel_cr3 = kcr3;
            (*st).exit_kind = 0;
            (*st).arg0 = 0;
            (*st).arg1 = 0;
            (*st).fault_vec = 0;
            (*st).fault_err = 0;
            (*st).fault_cr2 = 0;
            (*st).actuate_handler = actuate_handler;
            (*st).ipc_handler = ipc_handler;

            enter_user_asm(entry, user_rsp, user_cr3, USER_CS as u64, USER_DS as u64);

            if (*st).exit_kind == 2 {
                UserExit {
                    reason: UserExitReason::Fault {
                        vector: (*st).fault_vec,
                        error_code: (*st).fault_err,
                        cr2: (*st).fault_cr2,
                    },
                    arg0: 0,
                    arg1: 0,
                }
            } else {
                UserExit {
                    reason: UserExitReason::Exited((*st).arg0),
                    arg0: (*st).arg0,
                    arg1: (*st).arg1,
                }
            }
        }
    }
}

pub fn init_gdt_tss() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    hw::init_gdt_tss();
}

pub fn enable_nxe() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    hw::enable_nxe();
}

pub fn init_100hz_timer() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    hw::init_100hz_timer();
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
pub fn run_ring3(
    entry: u64,
    user_rsp: u64,
    user_cr3: u64,
    actuate_handler: Option<ActuateSyscallFn>,
    ipc_handler: Option<IpcSyscallFn>,
) -> UserExit {
    hw::run_ring3(entry, user_rsp, user_cr3, actuate_handler, ipc_handler)
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub fn run_ring3(
    _entry: u64,
    _user_rsp: u64,
    _user_cr3: u64,
    _actuate_handler: Option<ActuateSyscallFn>,
    _ipc_handler: Option<IpcSyscallFn>,
) -> UserExit {
    UserExit {
        reason: UserExitReason::Exited(0),
        arg0: 0,
        arg1: 0,
    }
}
