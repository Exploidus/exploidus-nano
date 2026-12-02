#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;
use exploidus_nano::arch::{self, UserExitReason, SYS_IPC_RECV, SYS_IPC_SEND};
use exploidus_nano::audit::{AuditKind, AuditLog};
use exploidus_nano::cap::{CapabilityGate, CapabilityToken, PERM_ACTUATE, PERM_READ, PERM_WRITE};
use exploidus_nano::drivers::{MmioAuth, MmioPort};
use exploidus_nano::gnc::{ActuatorBus, ScalarEstimator};
use exploidus_nano::ipc::IpcEndpoint;
use exploidus_nano::mpu::{MpuTable, REGION_MMIO, REGION_READ, REGION_WRITE};
use exploidus_nano::paging::{PageTablePool, UserAddressSpace, USER_VIRT_BASE};
use exploidus_nano::rng::boot_secret_128;
use exploidus_nano::sched::CyclicScheduler;
use exploidus_nano::smp::SmpRegistry;
use exploidus_nano::{serial, vga};

global_asm!(
    r#"
.section .multiboot, "a"
.align 4
.long 0x1BADB002
.long 0x00000000
.long -(0x1BADB002)

.section .bss
.align 4096
pml4:
    .skip 4096
pdpt:
    .skip 4096
.align 16
boot_stack_bottom:
    .skip 16384
boot_stack_top:

.section .rodata
.align 8
gdt64:
    .quad 0x0000000000000000
    .quad 0x00AF9A000000FFFF
    .quad 0x00AF92000000FFFF
gdt64_ptr:
    .word gdt64_ptr - gdt64 - 1
    .quad gdt64

.section .text
.code32
.global _start
_start:
    cli
    mov esp, offset boot_stack_top

    # Identity-map first 4 GiB using four 1 GiB huge pages (PS | RW | P)
    mov eax, offset pdpt
    or eax, 0x03
    mov dword ptr [pml4], eax
    mov dword ptr [pml4 + 4], 0

    mov dword ptr [pdpt + 0], 0x00000083
    mov dword ptr [pdpt + 4], 0
    mov dword ptr [pdpt + 8], 0x40000083
    mov dword ptr [pdpt + 12], 0
    mov dword ptr [pdpt + 16], 0x80000083
    mov dword ptr [pdpt + 20], 0
    mov dword ptr [pdpt + 24], 0xC0000083
    mov dword ptr [pdpt + 28], 0

    # Enable PAE
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    # Load PML4
    mov eax, offset pml4
    mov cr3, eax

    # Enable Long Mode (EFER.LME)
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8)
    wrmsr

    # Enable Paging
    mov eax, cr0
    or eax, (1 << 31)
    mov cr0, eax

    lgdt [gdt64_ptr]
    ljmp 0x08, offset long_mode_start

.code64
long_mode_start:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov rsp, offset boot_stack_top

    # Enable SSE/FPU for floating-point GNC math (clear EM, set MP, OSFXSR, OSXMMEXCPT)
    mov rax, cr0
    and ax, 0xFFFB
    or ax, 0x0002
    mov cr0, rax
    mov rax, cr4
    or ax, (3 << 9)
    mov cr4, rax

    call kernel_main
1:
    hlt
    jmp 1b

.global user_gnc_start, user_gnc_end
user_gnc_start:
    mov rax, 1
    mov rdi, 42
    xor rsi, rsi
    xor rdx, rdx
    int 0x80
    mov rax, 2
    mov rdi, 0x42
    xor rsi, rsi
    xor rdx, rdx
    int 0x80
    xor rax, rax
    xor rdi, rdi
    int 0x80
user_gnc_end:

.global user_telem_start, user_telem_end
user_telem_start:
    mov rax, 3
    xor rdi, rdi
    xor rsi, rsi
    xor rdx, rdx
    int 0x80
    mov rdi, rax
    xor rax, rax
    int 0x80
user_telem_end:

.global user_rogue_start, user_rogue_end
user_rogue_start:
    mov rax, 0x00100000
    mov rbx, [rax]
    xor rax, rax
    mov rdi, 1
    int 0x80
user_rogue_end:
"#
);

extern "C" {
    static user_gnc_start: u8;
    static user_gnc_end: u8;
    static user_telem_start: u8;
    static user_telem_end: u8;
    static user_rogue_start: u8;
    static user_rogue_end: u8;
}

const TASK_GNC: u16 = 1;
const TASK_ROGUE: u16 = 2;
const TASK_TELEM: u16 = 3;
const RES_THRUSTER: u16 = 0x10;
const RES_IPC: u16 = 0x20;
const THRUSTER_MMIO_BASE: u64 = 0xFE00_1000;
const THRUSTER_MMIO_SIZE: u64 = 0x1000;

const USER_CODE_VIRT: u64 = USER_VIRT_BASE;
const USER_STACK_VIRT: u64 = USER_VIRT_BASE + 0x1000;

#[repr(C, align(4096))]
struct Page4K([u8; 4096]);

static mut PT_POOL: PageTablePool<24> = PageTablePool::new();
static mut USER_GNC_CODE: Page4K = Page4K([0; 4096]);
static mut USER_GNC_STACK: Page4K = Page4K([0; 4096]);
static mut USER_TELEM_CODE: Page4K = Page4K([0; 4096]);
static mut USER_TELEM_STACK: Page4K = Page4K([0; 4096]);
static mut USER_ROGUE_CODE: Page4K = Page4K([0; 4096]);
static mut USER_ROGUE_STACK: Page4K = Page4K([0; 4096]);

struct KernelRuntime {
    gate: CapabilityGate,
    mpu: MpuTable,
    audit: AuditLog<32>,
    estimator: ScalarEstimator,
    actuator: ActuatorBus,
    thruster_mmio: MmioPort,
    ipc_ep: IpcEndpoint,
    gnc_token: CapabilityToken,
    ipc_tx_token: CapabilityToken,
    ipc_rx_token: CapabilityToken,
    ipc_delivered: u64,
    tick_now: u64,
}

static mut RUNTIME: Option<KernelRuntime> = None;

fn gnc_slot(_frame: u64, _budget_us: u32) -> u32 {
    120
}

fn log_both(s: &str) {
    serial::write_str(s);
    vga::write_str(s);
}

fn log_u64(mut val: u64) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    if val == 0 {
        log_both("0");
        return;
    }
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[idx..]) {
        log_both(s);
    }
}

fn log_hex(val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    let mut i = 0;
    while i < 16 {
        let shift = (15 - i) * 4;
        buf[2 + i] = HEX[((val >> shift) & 0xF) as usize];
        i += 1;
    }
    if let Ok(s) = core::str::from_utf8(&buf) {
        log_both(s);
    }
}

unsafe fn copy_code_page(start: *const u8, end: *const u8, dst: &mut Page4K) {
    let len = (end as usize).saturating_sub(start as usize).min(4096);
    core::ptr::copy_nonoverlapping(start, dst.0.as_mut_ptr(), len);
}

fn ring3_actuate_syscall(_arg0: u64, _arg1: u64, _arg2: u64) -> i64 {
    // SAFETY: Single-core bare-metal kernel with interrupts masked during syscall gate.
    let rt = match unsafe { (*core::ptr::addr_of_mut!(RUNTIME)).as_mut() } {
        Some(r) => r,
        None => return -1,
    };

    if rt.estimator.predict(0.01).is_err() {
        return -2;
    }
    let est = match rt.estimator.update(0.05, 3.0) {
        Ok(v) => v,
        Err(_) => return -3,
    };
    let cmd = -0.5 * est;
    if rt
        .actuator
        .write_command(&rt.gate, &rt.gnc_token, TASK_GNC, cmd)
        .is_err()
    {
        return -4;
    }

    let mut auth = MmioAuth {
        gate: &rt.gate,
        mpu: &rt.mpu,
        audit: &mut rt.audit,
        token: &rt.gnc_token,
        caller_task: TASK_GNC,
        tick: rt.tick_now,
    };
    if rt
        .thruster_mmio
        .write_u64(&mut auth, 0, cmd.to_bits())
        .is_err()
    {
        return -5;
    }
    0
}

fn ring3_ipc_syscall(num: u64, arg0: u64, _arg1: u64, _arg2: u64) -> i64 {
    let rt = match unsafe { (*core::ptr::addr_of_mut!(RUNTIME)).as_mut() } {
        Some(r) => r,
        None => return -1,
    };
    match num {
        SYS_IPC_SEND => {
            let payload = arg0.to_le_bytes();
            if rt
                .ipc_ep
                .send(
                    &rt.gate,
                    &mut rt.audit,
                    &rt.ipc_tx_token,
                    TASK_GNC,
                    rt.tick_now,
                    &payload,
                )
                .is_ok()
            {
                0
            } else {
                -1
            }
        }
        SYS_IPC_RECV => {
            match rt.ipc_ep.recv(
                &rt.gate,
                &mut rt.audit,
                &rt.ipc_rx_token,
                TASK_TELEM,
                rt.tick_now,
            ) {
                Ok(msg) => {
                    rt.ipc_delivered = rt.ipc_delivered.saturating_add(1);
                    let mut buf = [0u8; 8];
                    let n = msg.len.min(8);
                    buf[..n].copy_from_slice(&msg.data[..n]);
                    u64::from_le_bytes(buf) as i64
                }
                Err(_) => -1,
            }
        }
        _ => -1,
    }
}

#[no_mangle]
pub extern "C" fn kernel_main() -> ! {
    vga::clear();
    serial::init();
    log_both("[exploidus-nano] booted x86_64 long mode (sub-64KB TCB)\n");

    arch::init_gdt_tss();
    arch::enable_nxe();

    let mut smp = SmpRegistry::new();
    let bsp_apic = smp.init_bsp_lapic();

    let mut gate = CapabilityGate::new(boot_secret_128());
    let mut mpu = MpuTable::new();
    let mut sched = CyclicScheduler::new();

    let _ = mpu.grant(
        TASK_GNC,
        THRUSTER_MMIO_BASE,
        THRUSTER_MMIO_SIZE,
        REGION_READ | REGION_WRITE | REGION_MMIO,
    );
    let _ = sched.register(TASK_GNC, 1000, gnc_slot);

    let gnc_token = match gate.mint(
        TASK_GNC,
        RES_THRUSTER,
        PERM_READ | PERM_WRITE | PERM_ACTUATE,
    ) {
        Ok(t) => t,
        Err(_) => loop {
            arch::halt_until_interrupt();
        },
    };
    let ipc_tx_token = match gate.mint(TASK_GNC, RES_IPC, PERM_WRITE) {
        Ok(t) => t,
        Err(_) => loop {
            arch::halt_until_interrupt();
        },
    };
    let ipc_rx_token = match gate.mint(TASK_TELEM, RES_IPC, PERM_READ) {
        Ok(t) => t,
        Err(_) => loop {
            arch::halt_until_interrupt();
        },
    };

    unsafe {
        let rt_ptr = core::ptr::addr_of_mut!(RUNTIME);
        *rt_ptr = Some(KernelRuntime {
            gate,
            mpu,
            audit: AuditLog::new(),
            estimator: ScalarEstimator::new(0.0, 1.0, 0.01, 0.25),
            actuator: ActuatorBus::new(RES_THRUSTER),
            thruster_mmio: MmioPort::new(THRUSTER_MMIO_BASE, RES_THRUSTER),
            ipc_ep: IpcEndpoint::new(RES_IPC),
            gnc_token,
            ipc_tx_token,
            ipc_rx_token,
            ipc_delivered: 0,
            tick_now: 0,
        });
    }

    // Build isolated Ring 3 address spaces (W^X + supervisor-only kernel)
    let (gnc_cr3, telem_cr3, rogue_cr3) = unsafe {
        copy_code_page(
            core::ptr::addr_of!(user_gnc_start),
            core::ptr::addr_of!(user_gnc_end),
            &mut *core::ptr::addr_of_mut!(USER_GNC_CODE),
        );
        copy_code_page(
            core::ptr::addr_of!(user_telem_start),
            core::ptr::addr_of!(user_telem_end),
            &mut *core::ptr::addr_of_mut!(USER_TELEM_CODE),
        );
        copy_code_page(
            core::ptr::addr_of!(user_rogue_start),
            core::ptr::addr_of!(user_rogue_end),
            &mut *core::ptr::addr_of_mut!(USER_ROGUE_CODE),
        );

        let pool = &mut *core::ptr::addr_of_mut!(PT_POOL);
        let mut gnc_as = UserAddressSpace::create(pool).expect("gnc cr3");
        gnc_as
            .map_user_4k(
                USER_CODE_VIRT,
                core::ptr::addr_of!(USER_GNC_CODE) as u64,
                false,
                true,
                false,
            )
            .expect("gnc code map");
        gnc_as
            .map_user_4k(
                USER_STACK_VIRT,
                core::ptr::addr_of!(USER_GNC_STACK) as u64,
                true,
                false,
                false,
            )
            .expect("gnc stack map");

        let mut telem_as = UserAddressSpace::create(pool).expect("telem cr3");
        telem_as
            .map_user_4k(
                USER_CODE_VIRT,
                core::ptr::addr_of!(USER_TELEM_CODE) as u64,
                false,
                true,
                false,
            )
            .expect("telem code map");
        telem_as
            .map_user_4k(
                USER_STACK_VIRT,
                core::ptr::addr_of!(USER_TELEM_STACK) as u64,
                true,
                false,
                false,
            )
            .expect("telem stack map");

        let mut rogue_as = UserAddressSpace::create(pool).expect("rogue cr3");
        rogue_as
            .map_user_4k(
                USER_CODE_VIRT,
                core::ptr::addr_of!(USER_ROGUE_CODE) as u64,
                false,
                true,
                false,
            )
            .expect("rogue code map");
        rogue_as
            .map_user_4k(
                USER_STACK_VIRT,
                core::ptr::addr_of!(USER_ROGUE_STACK) as u64,
                true,
                false,
                false,
            )
            .expect("rogue stack map");

        (gnc_as.cr3(), telem_as.cr3(), rogue_as.cr3())
    };

    arch::init_100hz_timer();
    log_both("[exploidus-nano] GDT/TSS/NXE + LAPIC(id=");
    log_u64(bsp_apic as u64);
    log_both(") + per-task CR3 + 100Hz PIT armed\n");

    // Prove hardware MMU isolation: Ring 3 rogue task attempts direct kernel read -> #PF
    let rogue_exit = arch::run_ring3(
        USER_CODE_VIRT,
        USER_STACK_VIRT + 4096,
        rogue_cr3,
        None,
        None,
    );
    if let UserExitReason::Fault {
        vector,
        error_code,
        cr2,
    } = rogue_exit.reason
    {
        if let Some(rt) = unsafe { (*core::ptr::addr_of_mut!(RUNTIME)).as_mut() } {
            rt.audit
                .record(0, TASK_ROGUE, RES_THRUSTER, AuditKind::MpuDenied);
        }
        log_both("[exploidus-nano] Ring3 #PF isolated: vec=");
        log_u64(vector);
        log_both(" err=");
        log_u64(error_code);
        log_both(" cr2=");
        log_hex(cr2);
        log_both("\n");
    }

    let mut last_tick: u64 = 0;
    loop {
        arch::halt_until_interrupt();
        let now = arch::ticks();
        if now == last_tick {
            continue;
        }
        last_tick = now;

        let _ = sched.run_minor_frame();
        if let Some(rt) = unsafe { (*core::ptr::addr_of_mut!(RUNTIME)).as_mut() } {
            rt.tick_now = now;
        }

        let _ = arch::run_ring3(
            USER_CODE_VIRT,
            USER_STACK_VIRT + 4096,
            gnc_cr3,
            Some(ring3_actuate_syscall),
            Some(ring3_ipc_syscall),
        );
        let _ = arch::run_ring3(
            USER_CODE_VIRT,
            USER_STACK_VIRT + 4096,
            telem_cr3,
            None,
            Some(ring3_ipc_syscall),
        );

        if now == 1 || now.is_multiple_of(100) {
            let (act_count, ipc_count) = unsafe {
                (*core::ptr::addr_of!(RUNTIME))
                    .as_ref()
                    .map_or((0, 0), |r| (r.actuator.command_count, r.ipc_delivered))
            };
            log_both("[exploidus-nano] tick=");
            log_u64(now);
            log_both(" frames=");
            log_u64(sched.frames_executed());
            log_both(" ring3_act=");
            log_u64(act_count);
            log_both(" ring3_ipc=");
            log_u64(ipc_count);
            log_both("\n");
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    log_both("[exploidus-nano] PANIC: fail-closed halt\n");
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
