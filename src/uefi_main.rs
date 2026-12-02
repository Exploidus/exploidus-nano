#![no_std]
#![no_main]

use core::arch::global_asm;
use core::ffi::c_void;
use core::panic::PanicInfo;
use exploidus_nano::arch::{self, UserExitReason};
use exploidus_nano::audit::{AuditKind, AuditLog};
use exploidus_nano::cap::{CapabilityGate, CapabilityToken, PERM_ACTUATE, PERM_READ, PERM_WRITE};
use exploidus_nano::drivers::{MmioAuth, MmioPort};
use exploidus_nano::gnc::{ActuatorBus, ScalarEstimator};
use exploidus_nano::mpu::{MpuTable, REGION_MMIO, REGION_READ, REGION_WRITE};
use exploidus_nano::paging::{PageTablePool, UserAddressSpace, USER_VIRT_BASE};
use exploidus_nano::rng::boot_secret_128;
use exploidus_nano::sched::CyclicScheduler;
use exploidus_nano::serial;

#[repr(C)]
struct EfiTableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
struct EfiSimpleTextOutput {
    reset: extern "efiapi" fn(*mut EfiSimpleTextOutput, bool) -> usize,
    output_string: extern "efiapi" fn(*mut EfiSimpleTextOutput, *const u16) -> usize,
}

#[repr(C)]
struct EfiBootServices {
    hdr: EfiTableHeader,
    _pad0: [*const c_void; 4], // RaiseTPL, RestoreTPL, AllocatePages, FreePages
    get_memory_map:
        extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize,
    _pad1: [*const c_void; 21], // indices 5..25
    exit_boot_services: extern "efiapi" fn(*mut c_void, usize) -> usize,
}

#[repr(C)]
struct EfiSystemTable {
    hdr: EfiTableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: *mut c_void,
    con_in: *mut c_void,
    console_out_handle: *mut c_void,
    con_out: *mut EfiSimpleTextOutput,
    stderr_handle: *mut c_void,
    stderr: *mut EfiSimpleTextOutput,
    runtime_services: *mut c_void,
    boot_services: *mut EfiBootServices,
}

global_asm!(
    r#"
.global user_gnc_start, user_gnc_end
user_gnc_start:
    mov rax, 1
    mov rdi, 42
    xor rsi, rsi
    xor rdx, rdx
    int 0x80
    xor rax, rax
    xor rdi, rdi
    int 0x80
user_gnc_end:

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
    static user_rogue_start: u8;
    static user_rogue_end: u8;
}

const TASK_GNC: u16 = 1;
const TASK_ROGUE: u16 = 2;
const RES_THRUSTER: u16 = 0x10;
const THRUSTER_MMIO_BASE: u64 = 0xFE00_1000;
const THRUSTER_MMIO_SIZE: u64 = 0x1000;
const USER_CODE_VIRT: u64 = USER_VIRT_BASE;
const USER_STACK_VIRT: u64 = USER_VIRT_BASE + 0x1000;

#[repr(C, align(4096))]
struct Page4K([u8; 4096]);

static mut MMAP_BUF: [u8; 16384] = [0; 16384];
static mut PT_POOL: PageTablePool<16> = PageTablePool::new();
static mut USER_GNC_CODE: Page4K = Page4K([0; 4096]);
static mut USER_GNC_STACK: Page4K = Page4K([0; 4096]);
static mut USER_ROGUE_CODE: Page4K = Page4K([0; 4096]);
static mut USER_ROGUE_STACK: Page4K = Page4K([0; 4096]);

struct KernelRuntime {
    gate: CapabilityGate,
    mpu: MpuTable,
    audit: AuditLog<32>,
    estimator: ScalarEstimator,
    actuator: ActuatorBus,
    thruster_mmio: MmioPort,
    gnc_token: CapabilityToken,
    tick_now: u64,
}

static mut RUNTIME: Option<KernelRuntime> = None;

fn gnc_slot(_frame: u64, _budget_us: u32) -> u32 {
    120
}

fn log_u64(mut val: u64) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    if val == 0 {
        serial::write_str("0");
        return;
    }
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[idx..]) {
        serial::write_str(s);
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
        serial::write_str(s);
    }
}

unsafe fn copy_code_page(start: *const u8, end: *const u8, dst: &mut Page4K) {
    let len = (end as usize).saturating_sub(start as usize).min(4096);
    core::ptr::copy_nonoverlapping(start, dst.0.as_mut_ptr(), len);
}

fn ring3_actuate_syscall(_arg0: u64, _arg1: u64, _arg2: u64) -> i64 {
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

#[no_mangle]
extern "efiapi" fn efi_main(image_handle: *mut c_void, st: *const EfiSystemTable) -> usize {
    unsafe {
        if !st.is_null() && !(*st).con_out.is_null() {
            // "[exploidus-nano] UEFI x86_64 boot\r\n" in UTF-16
            let msg: [u16; 36] = [
                b'[' as u16,
                b'e' as u16,
                b'x' as u16,
                b'p' as u16,
                b'l' as u16,
                b'o' as u16,
                b'i' as u16,
                b'd' as u16,
                b'u' as u16,
                b's' as u16,
                b'-' as u16,
                b'n' as u16,
                b'a' as u16,
                b'n' as u16,
                b'o' as u16,
                b']' as u16,
                b' ' as u16,
                b'U' as u16,
                b'E' as u16,
                b'F' as u16,
                b'I' as u16,
                b' ' as u16,
                b'x' as u16,
                b'8' as u16,
                b'6' as u16,
                b'_' as u16,
                b'6' as u16,
                b'4' as u16,
                b' ' as u16,
                b'b' as u16,
                b'o' as u16,
                b'o' as u16,
                b't' as u16,
                b'\r' as u16,
                b'\n' as u16,
                0,
            ];
            ((*(*st).con_out).output_string)((*st).con_out, msg.as_ptr());
        }

        let bs = (*st).boot_services;
        for _ in 0..4 {
            let mut map_size = core::mem::size_of_val(&*core::ptr::addr_of!(MMAP_BUF));
            let mut map_key: usize = 0;
            let mut desc_size: usize = 0;
            let mut desc_ver: u32 = 0;
            let status = ((*bs).get_memory_map)(
                &mut map_size,
                (*core::ptr::addr_of_mut!(MMAP_BUF)).as_mut_ptr(),
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            );
            if status == 0 && ((*bs).exit_boot_services)(image_handle, map_key) == 0 {
                break;
            }
        }

        core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
    }

    serial::init();
    serial::write_str("[exploidus-nano] UEFI ExitBootServices OK (x86_64 bare-metal)\n");

    arch::init_gdt_tss();
    arch::enable_nxe();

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

    unsafe {
        let rt_ptr = core::ptr::addr_of_mut!(RUNTIME);
        *rt_ptr = Some(KernelRuntime {
            gate,
            mpu,
            audit: AuditLog::new(),
            estimator: ScalarEstimator::new(0.0, 1.0, 0.01, 0.25),
            actuator: ActuatorBus::new(RES_THRUSTER),
            thruster_mmio: MmioPort::new(THRUSTER_MMIO_BASE, RES_THRUSTER),
            gnc_token,
            tick_now: 0,
        });
    }

    let (gnc_cr3, rogue_cr3) = unsafe {
        copy_code_page(
            core::ptr::addr_of!(user_gnc_start),
            core::ptr::addr_of!(user_gnc_end),
            &mut *core::ptr::addr_of_mut!(USER_GNC_CODE),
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
            .expect("gnc code");
        gnc_as
            .map_user_4k(
                USER_STACK_VIRT,
                core::ptr::addr_of!(USER_GNC_STACK) as u64,
                true,
                false,
                false,
            )
            .expect("gnc stack");

        let mut rogue_as = UserAddressSpace::create(pool).expect("rogue cr3");
        rogue_as
            .map_user_4k(
                USER_CODE_VIRT,
                core::ptr::addr_of!(USER_ROGUE_CODE) as u64,
                false,
                true,
                false,
            )
            .expect("rogue code");
        rogue_as
            .map_user_4k(
                USER_STACK_VIRT,
                core::ptr::addr_of!(USER_ROGUE_STACK) as u64,
                true,
                false,
                false,
            )
            .expect("rogue stack");

        (gnc_as.cr3(), rogue_as.cr3())
    };

    arch::init_100hz_timer();
    serial::write_str("[exploidus-nano] UEFI GDT/TSS/NXE + per-task CR3 + 100Hz PIT armed\n");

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
        serial::write_str("[exploidus-nano] Ring3 #PF isolated: vec=");
        log_u64(vector);
        serial::write_str(" err=");
        log_u64(error_code);
        serial::write_str(" cr2=");
        log_hex(cr2);
        serial::write_str("\n");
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
            None,
        );

        if now == 1 || now.is_multiple_of(100) {
            let act_count = unsafe {
                (*core::ptr::addr_of!(RUNTIME))
                    .as_ref()
                    .map_or(0, |r| r.actuator.command_count)
            };
            serial::write_str("[exploidus-nano] uefi tick=");
            log_u64(now);
            serial::write_str(" frames=");
            log_u64(sched.frames_executed());
            serial::write_str(" ring3_act=");
            log_u64(act_count);
            serial::write_str("\n");
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    serial::write_str("[exploidus-nano] UEFI PANIC: fail-closed halt\n");
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
