#![no_std]
#![no_main]

use core::arch::global_asm;
use core::panic::PanicInfo;
use exploidus_nano::audit::{AuditKind, AuditLog};
use exploidus_nano::bus::{CanController, CanFrame};
use exploidus_nano::cap::{CapabilityGate, PERM_ACTUATE, PERM_READ, PERM_WRITE};
use exploidus_nano::drivers::MmioAuth;
use exploidus_nano::dtb::{parse_dtb_ptr, BoardMmioLayout, BoardProfile};
use exploidus_nano::gnc::{ActuatorBus, ScalarEstimator};
use exploidus_nano::ipc::IpcEndpoint;
use exploidus_nano::mpu::{MpuTable, REGION_MMIO, REGION_READ, REGION_WRITE};
use exploidus_nano::rng::boot_secret_128;
use exploidus_nano::sched::CyclicScheduler;

global_asm!(
    r#"
.section .text._start
.global _start
_start:
    mv s0, a0 // Preserve hart_id
    mv s1, a1 // Preserve bootloader-supplied DTB pointer
    la sp, _stack_top

    // Enable FPU (mstatus.FS = Initial (01) at bits 14:13)
    li t0, (1 << 13)
    csrs mstatus, t0

    // Zero .bss
    la t0, _bss_start
    la t1, _bss_end
1:
    bgeu t0, t1, 2f
    sd zero, 0(t0)
    addi t0, t0, 8
    j 1b
2:
    mv a0, s0
    mv a1, s1
    call riscv64_kernel_main
3:
    wfi
    j 3b
"#
);

const NS16550_THR: *mut u8 = 0x1000_0000 as *mut u8;
const NS16550_LSR: *const u8 = 0x1000_0005 as *const u8;
const CLINT_MTIME: *const u64 = 0x0200_BFF8 as *const u64;

const TASK_GNC: u16 = 1;
const TASK_TELEM: u16 = 3;
const RES_THRUSTER: u16 = 0x10;
const RES_IPC: u16 = 0x20;

fn uart_write_str(s: &str) {
    for &b in s.as_bytes() {
        if b == b'\n' {
            uart_putc(b'\r');
        }
        uart_putc(b);
    }
}

fn uart_putc(b: u8) {
    unsafe {
        while (core::ptr::read_volatile(NS16550_LSR) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        core::ptr::write_volatile(NS16550_THR, b);
    }
}

fn uart_write_u64(mut val: u64) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    if val == 0 {
        uart_write_str("0");
        return;
    }
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[idx..]) {
        uart_write_str(s);
    }
}

fn init_pmp_napot() {
    // Configure PMP entry 0 as NAPOT covering RAM + MMIO for U-mode isolation baseline
    unsafe {
        let pmpaddr: u64 = 0x0FFF_FFFF; // NAPOT 1 GiB window
        let pmpcfg: u64 = 0x1F; // A=NAPOT (3 << 3), R|W|X (7)
        core::arch::asm!(
            "csrw pmpaddr0, {addr}",
            "csrw pmpcfg0, {cfg}",
            addr = in(reg) pmpaddr,
            cfg = in(reg) pmpcfg,
            options(nomem, nostack)
        );
    }
}

fn read_mtime() -> u64 {
    unsafe { core::ptr::read_volatile(CLINT_MTIME) }
}

fn gnc_slot(_frame: u64, _budget_us: u32) -> u32 {
    120
}

#[no_mangle]
pub extern "C" fn riscv64_kernel_main(_hart_id: usize, dtb_addr: usize) -> ! {
    let layout = unsafe { parse_dtb_ptr(dtb_addr, BoardProfile::QemuVirtRiscV64) }
        .map(|d| d.layout)
        .unwrap_or_else(|| BoardMmioLayout::for_profile(BoardProfile::QemuVirtRiscV64));

    uart_write_str("[exploidus-nano] booted RISC-V RV64GC M-mode (NS16550A + PMP, board=");
    uart_write_str(layout.name);
    uart_write_str(")\n");
    init_pmp_napot();

    let mut gate = CapabilityGate::new(boot_secret_128());
    let mut mpu = MpuTable::new();
    let mut audit: AuditLog<32> = AuditLog::new();
    let mut sched = CyclicScheduler::new();
    let mut estimator = ScalarEstimator::new(0.0, 1.0, 0.01, 0.25);
    let mut actuator = ActuatorBus::new(RES_THRUSTER);
    let mut can = CanController::new(layout.can_base, RES_THRUSTER);
    let mut ipc = IpcEndpoint::new(RES_IPC);

    let _ = mpu.grant(
        TASK_GNC,
        layout.can_base,
        0x1000,
        REGION_READ | REGION_WRITE | REGION_MMIO,
    );
    let _ = sched.register(TASK_GNC, 1000, gnc_slot);

    let gnc_tok = gate
        .mint(
            TASK_GNC,
            RES_THRUSTER,
            PERM_READ | PERM_WRITE | PERM_ACTUATE,
        )
        .expect("gnc mint");
    let tx_tok = gate.mint(TASK_GNC, RES_IPC, PERM_WRITE).expect("tx mint");
    let rx_tok = gate.mint(TASK_TELEM, RES_IPC, PERM_READ).expect("rx mint");

    // QEMU virt CLINT mtime runs at 10 MHz -> 100 Hz = 100_000 ticks
    let step: u64 = 100_000;
    let mut next_time = read_mtime();
    let mut tick: u64 = 0;

    loop {
        while read_mtime() < next_time {
            core::hint::spin_loop();
        }
        next_time = next_time.wrapping_add(step);
        tick += 1;

        let _ = sched.run_minor_frame();
        let _ = estimator.predict(0.01);
        if let Ok(est) = estimator.update(0.05, 3.0) {
            let cmd = -0.5 * est;
            if actuator
                .write_command(&gate, &gnc_tok, TASK_GNC, cmd)
                .is_ok()
            {
                let mut auth = MmioAuth {
                    gate: &gate,
                    mpu: &mpu,
                    audit: &mut audit,
                    token: &gnc_tok,
                    caller_task: TASK_GNC,
                    tick,
                };
                let frame = CanFrame {
                    id: 0x120,
                    dlc: 8,
                    extended: false,
                    data: cmd.to_bits().to_le_bytes(),
                };
                let _ = can.transmit(&mut auth, &frame);
                let _ = ipc.send(&gate, &mut audit, &tx_tok, TASK_GNC, tick, &frame.data);
                let _ = ipc.recv(&gate, &mut audit, &rx_tok, TASK_TELEM, tick);
                audit.record(tick, TASK_GNC, RES_THRUSTER, AuditKind::ActuationOk);
            }
        }

        if tick == 1 || tick.is_multiple_of(100) {
            uart_write_str("[exploidus-nano] riscv64 tick=");
            uart_write_u64(tick);
            uart_write_str(" frames=");
            uart_write_u64(sched.frames_executed());
            uart_write_str(" act=");
            uart_write_u64(actuator.command_count);
            uart_write_str("\n");
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uart_write_str("[exploidus-nano] RISCV64 PANIC\n");
    loop {
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
    }
}
