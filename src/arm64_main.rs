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
    mov x19, x0 // Preserve bootloader-supplied DTB pointer
    ldr x0, =_stack_top
    mov sp, x0

    // Enable FP/SIMD (CPACR_EL1.FPEN = 0b11 at bits 21:20)
    mrs x0, cpacr_el1
    orr x0, x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    // Zero .bss
    ldr x0, =_bss_start
    ldr x1, =_bss_end
1:
    cmp x0, x1
    b.hs 2f
    str xzr, [x0], #8
    b 1b
2:
    mov x0, x19
    bl arm64_kernel_main
3:
    wfe
    b 3b
"#
);

const PL011_UART0_DR: *mut u32 = 0x0900_0000 as *mut u32;
const TASK_GNC: u16 = 1;
const TASK_TELEM: u16 = 3;
const RES_THRUSTER: u16 = 0x10;
const RES_IPC: u16 = 0x20;

fn uart_write_str(s: &str) {
    for &b in s.as_bytes() {
        if b == b'\n' {
            unsafe { core::ptr::write_volatile(PL011_UART0_DR, b'\r' as u32) };
        }
        unsafe { core::ptr::write_volatile(PL011_UART0_DR, b as u32) };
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

fn read_cntfrq() -> u64 {
    let freq: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack)) };
    freq
}

fn read_cntpct() -> u64 {
    let cnt: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) cnt, options(nomem, nostack)) };
    cnt
}

fn gnc_slot(_frame: u64, _budget_us: u32) -> u32 {
    120
}

#[no_mangle]
pub extern "C" fn arm64_kernel_main(dtb_addr: usize) -> ! {
    let layout = unsafe { parse_dtb_ptr(dtb_addr, BoardProfile::QemuVirtArm64) }
        .map(|d| d.layout)
        .unwrap_or_else(|| BoardMmioLayout::for_profile(BoardProfile::QemuVirtArm64));

    uart_write_str("[exploidus-nano] booted AArch64 EL1 (PL011 UART, zero-heap, board=");
    uart_write_str(layout.name);
    uart_write_str(")\n");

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

    let freq = read_cntfrq().max(100);
    let step = freq / 100; // 10 ms = 100 Hz
    let mut next_cnt = read_cntpct();
    let mut tick: u64 = 0;

    loop {
        while read_cntpct() < next_cnt {
            core::hint::spin_loop();
        }
        next_cnt = next_cnt.wrapping_add(step);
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
            uart_write_str("[exploidus-nano] arm64 tick=");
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
    uart_write_str("[exploidus-nano] ARM64 PANIC\n");
    loop {
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}
