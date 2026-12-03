use std::hint::black_box;
use std::time::Instant;

use exploidus_nano::audit::AuditLog;
use exploidus_nano::bus::{CanController, CanFrame};
use exploidus_nano::cap::{CapabilityGate, PERM_ACTUATE, PERM_READ, PERM_WRITE};
use exploidus_nano::drivers::MmioAuth;
use exploidus_nano::gnc::ScalarEstimator;
use exploidus_nano::ipc::IpcEndpoint;
use exploidus_nano::mpu::{MpuTable, REGION_MMIO, REGION_READ, REGION_WRITE};
use exploidus_nano::sched::CyclicScheduler;

#[inline(always)]
fn read_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

fn bench_op<F: FnMut()>(name: &str, iters: u64, mut f: F) {
    // Warmup
    for _ in 0..1000 {
        f();
    }
    let start_t = Instant::now();
    let start_c = read_tsc();
    for _ in 0..iters {
        f();
    }
    let end_c = read_tsc();
    let elapsed = start_t.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
    let cyc_per_op = end_c.saturating_sub(start_c) as f64 / iters as f64;
    println!(
        "{:<34} | {:>8.2} ns/op | {:>8.1} cycles/op",
        name, ns_per_op, cyc_per_op
    );
}

fn noop_task(_frame: u64, _budget_us: u32) -> u32 {
    10
}

fn main() {
    const ITERS: u64 = 200_000;
    println!("=== exploidus-nano Deterministic Microbenchmark ({ITERS} iters) ===");
    println!(
        "{:<34} | {:>14} | {:>16}",
        "Operation", "Latency", "CPU Cycles"
    );
    println!("{}", "-".repeat(72));

    let mut gate = CapabilityGate::new([0xDEAD_BEEF_CAFE_BABE, 0x0123_4567_89AB_CDEF]);
    let tok_cap = gate
        .mint(1, 0x10, PERM_READ | PERM_WRITE | PERM_ACTUATE)
        .unwrap();
    bench_op("CapabilityGate::verify", ITERS, || {
        let res = gate.verify(black_box(&tok_cap), 1, 0x10, PERM_ACTUATE);
        let _ = black_box(res);
    });

    let mut audit: AuditLog<64> = AuditLog::new();
    let mut ipc = IpcEndpoint::new(0x20);
    let tx_tok = gate.mint(1, 0x20, PERM_WRITE).unwrap();
    let rx_tok = gate.mint(2, 0x20, PERM_READ).unwrap();
    let payload = [0x55u8; 8];
    let mut tick = 0u64;
    bench_op("IpcEndpoint (send + recv)", ITERS, || {
        tick += 1;
        let _ = black_box(ipc.send(&gate, &mut audit, &tx_tok, 1, tick, black_box(&payload)));
        let _ = black_box(ipc.recv(&gate, &mut audit, &rx_tok, 2, tick));
    });

    let mut est = ScalarEstimator::new(0.0, 1.0, 0.01, 0.25);
    bench_op("ScalarEstimator (predict+update)", ITERS, || {
        let _ = black_box(est.predict(black_box(0.01)));
        let _ = black_box(est.update(black_box(0.05), 3.0));
    });

    let mut mpu = MpuTable::new();
    mpu.grant(
        1,
        0x0A00_0000,
        0x1000,
        REGION_READ | REGION_WRITE | REGION_MMIO,
    )
    .unwrap();
    let mut can = CanController::new(0x0A00_0000, 0x10);
    let frame = CanFrame {
        id: 0x120,
        dlc: 8,
        extended: false,
        data: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    bench_op("CanController::transmit (Cap+MPU)", ITERS, || {
        tick += 1;
        let mut auth = MmioAuth {
            gate: &gate,
            mpu: &mpu,
            audit: &mut audit,
            token: &tok_cap,
            caller_task: 1,
            tick,
        };
        let _ = black_box(can.transmit(&mut auth, black_box(&frame)));
    });

    let mut sched = CyclicScheduler::new();
    sched.register(1, 1000, noop_task).unwrap();
    bench_op("CyclicScheduler::run_minor_frame", ITERS, || {
        let _ = black_box(sched.run_minor_frame());
    });
}
