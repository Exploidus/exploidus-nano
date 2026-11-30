# Formal Model Notes

Formal model & verification notes by Sonali Rani (co-author), paired with the `x86_64` kernel implementation.

## Threat Model

We only trust `TASK_GNC` (task 1) and the kernel boot code. Any other task (`TASK_ROGUE`, task 2) is treated as untrusted: it might try to forge or reuse a capability token, read kernel RAM (`0x0000_0000..0x3FFF_FFFF`) from Ring 3, write outside its MMIO window, burn past its `budget_us`, or feed garbage sensor spikes into the estimator.

The 128-bit boot key `K` is generated once at boot and never mapped into user space (`USER=0` on kernel pages).

## Core Invariants

1. **Capabilities (`cap.rs`)**: `CapabilityGate::verify` checks task ID, resource ID, permission mask, slot generation, and a constant-time 64-bit MAC tag against `K`. Revoking `(task, resource)` bumps the generation counter so old tokens fail immediately without scanning slots. Delegation masks permissions (`req & parent`) so child tasks cannot escalate rights.

2. **Memory & Paging (`mpu.rs`, `paging.rs`)**: `MpuTable` rejects any new region that overlaps an existing active range. On the hardware side, `UserAddressSpace` leaves kernel and MMIO PDPT entries (`0, 2, 3`) supervisor-only (`PTE_USER = 0`) and maps user pages in `0x4000_0000..0x4020_0000` with `W^X` (code is `R-X`, stack is `RW-` with `PTE_NX`). When `TASK_ROGUE` tries to read `0x100000` in Ring 3, the CPU raises `#PF` (`vec=14, err=5`) and `fault_rust_handler` isolates it and returns `KERNEL_CR3` to the scheduler.

3. **IPC (`ipc.rs`)**: `IpcEndpoint::send` and `recv` gate on `PERM_WRITE` and `PERM_READ`. Denied calls leave `occupied` and `slot` unchanged and push `AuditKind::CapDenied` into `AuditLog`.

4. **Scheduler & Estimator (`sched.rs`, `gnc.rs`)**: Any slot returning elapsed time above `budget_us` is marked `IsolatedOverrun` and skipped on later 100 Hz frames. `ScalarEstimator::update` uses Joseph's form `P_next = (1 - K)^2 * P_pred + K^2 * R` so `P >= 0` holds under IEEE-754 rounding, and spikes past `gate_sigma` are dropped before updating state.

## Kani Harnesses (`src/proofs.rs`)

Checked with `cargo kani --lib --output-format terse`:
- `proof_cap_gate_unforgeable_and_revocation`
- `proof_mpu_no_overlap_and_isolation`
- `proof_scheduler_wcet_isolation`
- `proof_gnc_joseph_covariance_nonnegative`
- `proof_paging_wx_and_bounds`
- `proof_mmio_driver_requires_cap_and_mpu`
- `proof_ipc_capability_isolation`

Kani covers the Rust logic above; the inline assembly in `arch.rs` and boot stubs in `main.rs` / `uefi_main.rs` are tested directly on QEMU (SeaBIOS and OVMF UEFI).
