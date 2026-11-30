//! Formal verification proof harnesses for Kani (`cargo kani`).

use crate::audit::{AuditKind, AuditLog};
use crate::cap::{CapabilityGate, PERM_ACTUATE, PERM_DELEGATE, PERM_READ, PERM_WRITE};
use crate::drivers::{MmioAuth, MmioPort};
use crate::gnc::ScalarEstimator;
use crate::ipc::IpcEndpoint;
use crate::mpu::{MpuTable, RegionError, REGION_MMIO, REGION_READ, REGION_WRITE};
use crate::paging::{
    PageTablePool, PagingError, UserAddressSpace, PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
    USER_VIRT_BASE, USER_VIRT_LIMIT,
};
use crate::sched::{CyclicScheduler, SlotStatus};

#[kani::proof]
fn proof_cap_gate_unforgeable_and_revocation() {
    let secret = [kani::any::<u64>(), kani::any::<u64>()];
    let mut gate = CapabilityGate::new(secret);

    let task: u16 = kani::any();
    let other_task: u16 = kani::any();
    kani::assume(other_task != task);
    let res: u16 = kani::any();

    let tok = gate
        .mint(task, res, PERM_READ | PERM_ACTUATE | PERM_DELEGATE)
        .unwrap();

    // Cross-task misuse is always rejected.
    assert!(gate.verify(&tok, other_task, res, PERM_READ).is_err());

    // Any bit flip in the MAC tag is always rejected.
    let flip: u64 = kani::any();
    kani::assume(flip != 0);
    let mut forged = tok;
    forged.tag ^= flip;
    assert!(gate.verify(&forged, task, res, PERM_READ).is_err());

    // Revocation invalidates the token unconditionally.
    gate.revoke(task, res);
    assert!(gate.verify(&tok, task, res, PERM_READ).is_err());
}

#[kani::proof]
fn proof_mpu_no_overlap_and_isolation() {
    let mut mpu = MpuTable::new();
    let t1: u16 = kani::any();
    let t2: u16 = kani::any();
    kani::assume(t1 != t2);

    let base: u64 = kani::any();
    let size: u64 = kani::any();
    kani::assume(size > 0 && size <= 0x10_0000);
    kani::assume(base.checked_add(size).is_some());

    assert!(mpu
        .grant(t1, base, size, REGION_READ | REGION_WRITE)
        .is_ok());

    // Any overlapping grant must be rejected.
    let off: u64 = kani::any();
    kani::assume(off < size);
    assert_eq!(
        mpu.grant(t2, base + off, 1, REGION_READ),
        Err(RegionError::Overlap)
    );

    // Task 2 can never read inside Task 1's region.
    assert_eq!(
        mpu.check_access(t2, base + off, 1, REGION_READ),
        Err(RegionError::AccessDenied)
    );
}

fn symbolic_overrun_task(_frame: u64, budget: u32) -> u32 {
    budget.saturating_add(1)
}

#[kani::proof]
fn proof_scheduler_wcet_isolation() {
    let mut sched = CyclicScheduler::new();
    let budget: u32 = kani::any();
    kani::assume(budget > 0 && budget < u32::MAX);

    sched.register(1, budget, symbolic_overrun_task).unwrap();
    let _ = sched.run_minor_frame();
    assert_eq!(sched.slot_status(1), Some(SlotStatus::IsolatedOverrun));

    // Once isolated, subsequent frames skip the offending task.
    let elapsed_next = sched.run_minor_frame();
    assert_eq!(elapsed_next, 0);
}

#[kani::proof]
fn proof_gnc_joseph_covariance_nonnegative() {
    let p0: f64 = kani::any();
    let q: f64 = kani::any();
    let r: f64 = kani::any();
    let z: f64 = kani::any();
    kani::assume(p0.is_finite() && p0 >= 0.0 && p0 <= 1e6);
    kani::assume(q.is_finite() && q >= 0.0 && q <= 1e3);
    kani::assume(r.is_finite() && r > 1e-6 && r <= 1e6);
    kani::assume(z.is_finite() && z.abs() <= 1e6);

    let mut est = ScalarEstimator::new(0.0, p0, q, r);
    let _ = est.predict(0.0);
    if est.update(z, 3.0).is_ok() {
        assert!(est.p >= 0.0);
    }
}

#[kani::proof]
fn proof_paging_wx_and_bounds() {
    let mut pool: PageTablePool<4> = PageTablePool::new();
    let mut space = UserAddressSpace::create(&mut pool).unwrap();

    let page_idx: u64 = kani::any();
    kani::assume(page_idx < 512);
    let virt = USER_VIRT_BASE + page_idx * 4096;
    let phys: u64 = 0x0020_0000;

    let writable: bool = kani::any();
    let executable: bool = kani::any();
    kani::assume(!(writable && executable)); // W^X policy

    space
        .map_user_4k(virt, phys, writable, executable, false)
        .unwrap();
    let pte = space.pte_for(virt).unwrap();

    assert_ne!(pte & (PTE_PRESENT | PTE_USER), 0);
    if writable {
        assert_ne!(pte & PTE_WRITABLE, 0);
        assert_ne!(pte & PTE_NX, 0);
    }
    if executable {
        assert_eq!(pte & PTE_WRITABLE, 0);
        assert_eq!(pte & PTE_NX, 0);
    }

    // Out-of-range kernel addresses can never be mapped into user space.
    assert_eq!(
        space.map_user_4k(USER_VIRT_LIMIT, phys, false, true, false),
        Err(PagingError::OutOfRange)
    );
}

#[kani::proof]
fn proof_mmio_driver_requires_cap_and_mpu() {
    let mut gate = CapabilityGate::new([0x1234, 0x5678]);
    let mut mpu = MpuTable::new();
    let mut audit: AuditLog<4> = AuditLog::new();
    let mut port = MmioPort::new(0xFE00_1000, 0x10);

    mpu.grant(
        1,
        0xFE00_1000,
        0x100,
        REGION_READ | REGION_WRITE | REGION_MMIO,
    )
    .unwrap();
    let tok = gate.mint(1, 0x10, PERM_READ | PERM_WRITE).unwrap();

    let caller: u16 = kani::any();
    let offset: u64 = kani::any();
    kani::assume(offset % 8 == 0 && offset <= 0x1000);

    let mut auth = MmioAuth {
        gate: &gate,
        mpu: &mpu,
        audit: &mut audit,
        token: &tok,
        caller_task: caller,
        tick: 1,
    };

    let res = port.write_u64(&mut auth, offset, 0xDEAD_BEEF);
    if caller != 1 {
        assert!(res.is_err());
        assert_eq!(audit.latest().unwrap().kind, AuditKind::CapDenied);
    } else if offset + 8 > 0x100 {
        assert!(res.is_err());
        assert_eq!(audit.latest().unwrap().kind, AuditKind::MpuDenied);
    } else {
        assert!(res.is_ok());
        assert_eq!(audit.latest().unwrap().kind, AuditKind::ActuationOk);
    }
}

#[kani::proof]
fn proof_ipc_capability_isolation() {
    let mut gate = CapabilityGate::new([0xABCD_1234, 0xEF01_5678]);
    let mut audit: AuditLog<4> = AuditLog::new();
    let mut ep = IpcEndpoint::new(0x20);

    let tx_tok = gate.mint(1, 0x20, PERM_WRITE).unwrap();
    let caller: u16 = kani::any();
    let byte: u8 = kani::any();

    let res = ep.send(&gate, &mut audit, &tx_tok, caller, 1, &[byte]);
    if caller != 1 {
        assert!(res.is_err());
        assert!(!ep.is_occupied());
        assert_eq!(audit.latest().unwrap().kind, AuditKind::CapDenied);
    } else {
        assert!(res.is_ok());
        assert!(ep.is_occupied());
    }
}
