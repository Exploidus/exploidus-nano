use exploidus_nano::audit::{AuditKind, AuditLog};
use exploidus_nano::bus::{
    CanController, CanFrame, EthernetMac, I2cMaster, PcieEcam, SpiMaster, UartMmio,
};
use exploidus_nano::cap::{
    CapError, CapabilityGate, PERM_ACTUATE, PERM_DELEGATE, PERM_READ, PERM_WRITE,
};
use exploidus_nano::drivers::{DriverError, MmioAuth, MmioPort};
use exploidus_nano::gnc::{ActuatorBus, GncError, ScalarEstimator};
use exploidus_nano::ipc::{IpcEndpoint, IpcError};
use exploidus_nano::mpu::{MpuTable, RegionError, REGION_MMIO, REGION_READ, REGION_WRITE};
use exploidus_nano::paging::{
    PageTablePool, PagingError, UserAddressSpace, PTE_NX, PTE_PCD, PTE_PRESENT, PTE_PWT, PTE_USER,
    PTE_WRITABLE, USER_VIRT_BASE,
};
use exploidus_nano::rng::boot_secret_128;
use exploidus_nano::sched::{CyclicScheduler, SchedError, SlotStatus};
use exploidus_nano::smp::SmpRegistry;

#[test]
fn capability_gate_prevents_forged_unauthorized_and_revoked_actuation() {
    let mut gate = CapabilityGate::new([0x1122_3344_5566_7788, 0x99AA_BBCC_DDEE_FF00]);
    let mut actuator = ActuatorBus::new(0x10);

    let gnc_tok = gate
        .mint(1, 0x10, PERM_READ | PERM_ACTUATE | PERM_DELEGATE)
        .expect("mint succeeds");
    assert!(actuator.write_command(&gate, &gnc_tok, 1, 0.75).is_ok());
    assert_eq!(actuator.command_count, 1);

    // Compromised telemetry task (task_id = 2) trying to reuse GNC's token must be blocked
    let stolen = actuator.write_command(&gate, &gnc_tok, 2, 99.0);
    assert_eq!(stolen, Err(GncError::Unauthorized(CapError::Unauthorized)));
    assert_eq!(actuator.blocked_count, 1);

    // Forged tag must fail constant-time MAC check
    let mut forged = gnc_tok;
    forged.tag ^= 1;
    assert_eq!(
        gate.verify(&forged, 1, 0x10, PERM_ACTUATE),
        Err(CapError::Unauthorized)
    );

    // Delegation of read-only permission cannot be used for actuation
    let ro_tok = gate
        .delegate(&gnc_tok, 1, 2, PERM_READ)
        .expect("delegate read-only");
    assert_eq!(
        actuator.write_command(&gate, &ro_tok, 2, 1.0),
        Err(GncError::Unauthorized(CapError::Unauthorized))
    );

    // Revocation immediately invalidates the previously valid token
    assert_eq!(gate.revoke(1, 0x10), 1);
    assert_eq!(
        gate.verify(&gnc_tok, 1, 0x10, PERM_ACTUATE),
        Err(CapError::Revoked)
    );
}

fn fast_gnc_task(_frame: u64, _budget_us: u32) -> u32 {
    250
}

fn runaway_task(_frame: u64, _budget_us: u32) -> u32 {
    2_500 // exceeds 500 us budget
}

#[test]
fn cyclic_scheduler_isolates_wcet_overrun_without_starving_gnc() {
    let mut sched = CyclicScheduler::new();
    assert_eq!(
        sched.register(99, 0, fast_gnc_task),
        Err(SchedError::ZeroBudget)
    );

    sched.register(1, 1000, fast_gnc_task).expect("slot 1");
    sched.register(2, 500, runaway_task).expect("slot 2");

    // Frame 0 runs both; slot 2 overruns and gets isolated
    let elapsed0 = sched.run_minor_frame();
    assert_eq!(elapsed0, 2_750);
    assert_eq!(sched.slot_status(1), Some(SlotStatus::Ready));
    assert_eq!(sched.slot_status(2), Some(SlotStatus::IsolatedOverrun));

    // Frame 1 only runs slot 1 (slot 2 stays isolated)
    let elapsed1 = sched.run_minor_frame();
    assert_eq!(elapsed1, 250);
    assert_eq!(sched.frames_executed(), 2);
}

#[test]
fn gnc_estimator_gates_sensor_spike_and_converges() {
    let mut est = ScalarEstimator::new(0.0, 10.0, 0.01, 0.25);
    est.predict(1.0).expect("predict");
    assert_eq!(est.update(500.0, 3.0), Err(GncError::MeasurementGated));

    for _ in 0..20 {
        est.predict(0.0).expect("predict");
        let _ = est.update(10.0, 5.0).expect("clean measurement");
    }
    assert!((est.x - 10.0).abs() < 0.2);
}

#[test]
fn mpu_region_isolation_prevents_overlap_and_cross_task_mmio() {
    let mut mpu = MpuTable::new();
    mpu.grant(
        1,
        0xFE00_0000,
        0x1000,
        REGION_READ | REGION_WRITE | REGION_MMIO,
    )
    .expect("grant region to task 1");

    // Overlapping grant to task 2 must be rejected
    assert_eq!(
        mpu.grant(2, 0xFE00_0800, 0x1000, REGION_READ),
        Err(RegionError::Overlap)
    );

    // Task 1 can write within bounds, task 2 cannot
    assert!(mpu.check_access(1, 0xFE00_0010, 8, REGION_WRITE).is_ok());
    assert_eq!(
        mpu.check_access(2, 0xFE00_0010, 8, REGION_READ),
        Err(RegionError::AccessDenied)
    );
    assert_eq!(
        mpu.check_access(1, 0xFE00_0FFC, 8, REGION_READ),
        Err(RegionError::AccessDenied)
    );

    assert_eq!(mpu.revoke_task(1), 1);
    assert_eq!(
        mpu.check_access(1, 0xFE00_0010, 8, REGION_READ),
        Err(RegionError::AccessDenied)
    );
}

#[test]
fn audit_ring_wraps_cleanly_and_boot_secret_is_nonzero() {
    let secret = boot_secret_128();
    assert_ne!(secret, [0, 0]);

    let mut log: AuditLog<4> = AuditLog::new();
    for tick in 0..6 {
        let kind = if tick % 2 == 0 {
            AuditKind::ActuationOk
        } else {
            AuditKind::CapDenied
        };
        log.record(tick, 1, 0x10, kind);
    }

    assert_eq!(log.len(), 4);
    assert_eq!(log.total_events(), 6);
    let latest = log.latest().expect("latest event");
    assert_eq!(latest.tick, 5);
    assert_eq!(latest.kind, AuditKind::CapDenied);
}

#[test]
fn mmio_driver_enforces_capability_and_mpu_bounds() {
    let mut gate = CapabilityGate::new([0xAA55_1122_3344_5566, 0x7788_99AA_BBCC_DDEE]);
    let mut mpu = MpuTable::new();
    let mut audit: AuditLog<8> = AuditLog::new();
    let mut port = MmioPort::new(0xFE00_1000, 0x10);

    mpu.grant(
        1,
        0xFE00_1000,
        0x100,
        REGION_READ | REGION_WRITE | REGION_MMIO,
    )
    .expect("grant mmio");
    let tok = gate.mint(1, 0x10, PERM_READ | PERM_WRITE).expect("mint");

    {
        let mut auth = MmioAuth {
            gate: &gate,
            mpu: &mpu,
            audit: &mut audit,
            token: &tok,
            caller_task: 1,
            tick: 10,
        };
        assert!(port.write_u64(&mut auth, 0, 0xCAFE_BABE).is_ok());
        assert_eq!(port.read_u64(&mut auth, 0), Ok(0xCAFE_BABE));

        // Out-of-bounds offset within valid capability must fail MPU check
        assert_eq!(
            port.write_u64(&mut auth, 0x200, 1),
            Err(DriverError::Mpu(RegionError::AccessDenied))
        );
    }
    assert_eq!(audit.latest().expect("audit").kind, AuditKind::MpuDenied);

    // Wrong task ID must fail capability check
    {
        let mut bad_auth = MmioAuth {
            gate: &gate,
            mpu: &mpu,
            audit: &mut audit,
            token: &tok,
            caller_task: 2,
            tick: 13,
        };
        assert_eq!(
            port.write_u64(&mut bad_auth, 0, 1),
            Err(DriverError::Capability(CapError::Unauthorized))
        );
    }
    assert_eq!(audit.latest().expect("audit").kind, AuditKind::CapDenied);
}

#[test]
fn paging_enforces_wx_user_isolation_and_frame_budget() {
    let mut pool: PageTablePool<8> = PageTablePool::new();
    let mut space = UserAddressSpace::create(&mut pool).expect("create user address space");
    assert_eq!(pool.remaining(), 4);

    // Code page: R-X (USER | PRESENT, not WRITABLE, not NX)
    space
        .map_user_4k(USER_VIRT_BASE, 0x0020_0000, false, true, false)
        .expect("map code");
    let code_pte = space.pte_for(USER_VIRT_BASE).expect("code pte");
    assert_ne!(code_pte & (PTE_PRESENT | PTE_USER), 0);
    assert_eq!(code_pte & PTE_WRITABLE, 0);
    assert_eq!(code_pte & PTE_NX, 0);

    // Stack page: RW- + NX (USER | PRESENT | WRITABLE | NX)
    space
        .map_user_4k(USER_VIRT_BASE + 0x1000, 0x0020_1000, true, false, false)
        .expect("map stack");
    let stack_pte = space.pte_for(USER_VIRT_BASE + 0x1000).expect("stack pte");
    assert_ne!(
        stack_pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX),
        0
    );

    // MMIO page: uncacheable (PWT | PCD) + NX
    space
        .map_user_4k(USER_VIRT_BASE + 0x2000, 0xFE00_1000, true, false, true)
        .expect("map mmio");
    let mmio_pte = space.pte_for(USER_VIRT_BASE + 0x2000).expect("mmio pte");
    assert_ne!(mmio_pte & (PTE_PWT | PTE_PCD | PTE_NX), 0);

    // Unaligned / out-of-range mappings must fail cleanly
    assert_eq!(
        space.map_user_4k(USER_VIRT_BASE + 1, 0x2000, false, true, false),
        Err(PagingError::Unaligned)
    );
    assert_eq!(
        space.map_user_4k(0x0010_0000, 0x0010_0000, false, true, false),
        Err(PagingError::OutOfRange)
    );
}

#[test]
fn ipc_endpoint_enforces_capability_isolation_and_bounds() {
    let mut gate = CapabilityGate::new([0x1111_2222_3333_4444, 0x5555_6666_7777_8888]);
    let mut audit: AuditLog<8> = AuditLog::new();
    let mut ep = IpcEndpoint::new(0x20);

    let tx_tok = gate.mint(1, 0x20, PERM_WRITE).expect("tx mint");
    let rx_tok = gate.mint(2, 0x20, PERM_READ).expect("rx mint");

    // Task 2 (read-only) cannot send on endpoint
    assert_eq!(
        ep.send(&gate, &mut audit, &rx_tok, 2, 1, b"spoof"),
        Err(IpcError::Capability(CapError::Unauthorized))
    );
    assert_eq!(audit.latest().expect("audit").kind, AuditKind::CapDenied);

    // Task 1 sends valid message, Task 2 receives it
    assert!(ep
        .send(&gate, &mut audit, &tx_tok, 1, 2, b"att=0.12")
        .is_ok());
    assert!(ep.is_occupied());
    let msg = ep.recv(&gate, &mut audit, &rx_tok, 2, 3).expect("recv");
    assert_eq!(msg.sender_task, 1);
    assert_eq!(&msg.data[..msg.len], b"att=0.12");
    assert!(!ep.is_occupied());

    // Revoking Task 1 immediately blocks future sends
    assert_eq!(gate.revoke(1, 0x20), 1);
    assert_eq!(
        ep.send(&gate, &mut audit, &tx_tok, 1, 4, b"after-revoke"),
        Err(IpcError::Capability(CapError::Revoked))
    );
}

#[test]
fn bus_drivers_and_smp_enforce_capabilities_and_bounds() {
    let mut gate = CapabilityGate::new([0x2468_1357_9BDF_0246, 0x1122_3344_5566_7788]);
    let mut mpu = MpuTable::new();
    let mut audit: AuditLog<16> = AuditLog::new();

    mpu.grant(
        1,
        0x1000_0000,
        0x10000,
        REGION_READ | REGION_WRITE | REGION_MMIO,
    )
    .expect("grant bus mmio");
    let tok = gate
        .mint(1, 0x30, PERM_READ | PERM_WRITE)
        .expect("mint bus");

    let mut uart = UartMmio::new(0x1000_0000, 0x30);
    let mut spi = SpiMaster::new(0x1000_1000, 0x30);
    let mut i2c = I2cMaster::new(0x1000_2000, 0x30);
    let mut can = CanController::new(0x1000_3000, 0x30);
    let pcie = PcieEcam::new(0x1000_4000, 0x30);
    let mut eth = EthernetMac::new(0x1000_5000, 0x30);

    let mut auth = MmioAuth {
        gate: &gate,
        mpu: &mpu,
        audit: &mut audit,
        token: &tok,
        caller_task: 1,
        tick: 1,
    };

    assert_eq!(uart.write_bytes(&mut auth, b"OK"), Ok(2));

    let mut rx_spi = [0u8; 2];
    assert_eq!(
        spi.transfer(&mut auth, 0, &[0xAA, 0x55], &mut rx_spi),
        Ok(2)
    );

    let mut rx_i2c = [0u8; 1];
    assert!(i2c
        .write_read(&mut auth, 0x68, &[0x75], &mut rx_i2c)
        .is_ok());

    let frame = CanFrame {
        id: 0x120,
        dlc: 4,
        extended: false,
        data: [1, 2, 3, 4, 0, 0, 0, 0],
    };
    assert!(can.transmit(&mut auth, &frame).is_ok());
    assert_eq!(can.tx_count, 1);

    // Invalid DLC > 8 must fail
    let bad_frame = CanFrame {
        id: 0x120,
        dlc: 9,
        extended: false,
        data: [0; 8],
    };
    assert_eq!(
        can.transmit(&mut auth, &bad_frame),
        Err(DriverError::Mpu(RegionError::InvalidRange))
    );

    assert!(pcie.read_vendor_device(&mut auth, 0, 0, 0).is_ok());
    assert!(eth.send_frame(&mut auth, &[0xFF; 64]).is_ok());
    assert_eq!(eth.packets_sent, 1);

    let mut smp = SmpRegistry::new();
    let bsp = smp.init_bsp_lapic();
    assert_eq!(smp.online_count(), 1);
    assert_eq!(smp.cpu(0).expect("bsp").apic_id, bsp);
    assert!(smp.register_cpu(1, false).is_some());
    assert_eq!(smp.online_count(), 2);
}

fn build_test_fdt(compat: &[u8], uart_reg: u64) -> Vec<u8> {
    let strings = b"compatible\0reg\0";
    let mut struct_blk: Vec<u8> = Vec::new();
    // FDT_BEGIN_NODE ""
    struct_blk.extend_from_slice(&1u32.to_be_bytes());
    struct_blk.extend_from_slice(&[0u8; 4]);
    // FDT_PROP compatible (name_off = 0)
    struct_blk.extend_from_slice(&3u32.to_be_bytes());
    struct_blk.extend_from_slice(&(compat.len() as u32).to_be_bytes());
    struct_blk.extend_from_slice(&0u32.to_be_bytes());
    struct_blk.extend_from_slice(compat);
    while !struct_blk.len().is_multiple_of(4) {
        struct_blk.push(0);
    }
    // FDT_BEGIN_NODE "pl011@fe201000"
    struct_blk.extend_from_slice(&1u32.to_be_bytes());
    let node_name = b"pl011@fe201000\0";
    struct_blk.extend_from_slice(node_name);
    while !struct_blk.len().is_multiple_of(4) {
        struct_blk.push(0);
    }
    // FDT_PROP reg (name_off = 11)
    struct_blk.extend_from_slice(&3u32.to_be_bytes());
    struct_blk.extend_from_slice(&8u32.to_be_bytes());
    struct_blk.extend_from_slice(&11u32.to_be_bytes());
    struct_blk.extend_from_slice(&uart_reg.to_be_bytes());
    // FDT_END_NODE, FDT_END_NODE, FDT_END
    struct_blk.extend_from_slice(&2u32.to_be_bytes());
    struct_blk.extend_from_slice(&2u32.to_be_bytes());
    struct_blk.extend_from_slice(&9u32.to_be_bytes());

    let off_struct = 40u32;
    let size_struct = struct_blk.len() as u32;
    let off_strings = off_struct + size_struct;
    let size_strings = strings.len() as u32;
    let total_size = off_strings + size_strings;

    let mut fdt = Vec::with_capacity(total_size as usize);
    fdt.extend_from_slice(&exploidus_nano::dtb::FDT_MAGIC.to_be_bytes());
    fdt.extend_from_slice(&total_size.to_be_bytes());
    fdt.extend_from_slice(&off_struct.to_be_bytes());
    fdt.extend_from_slice(&off_strings.to_be_bytes());
    fdt.extend_from_slice(&0u32.to_be_bytes()); // off_mem_rsvmap
    fdt.extend_from_slice(&17u32.to_be_bytes()); // version
    fdt.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
    fdt.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
    fdt.extend_from_slice(&size_strings.to_be_bytes());
    fdt.extend_from_slice(&size_struct.to_be_bytes());
    fdt.extend_from_slice(&struct_blk);
    fdt.extend_from_slice(strings);
    fdt
}

#[test]
fn dtb_parser_resolves_board_mmio_profiles_and_rejects_corrupt() {
    use exploidus_nano::dtb::{parse_dtb, BoardProfile, UartKind};

    let rpi4_dtb = build_test_fdt(b"raspberrypi,4-model-b\0brcm,bcm2711\0", 0xFE20_1000);
    let parsed = parse_dtb(&rpi4_dtb, BoardProfile::QemuVirtArm64).expect("valid rpi4 dtb");
    assert_eq!(parsed.layout.profile, BoardProfile::RaspberryPi4Bcm2711);
    assert_eq!(parsed.layout.uart_base, 0xFE20_1000);
    assert_eq!(parsed.layout.uart_kind, UartKind::Pl011);
    assert_eq!(parsed.layout.spi_base, 0xFE20_4000);
    assert_eq!(parsed.dtb_uart_override, Some(0xFE20_1000));

    let sifive_dtb = build_test_fdt(b"sifive,hifive-unmatched-a00\0", 0x1001_0000);
    let parsed_rv =
        parse_dtb(&sifive_dtb, BoardProfile::QemuVirtRiscV64).expect("valid sifive dtb");
    assert_eq!(parsed_rv.layout.profile, BoardProfile::SiFiveUnmatched);
    assert_eq!(parsed_rv.layout.uart_base, 0x1001_0000);
    assert_eq!(parsed_rv.layout.uart_kind, UartKind::Ns16550a);

    // Corrupt magic must be rejected safely
    let mut bad = rpi4_dtb.clone();
    bad[0] = 0x00;
    assert!(parse_dtb(&bad, BoardProfile::QemuVirtArm64).is_none());
}
