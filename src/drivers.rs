//! Capability- and MPU-gated hardware MMIO register driver.

use crate::audit::{AuditKind, AuditLog};
use crate::cap::{CapError, CapabilityGate, CapabilityToken, PERM_READ, PERM_WRITE};
use crate::mpu::{MpuTable, RegionError, REGION_MMIO, REGION_READ, REGION_WRITE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError {
    Capability(CapError),
    Mpu(RegionError),
    Misaligned,
}

/// Authorization and audit context for a single capability- and MPU-gated MMIO access.
pub struct MmioAuth<'a, const N: usize> {
    pub gate: &'a CapabilityGate,
    pub mpu: &'a MpuTable,
    pub audit: &'a mut AuditLog<N>,
    pub token: &'a CapabilityToken,
    pub caller_task: u16,
    pub tick: u64,
}

/// A 64-bit memory-mapped I/O register window gated by both capability tokens
/// and MPU region bounds.
pub struct MmioPort {
    base_addr: u64,
    resource_id: u16,
    #[cfg(not(all(
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        ),
        any(target_os = "none", target_os = "uefi")
    )))]
    shadow: u64,
}

impl MmioPort {
    pub const fn new(base_addr: u64, resource_id: u16) -> Self {
        Self {
            base_addr,
            resource_id,
            #[cfg(not(all(
                any(
                    target_arch = "x86_64",
                    target_arch = "aarch64",
                    target_arch = "riscv64"
                ),
                any(target_os = "none", target_os = "uefi")
            )))]
            shadow: 0,
        }
    }

    pub const fn base_addr(&self) -> u64 {
        self.base_addr
    }

    pub fn write_u64<const N: usize>(
        &mut self,
        auth: &mut MmioAuth<'_, N>,
        offset: u64,
        value: u64,
    ) -> Result<(), DriverError> {
        if !self.base_addr.is_multiple_of(8) || !offset.is_multiple_of(8) {
            return Err(DriverError::Misaligned);
        }
        if let Err(err) =
            auth.gate
                .verify(auth.token, auth.caller_task, self.resource_id, PERM_WRITE)
        {
            auth.audit.record(
                auth.tick,
                auth.caller_task,
                self.resource_id,
                AuditKind::CapDenied,
            );
            return Err(DriverError::Capability(err));
        }
        let addr = self
            .base_addr
            .checked_add(offset)
            .ok_or(DriverError::Mpu(RegionError::InvalidRange))?;
        if let Err(err) =
            auth.mpu
                .check_access(auth.caller_task, addr, 8, REGION_WRITE | REGION_MMIO)
        {
            auth.audit.record(
                auth.tick,
                auth.caller_task,
                self.resource_id,
                AuditKind::MpuDenied,
            );
            return Err(DriverError::Mpu(err));
        }

        #[cfg(all(
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            ),
            any(target_os = "none", target_os = "uefi")
        ))]
        // SAFETY: Capability and MPU bounds checks succeeded for this MMIO register.
        unsafe {
            core::ptr::write_volatile(addr as *mut u64, value);
        }

        #[cfg(not(all(
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            ),
            any(target_os = "none", target_os = "uefi")
        )))]
        {
            self.shadow = value;
        }

        auth.audit.record(
            auth.tick,
            auth.caller_task,
            self.resource_id,
            AuditKind::ActuationOk,
        );
        Ok(())
    }

    pub fn read_u64<const N: usize>(
        &self,
        auth: &mut MmioAuth<'_, N>,
        offset: u64,
    ) -> Result<u64, DriverError> {
        if !self.base_addr.is_multiple_of(8) || !offset.is_multiple_of(8) {
            return Err(DriverError::Misaligned);
        }
        if let Err(err) =
            auth.gate
                .verify(auth.token, auth.caller_task, self.resource_id, PERM_READ)
        {
            auth.audit.record(
                auth.tick,
                auth.caller_task,
                self.resource_id,
                AuditKind::CapDenied,
            );
            return Err(DriverError::Capability(err));
        }
        let addr = self
            .base_addr
            .checked_add(offset)
            .ok_or(DriverError::Mpu(RegionError::InvalidRange))?;
        if let Err(err) =
            auth.mpu
                .check_access(auth.caller_task, addr, 8, REGION_READ | REGION_MMIO)
        {
            auth.audit.record(
                auth.tick,
                auth.caller_task,
                self.resource_id,
                AuditKind::MpuDenied,
            );
            return Err(DriverError::Mpu(err));
        }

        #[cfg(all(
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            ),
            any(target_os = "none", target_os = "uefi")
        ))]
        // SAFETY: Capability and MPU bounds checks succeeded for this MMIO register.
        let val = unsafe { core::ptr::read_volatile(addr as *const u64) };

        #[cfg(not(all(
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            ),
            any(target_os = "none", target_os = "uefi")
        )))]
        let val = self.shadow;

        Ok(val)
    }
}
