//! Fixed-size memory region isolation table (MPU / MMIO bounds enforcement).

pub const MAX_MPU_REGIONS: usize = 32;

pub const REGION_READ: u8 = 1 << 0;
pub const REGION_WRITE: u8 = 1 << 1;
pub const REGION_EXEC: u8 = 1 << 2;
pub const REGION_MMIO: u8 = 1 << 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionError {
    TableFull,
    InvalidRange,
    Overlap,
    AccessDenied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub active: bool,
    pub task_id: u16,
    pub base: u64,
    pub size: u64,
    pub perms: u8,
}

impl MemoryRegion {
    const fn empty() -> Self {
        Self {
            active: false,
            task_id: 0,
            base: 0,
            size: 0,
            perms: 0,
        }
    }
}

pub struct MpuTable {
    regions: [MemoryRegion; MAX_MPU_REGIONS],
}

impl Default for MpuTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MpuTable {
    pub const fn new() -> Self {
        Self {
            regions: [MemoryRegion::empty(); MAX_MPU_REGIONS],
        }
    }

    pub fn grant(
        &mut self,
        task_id: u16,
        base: u64,
        size: u64,
        perms: u8,
    ) -> Result<(), RegionError> {
        if size == 0 || base.checked_add(size).is_none() {
            return Err(RegionError::InvalidRange);
        }
        let end = base + size;

        for r in self.regions.iter() {
            if r.active {
                let r_end = r.base + r.size;
                if base < r_end && r.base < end {
                    return Err(RegionError::Overlap);
                }
            }
        }

        for r in self.regions.iter_mut() {
            if !r.active {
                r.active = true;
                r.task_id = task_id;
                r.base = base;
                r.size = size;
                r.perms = perms;
                return Ok(());
            }
        }
        Err(RegionError::TableFull)
    }

    pub fn check_access(
        &self,
        task_id: u16,
        addr: u64,
        len: u64,
        required_perms: u8,
    ) -> Result<(), RegionError> {
        if len == 0 {
            return Err(RegionError::InvalidRange);
        }
        let end = addr.checked_add(len).ok_or(RegionError::InvalidRange)?;

        for r in self.regions.iter() {
            if r.active && r.task_id == task_id {
                let r_end = r.base + r.size;
                if addr >= r.base && end <= r_end && (r.perms & required_perms) == required_perms {
                    return Ok(());
                }
            }
        }
        Err(RegionError::AccessDenied)
    }

    pub fn revoke_task(&mut self, task_id: u16) -> usize {
        let mut count = 0;
        for r in self.regions.iter_mut() {
            if r.active && r.task_id == task_id {
                r.active = false;
                count += 1;
            }
        }
        count
    }
}
