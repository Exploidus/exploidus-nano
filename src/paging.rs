//! Zero-heap x86_64 4-level hardware page table builder for per-task CR3 isolation.

pub const PAGE_SIZE: u64 = 4096;
pub const USER_VIRT_BASE: u64 = 0x4000_0000;
pub const USER_VIRT_LIMIT: u64 = 0x4020_0000; // 2 MiB user window (512 x 4 KiB pages)

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_NX: u64 = 1 << 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    OutOfFrames,
    Unaligned,
    OutOfRange,
}

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct PageTable {
    pub entries: [u64; 512],
}

impl PageTable {
    pub const fn empty() -> Self {
        Self { entries: [0; 512] }
    }
}

/// Fixed-size static pool of 4 KiB page-table frames (zero-heap).
pub struct PageTablePool<const FRAMES: usize> {
    frames: [PageTable; FRAMES],
    used: usize,
}

impl<const FRAMES: usize> Default for PageTablePool<FRAMES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const FRAMES: usize> PageTablePool<FRAMES> {
    pub const fn new() -> Self {
        Self {
            frames: [PageTable::empty(); FRAMES],
            used: 0,
        }
    }

    pub fn alloc_frame(&mut self) -> Result<&mut PageTable, PagingError> {
        if self.used >= FRAMES {
            return Err(PagingError::OutOfFrames);
        }
        let idx = self.used;
        self.used += 1;
        self.frames[idx] = PageTable::empty();
        Ok(&mut self.frames[idx])
    }

    pub const fn remaining(&self) -> usize {
        FRAMES - self.used
    }
}

/// Isolated x86_64 user-mode address space with supervisor-only kernel mappings
/// and explicit 4 KiB user-accessible pages.
pub struct UserAddressSpace {
    cr3: u64,
    pt_ptr: *mut PageTable,
}

impl UserAddressSpace {
    /// Allocates a 4-level page-table hierarchy (4 frames) from `pool`.
    /// Kernel 0..1 GiB and 2..4 GiB are mapped supervisor-only (`USER = 0`),
    /// while `0x4000_0000..0x4020_0000` is reserved for explicit Ring 3 4 KiB pages.
    pub fn create<const FRAMES: usize>(
        pool: &mut PageTablePool<FRAMES>,
    ) -> Result<Self, PagingError> {
        if pool.remaining() < 4 {
            return Err(PagingError::OutOfFrames);
        }

        let pml4_ptr = pool.alloc_frame()? as *mut PageTable;
        let pdpt_ptr = pool.alloc_frame()? as *mut PageTable;
        let pd_ptr = pool.alloc_frame()? as *mut PageTable;
        let pt_ptr = pool.alloc_frame()? as *mut PageTable;

        let pml4_phys = pml4_ptr as u64;
        let pdpt_phys = pdpt_ptr as u64;
        let pd_phys = pd_ptr as u64;
        let pt_phys = pt_ptr as u64;

        // SAFETY: All 4 pointers were just uniquely allocated from `pool` and are 4 KiB aligned.
        unsafe {
            // PML4[0] -> PDPT (USER=1 so Ring 3 can traverse to PDPT[1]; kernel entries keep USER=0)
            (*pml4_ptr).entries[0] = pdpt_phys | PTE_PRESENT | PTE_WRITABLE | PTE_USER;

            // Supervisor-only 1 GiB huge pages for kernel & MMIO (USER=0)
            (*pdpt_ptr).entries[0] = PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;
            (*pdpt_ptr).entries[1] = pd_phys | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
            (*pdpt_ptr).entries[2] = 0x8000_0000 | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;
            (*pdpt_ptr).entries[3] = 0xC000_0000 | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;

            // PD[0] -> 4 KiB PT covering 0x4000_0000 .. 0x401F_FFFF
            (*pd_ptr).entries[0] = pt_phys | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        }

        Ok(Self {
            cr3: pml4_phys,
            pt_ptr,
        })
    }

    pub const fn cr3(&self) -> u64 {
        self.cr3
    }

    /// Maps a single 4 KiB Ring 3 page inside `USER_VIRT_BASE..USER_VIRT_LIMIT`.
    pub fn map_user_4k(
        &mut self,
        virt: u64,
        phys: u64,
        writable: bool,
        executable: bool,
        mmio: bool,
    ) -> Result<(), PagingError> {
        if !virt.is_multiple_of(PAGE_SIZE) || !phys.is_multiple_of(PAGE_SIZE) {
            return Err(PagingError::Unaligned);
        }
        if !(USER_VIRT_BASE..USER_VIRT_LIMIT).contains(&virt) {
            return Err(PagingError::OutOfRange);
        }

        let pt_idx = ((virt - USER_VIRT_BASE) / PAGE_SIZE) as usize;
        let mut flags = PTE_PRESENT | PTE_USER;
        if writable {
            flags |= PTE_WRITABLE;
        }
        if !executable {
            flags |= PTE_NX;
        }
        if mmio {
            flags |= PTE_PWT | PTE_PCD;
        }

        // SAFETY: `self.pt_ptr` points to our uniquely owned 512-entry PageTable and `pt_idx < 512`.
        unsafe {
            (*self.pt_ptr).entries[pt_idx] = (phys & 0x000F_FFFF_FFFF_F000) | flags;
        }
        Ok(())
    }

    /// Reads the raw PTE for a virtual address in `USER_VIRT_BASE..USER_VIRT_LIMIT` (for verification).
    pub fn pte_for(&self, virt: u64) -> Result<u64, PagingError> {
        if !virt.is_multiple_of(PAGE_SIZE) {
            return Err(PagingError::Unaligned);
        }
        if !(USER_VIRT_BASE..USER_VIRT_LIMIT).contains(&virt) {
            return Err(PagingError::OutOfRange);
        }
        let pt_idx = ((virt - USER_VIRT_BASE) / PAGE_SIZE) as usize;
        // SAFETY: `self.pt_ptr` is valid and `pt_idx < 512`.
        Ok(unsafe { (*self.pt_ptr).entries[pt_idx] })
    }
}
