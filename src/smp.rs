//! Multi-core SMP tracking and x86_64 Local APIC discovery/IPI support.

use core::sync::atomic::{AtomicUsize, Ordering};

pub const MAX_CPUS: usize = 8;
pub const DEFAULT_LAPIC_BASE: u64 = 0xFEE0_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuInfo {
    pub cpu_index: usize,
    pub apic_id: u32,
    pub online: bool,
    pub is_bsp: bool,
}

impl CpuInfo {
    const fn empty() -> Self {
        Self {
            cpu_index: 0,
            apic_id: 0,
            online: false,
            is_bsp: false,
        }
    }
}

/// Fixed-size SMP core registry (zero-heap).
pub struct SmpRegistry {
    cpus: [CpuInfo; MAX_CPUS],
    online_count: AtomicUsize,
    lapic_base: u64,
}

impl Default for SmpRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SmpRegistry {
    pub const fn new() -> Self {
        Self {
            cpus: [CpuInfo::empty(); MAX_CPUS],
            online_count: AtomicUsize::new(0),
            lapic_base: DEFAULT_LAPIC_BASE,
        }
    }

    pub fn online_count(&self) -> usize {
        self.online_count.load(Ordering::Acquire)
    }

    pub const fn lapic_base(&self) -> u64 {
        self.lapic_base
    }

    pub fn register_cpu(&mut self, apic_id: u32, is_bsp: bool) -> Option<usize> {
        let idx = self.online_count.load(Ordering::Acquire);
        if idx >= MAX_CPUS {
            return None;
        }
        self.cpus[idx] = CpuInfo {
            cpu_index: idx,
            apic_id,
            online: true,
            is_bsp,
        };
        self.online_count.store(idx + 1, Ordering::Release);
        Some(idx)
    }

    pub fn cpu(&self, idx: usize) -> Option<CpuInfo> {
        if idx < self.online_count() {
            Some(self.cpus[idx])
        } else {
            None
        }
    }

    /// Probes the x86_64 IA32_APIC_BASE MSR and enables software Local APIC SVR.
    pub fn init_bsp_lapic(&mut self) -> u32 {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        {
            let (lo, hi): (u32, u32);
            unsafe {
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") 0x1Bu32,
                    out("eax") lo,
                    out("edx") hi,
                    options(nomem, nostack, preserves_flags)
                );
            }
            let base = (((hi as u64) << 32) | (lo as u64)) & 0xFFFF_F000;
            if base != 0 {
                self.lapic_base = base;
            }
            // Enable Local APIC via Spurious Interrupt Vector Register (SVR +0xF0, bit 8)
            unsafe {
                let svr = (self.lapic_base + 0xF0) as *mut u32;
                let val = core::ptr::read_volatile(svr);
                core::ptr::write_volatile(svr, val | 0x1FF);
                let id_reg = (self.lapic_base + 0x20) as *const u32;
                let apic_id = core::ptr::read_volatile(id_reg) >> 24;
                let _ = self.register_cpu(apic_id, true);
                return apic_id;
            }
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        {
            let _ = self.register_cpu(0, true);
            0
        }
    }

    /// Issues an INIT-SIPI startup IPI pair to an Application Processor (AP).
    pub fn send_startup_ipi(&self, target_apic_id: u32, vector_page: u8) {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        unsafe {
            let icr_hi = (self.lapic_base + 0x310) as *mut u32;
            let icr_lo = (self.lapic_base + 0x300) as *mut u32;
            // INIT IPI
            core::ptr::write_volatile(icr_hi, target_apic_id << 24);
            core::ptr::write_volatile(icr_lo, 0x0000_4500);
            // SIPI IPI
            core::ptr::write_volatile(icr_hi, target_apic_id << 24);
            core::ptr::write_volatile(icr_lo, 0x0000_4600 | (vector_page as u32));
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        {
            let _ = (target_apic_id, vector_page);
        }
    }
}
