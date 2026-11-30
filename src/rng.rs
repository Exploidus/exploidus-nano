//! Hardware entropy seeding via x86_64 RDRAND with RDTSC/SplitMix64 fallback.

#[cfg(all(target_arch = "x86_64", not(test)))]
fn has_rdrand() -> bool {
    let ecx: u32;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "pop rbx",
            out("ecx") ecx,
            out("eax") _,
            out("edx") _,
            options(nomem, preserves_flags)
        );
    }
    (ecx & (1 << 30)) != 0
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn rdtsc64() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

pub fn random_u64() -> u64 {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    if has_rdrand() {
        for _ in 0..10 {
            let mut val: u64 = 0;
            let ok: u8;
            unsafe {
                core::arch::asm!(
                    "rdrand {val}",
                    "setc {ok}",
                    val = out(reg) val,
                    ok = out(reg_byte) ok,
                    options(nomem, nostack)
                );
            }
            if ok != 0 && val != 0 {
                return val;
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        splitmix64(rdtsc64() ^ 0xA5A5_5A5A_1234_5678)
    }

    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        splitmix64(0xCAFE_BABE_DEAD_BEEF)
    }
}

pub fn boot_secret_128() -> [u64; 2] {
    let s0 = random_u64();
    let s1 = random_u64() ^ splitmix64(s0);
    [s0, s1]
}
