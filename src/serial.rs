//! Minimal x86_64 COM1 (0x3F8) polled serial driver for early boot diagnostics.

#[cfg(all(target_arch = "x86_64", not(test)))]
const COM1: u16 = 0x3F8;

#[cfg(all(target_arch = "x86_64", not(test)))]
#[inline]
unsafe fn outb(port: u16, val: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

#[cfg(all(target_arch = "x86_64", not(test)))]
#[inline]
unsafe fn inb(port: u16) -> u8 {
    let ret: u8;
    core::arch::asm!("in al, dx", out("al") ret, in("dx") port, options(nomem, nostack, preserves_flags));
    ret
}

pub fn init() {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    unsafe {
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x80);
        outb(COM1, 0x03);
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03);
        outb(COM1 + 2, 0xC7);
        outb(COM1 + 4, 0x0B);
    }
}

pub fn write_str(s: &str) {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    for &b in s.as_bytes() {
        unsafe {
            while (inb(COM1 + 5) & 0x20) == 0 {}
            outb(COM1, b);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    let _ = s;
}
