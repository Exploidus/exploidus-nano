//! Minimal 80x25 VGA text mode console (0xB8000) for real-hardware display output.

#[cfg(all(target_arch = "x86_64", not(test)))]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(all(target_arch = "x86_64", not(test)))]
const VGA_ADDR: usize = 0xB8000;
#[cfg(all(target_arch = "x86_64", not(test)))]
const VGA_COLS: usize = 80;
#[cfg(all(target_arch = "x86_64", not(test)))]
const VGA_ROWS: usize = 25;
#[cfg(all(target_arch = "x86_64", not(test)))]
const VGA_ATTR: u16 = 0x0A00; // bright green on black

#[cfg(all(target_arch = "x86_64", not(test)))]
static CURSOR: AtomicUsize = AtomicUsize::new(0);

pub fn clear() {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        let buf = VGA_ADDR as *mut u16;
        for i in 0..(VGA_COLS * VGA_ROWS) {
            unsafe { buf.add(i).write_volatile(VGA_ATTR | (b' ' as u16)) };
        }
        CURSOR.store(0, Ordering::Relaxed);
    }
}

pub fn write_str(s: &str) {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        let buf = VGA_ADDR as *mut u16;
        let mut pos = CURSOR.load(Ordering::Relaxed);

        for &b in s.as_bytes() {
            if b == b'\n' {
                pos = ((pos / VGA_COLS) + 1) * VGA_COLS;
            } else {
                if pos >= VGA_COLS * VGA_ROWS {
                    scroll_up(buf);
                    pos = (VGA_ROWS - 1) * VGA_COLS;
                }
                unsafe { buf.add(pos).write_volatile(VGA_ATTR | (b as u16)) };
                pos += 1;
            }
            if pos >= VGA_COLS * VGA_ROWS {
                scroll_up(buf);
                pos = (VGA_ROWS - 1) * VGA_COLS;
            }
        }
        CURSOR.store(pos, Ordering::Relaxed);
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    let _ = s;
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn scroll_up(buf: *mut u16) {
    for r in 1..VGA_ROWS {
        for c in 0..VGA_COLS {
            unsafe {
                let ch = buf.add(r * VGA_COLS + c).read_volatile();
                buf.add((r - 1) * VGA_COLS + c).write_volatile(ch);
            }
        }
    }
    let last_row = (VGA_ROWS - 1) * VGA_COLS;
    for c in 0..VGA_COLS {
        unsafe {
            buf.add(last_row + c)
                .write_volatile(VGA_ATTR | (b' ' as u16))
        };
    }
}
