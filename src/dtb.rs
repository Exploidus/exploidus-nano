//! Zero-heap `#![no_std]` Flattened Device Tree (FDT / DTB) parser and board MMIO profiles.
//!
//! Validates the `0xD00D_FEED` FDT header, walks the structure block within strict bounds,
//! and resolves real-hardware MMIO base addresses for ARM64 and RISC-V boards
//! (QEMU `virt`, Raspberry Pi 3/4, STM32MP1, SiFive Unmatched).

pub const FDT_MAGIC: u32 = 0xD00D_FEED;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
const MAX_DTB_TOKENS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UartKind {
    Pl011,
    Ns16550a,
    Stm32Usart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardProfile {
    QemuVirtArm64,
    RaspberryPi4Bcm2711,
    RaspberryPi3Bcm2837,
    Stm32Mp1CortexA,
    QemuVirtRiscV64,
    SiFiveUnmatched,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardMmioLayout {
    pub profile: BoardProfile,
    pub name: &'static str,
    pub uart_base: u64,
    pub uart_kind: UartKind,
    pub irq_ctrl_base: u64,
    pub timer_base: u64,
    pub can_base: u64,
    pub spi_base: u64,
    pub i2c_base: u64,
}

impl BoardMmioLayout {
    pub const fn for_profile(profile: BoardProfile) -> Self {
        match profile {
            BoardProfile::QemuVirtArm64 => Self {
                profile,
                name: "qemu,virt-arm64",
                uart_base: 0x0900_0000,
                uart_kind: UartKind::Pl011,
                irq_ctrl_base: 0x0800_0000,
                timer_base: 0x0800_0000,
                can_base: 0x0A00_0000,
                spi_base: 0x0A00_1000,
                i2c_base: 0x0A00_2000,
            },
            BoardProfile::RaspberryPi4Bcm2711 => Self {
                profile,
                name: "raspberrypi,4-model-b (bcm2711)",
                uart_base: 0xFE20_1000,
                uart_kind: UartKind::Pl011,
                irq_ctrl_base: 0xFF84_1000,
                timer_base: 0xFE00_3000,
                can_base: 0xFE20_4000,
                spi_base: 0xFE20_4000,
                i2c_base: 0xFE20_5000,
            },
            BoardProfile::RaspberryPi3Bcm2837 => Self {
                profile,
                name: "raspberrypi,3-model-b (bcm2837)",
                uart_base: 0x3F20_1000,
                uart_kind: UartKind::Pl011,
                irq_ctrl_base: 0x3F00_B200,
                timer_base: 0x3F00_3000,
                can_base: 0x3F20_4000,
                spi_base: 0x3F20_4000,
                i2c_base: 0x3F20_5000,
            },
            BoardProfile::Stm32Mp1CortexA => Self {
                profile,
                name: "st,stm32mp157",
                uart_base: 0x4001_0000,
                uart_kind: UartKind::Stm32Usart,
                irq_ctrl_base: 0xA002_1000,
                timer_base: 0xA002_0000,
                can_base: 0x4400_E000,
                spi_base: 0x4400_4000,
                i2c_base: 0x4001_2000,
            },
            BoardProfile::QemuVirtRiscV64 => Self {
                profile,
                name: "riscv-virtio (qemu)",
                uart_base: 0x1000_0000,
                uart_kind: UartKind::Ns16550a,
                irq_ctrl_base: 0x0C00_0000,
                timer_base: 0x0200_BFF8,
                can_base: 0x1000_1000,
                spi_base: 0x1000_2000,
                i2c_base: 0x1000_3000,
            },
            BoardProfile::SiFiveUnmatched => Self {
                profile,
                name: "sifive,hifive-unmatched-a00",
                uart_base: 0x1001_0000,
                uart_kind: UartKind::Ns16550a,
                irq_ctrl_base: 0x0C00_0000,
                timer_base: 0x0200_BFF8,
                can_base: 0x1004_0000,
                spi_base: 0x1004_0000,
                i2c_base: 0x1003_0000,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtbSummary {
    pub total_size: u32,
    pub version: u32,
    pub layout: BoardMmioLayout,
    pub dtb_uart_override: Option<u64>,
}

#[inline]
fn read_be32(bytes: &[u8], off: usize) -> Option<u32> {
    let chunk = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

#[inline]
fn read_be64(bytes: &[u8], off: usize) -> Option<u64> {
    let chunk = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
    ]))
}

fn read_cstr(bytes: &[u8], off: usize) -> Option<&[u8]> {
    let tail = bytes.get(off..)?;
    let len = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..len])
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn match_board_compatible(compat: &[u8]) -> Option<BoardProfile> {
    if contains_subslice(compat, b"brcm,bcm2711") || contains_subslice(compat, b"raspberrypi,4") {
        Some(BoardProfile::RaspberryPi4Bcm2711)
    } else if contains_subslice(compat, b"brcm,bcm2837")
        || contains_subslice(compat, b"raspberrypi,3")
    {
        Some(BoardProfile::RaspberryPi3Bcm2837)
    } else if contains_subslice(compat, b"st,stm32mp1") {
        Some(BoardProfile::Stm32Mp1CortexA)
    } else if contains_subslice(compat, b"sifive,hifive-unmatched")
        || contains_subslice(compat, b"sifive,fu740")
    {
        Some(BoardProfile::SiFiveUnmatched)
    } else if contains_subslice(compat, b"riscv-virtio") {
        Some(BoardProfile::QemuVirtRiscV64)
    } else if contains_subslice(compat, b"linux,dummy-virt") {
        Some(BoardProfile::QemuVirtArm64)
    } else {
        None
    }
}

/// Parses a Flattened Device Tree (DTB) slice without any heap allocation.
pub fn parse_dtb(dtb: &[u8], default_profile: BoardProfile) -> Option<DtbSummary> {
    if dtb.len() < 40 {
        return None;
    }
    if read_be32(dtb, 0)? != FDT_MAGIC {
        return None;
    }
    let total_size = read_be32(dtb, 4)?;
    let off_dt_struct = read_be32(dtb, 8)? as usize;
    let off_dt_strings = read_be32(dtb, 12)? as usize;
    let version = read_be32(dtb, 20)?;
    let size_dt_strings = read_be32(dtb, 32)? as usize;
    let size_dt_struct = read_be32(dtb, 36)? as usize;

    if (total_size as usize) > dtb.len() || (total_size as usize) > MAX_DTB_SIZE {
        return None;
    }
    if off_dt_struct.checked_add(size_dt_struct)? > total_size as usize {
        return None;
    }
    if off_dt_strings.checked_add(size_dt_strings)? > total_size as usize {
        return None;
    }

    let struct_block = &dtb[off_dt_struct..off_dt_struct + size_dt_struct];
    let strings_block = &dtb[off_dt_strings..off_dt_strings + size_dt_strings];

    let mut matched_profile = default_profile;
    let mut dtb_uart_override: Option<u64> = None;
    let mut cursor = 0usize;
    let mut depth = 0usize;
    let mut in_uart_node = false;
    let mut uart_depth = 0usize;

    for _ in 0..MAX_DTB_TOKENS {
        let Some(token) = read_be32(struct_block, cursor) else {
            break;
        };
        cursor += 4;
        match token {
            FDT_BEGIN_NODE => {
                let name = read_cstr(struct_block, cursor)?;
                let padded = (name.len() + 1 + 3) & !3;
                cursor = cursor.checked_add(padded)?;
                depth += 1;
                if contains_subslice(name, b"pl011")
                    || contains_subslice(name, b"serial@")
                    || contains_subslice(name, b"uart@")
                {
                    in_uart_node = true;
                    uart_depth = depth;
                }
            }
            FDT_END_NODE => {
                if in_uart_node && depth == uart_depth {
                    in_uart_node = false;
                }
                depth = depth.saturating_sub(1);
            }
            FDT_PROP => {
                let prop_len = read_be32(struct_block, cursor)? as usize;
                let name_off = read_be32(struct_block, cursor + 4)? as usize;
                cursor += 8;
                let prop_val = struct_block.get(cursor..cursor.checked_add(prop_len)?)?;
                let padded = (prop_len + 3) & !3;
                cursor = cursor.checked_add(padded)?;

                if let Some(prop_name) = read_cstr(strings_block, name_off) {
                    if prop_name == b"compatible" && depth == 1 {
                        if let Some(p) = match_board_compatible(prop_val) {
                            matched_profile = p;
                        }
                    } else if prop_name == b"reg"
                        && in_uart_node
                        && dtb_uart_override.is_none()
                        && prop_len >= 8
                    {
                        if let Some(addr) = read_be64(prop_val, 0) {
                            if addr != 0 {
                                dtb_uart_override = Some(addr);
                            }
                        }
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => return None,
        }
    }

    let mut layout = BoardMmioLayout::for_profile(matched_profile);
    if let Some(uart_addr) = dtb_uart_override {
        layout.uart_base = uart_addr;
    }

    Some(DtbSummary {
        total_size,
        version,
        layout,
        dtb_uart_override,
    })
}

/// Parses a raw bootloader-supplied DTB pointer (`x0` on AArch64, `a1` on RISC-V).
///
/// # Safety
/// `dtb_addr` must be either `0` or point to a valid mapped FDT header in physical memory.
pub unsafe fn parse_dtb_ptr(dtb_addr: usize, default_profile: BoardProfile) -> Option<DtbSummary> {
    if dtb_addr == 0 || (dtb_addr & 0x3) != 0 {
        return None;
    }
    let hdr = core::slice::from_raw_parts(dtb_addr as *const u8, 40);
    if read_be32(hdr, 0)? != FDT_MAGIC {
        return None;
    }
    let total_size = read_be32(hdr, 4)? as usize;
    if !(40..=MAX_DTB_SIZE).contains(&total_size) {
        return None;
    }
    let full = core::slice::from_raw_parts(dtb_addr as *const u8, total_size);
    parse_dtb(full, default_profile)
}
