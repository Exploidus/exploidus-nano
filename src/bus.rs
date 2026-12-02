//! Capability- and MPU-gated hardware bus and peripheral drivers:
//! UART (MMIO), SPI, I2C, CAN, PCIe ECAM, and Ethernet MAC ring.

use crate::drivers::{DriverError, MmioAuth, MmioPort};
use crate::mpu::RegionError;

/// MMIO UART driver (supports 16550A / PL011 register layouts via capability-gated MMIO).
pub struct UartMmio {
    port: MmioPort,
}

impl UartMmio {
    pub const fn new(base_addr: u64, resource_id: u16) -> Self {
        Self {
            port: MmioPort::new(base_addr, resource_id),
        }
    }

    pub fn write_bytes<const N: usize>(
        &mut self,
        auth: &mut MmioAuth<'_, N>,
        data: &[u8],
    ) -> Result<usize, DriverError> {
        for &b in data {
            self.port.write_u64(auth, 0, b as u64)?;
        }
        Ok(data.len())
    }
}

/// Capability-gated SPI master controller.
pub struct SpiMaster {
    port: MmioPort,
}

impl SpiMaster {
    const REG_TX: u64 = 0x00;
    const REG_RX: u64 = 0x08;
    const REG_CTRL: u64 = 0x10;

    pub const fn new(base_addr: u64, resource_id: u16) -> Self {
        Self {
            port: MmioPort::new(base_addr, resource_id),
        }
    }

    pub fn transfer<const N: usize>(
        &mut self,
        auth: &mut MmioAuth<'_, N>,
        cs_line: u8,
        tx: &[u8],
        rx: &mut [u8],
    ) -> Result<usize, DriverError> {
        if cs_line > 7 {
            return Err(DriverError::Mpu(RegionError::InvalidRange));
        }
        self.port
            .write_u64(auth, Self::REG_CTRL, (cs_line as u64) | (1 << 8))?;
        let count = tx.len().min(rx.len());
        for i in 0..count {
            self.port.write_u64(auth, Self::REG_TX, tx[i] as u64)?;
            let val = self.port.read_u64(auth, Self::REG_RX)?;
            rx[i] = (val & 0xFF) as u8;
        }
        self.port.write_u64(auth, Self::REG_CTRL, 0)?;
        Ok(count)
    }
}

/// Capability-gated I2C master controller (7-bit addressing).
pub struct I2cMaster {
    port: MmioPort,
}

impl I2cMaster {
    const REG_ADDR: u64 = 0x00;
    const REG_DATA: u64 = 0x08;
    const REG_CMD: u64 = 0x10;

    pub const fn new(base_addr: u64, resource_id: u16) -> Self {
        Self {
            port: MmioPort::new(base_addr, resource_id),
        }
    }

    pub fn write_read<const N: usize>(
        &mut self,
        auth: &mut MmioAuth<'_, N>,
        addr7: u8,
        tx: &[u8],
        rx: &mut [u8],
    ) -> Result<(), DriverError> {
        if addr7 > 0x7F {
            return Err(DriverError::Mpu(RegionError::InvalidRange));
        }
        self.port.write_u64(auth, Self::REG_ADDR, addr7 as u64)?;
        for &b in tx {
            self.port.write_u64(auth, Self::REG_DATA, b as u64)?;
            self.port.write_u64(auth, Self::REG_CMD, 0x01)?; // TX byte
        }
        for slot in rx.iter_mut() {
            self.port.write_u64(auth, Self::REG_CMD, 0x02)?; // RX byte
            *slot = (self.port.read_u64(auth, Self::REG_DATA)? & 0xFF) as u8;
        }
        self.port.write_u64(auth, Self::REG_CMD, 0x04)?; // STOP
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanFrame {
    pub id: u32,
    pub dlc: u8,
    pub extended: bool,
    pub data: [u8; 8],
}

/// Capability-gated Controller Area Network (CAN 2.0A/B) mailbox driver.
pub struct CanController {
    port: MmioPort,
    pub tx_count: u64,
}

impl CanController {
    const REG_HDR: u64 = 0x00;
    const REG_PAYLOAD: u64 = 0x08;

    pub const fn new(base_addr: u64, resource_id: u16) -> Self {
        Self {
            port: MmioPort::new(base_addr, resource_id),
            tx_count: 0,
        }
    }

    pub fn transmit<const N: usize>(
        &mut self,
        auth: &mut MmioAuth<'_, N>,
        frame: &CanFrame,
    ) -> Result<(), DriverError> {
        if frame.dlc > 8 {
            return Err(DriverError::Mpu(RegionError::InvalidRange));
        }
        let max_id = if frame.extended { 0x1FFF_FFFF } else { 0x7FF };
        if frame.id > max_id {
            return Err(DriverError::Mpu(RegionError::InvalidRange));
        }

        let hdr = ((frame.extended as u64) << 36) | ((frame.dlc as u64) << 32) | (frame.id as u64);
        let payload = u64::from_le_bytes(frame.data);
        self.port.write_u64(auth, Self::REG_HDR, hdr)?;
        self.port.write_u64(auth, Self::REG_PAYLOAD, payload)?;
        self.tx_count = self.tx_count.saturating_add(1);
        Ok(())
    }
}

/// Capability-gated PCIe Enhanced Configuration Access Mechanism (ECAM) reader.
pub struct PcieEcam {
    port: MmioPort,
}

impl PcieEcam {
    pub const fn new(ecam_base: u64, resource_id: u16) -> Self {
        Self {
            port: MmioPort::new(ecam_base, resource_id),
        }
    }

    pub fn read_vendor_device<const N: usize>(
        &self,
        auth: &mut MmioAuth<'_, N>,
        bus: u8,
        dev: u8,
        func: u8,
    ) -> Result<(u16, u16), DriverError> {
        if dev >= 32 || func >= 8 {
            return Err(DriverError::Mpu(RegionError::InvalidRange));
        }
        let offset = ((bus as u64) << 20) | ((dev as u64) << 15) | ((func as u64) << 12);
        let reg0 = self.port.read_u64(auth, offset)?;
        let vendor = (reg0 & 0xFFFF) as u16;
        let device = ((reg0 >> 16) & 0xFFFF) as u16;
        Ok((vendor, device))
    }
}

pub const ETH_RING_LEN: usize = 8;
pub const ETH_MAX_FRAME: usize = 256;

#[derive(Clone, Copy)]
struct EthDesc {
    len: u16,
    frame: [u8; ETH_MAX_FRAME],
}

impl EthDesc {
    const fn empty() -> Self {
        Self {
            len: 0,
            frame: [0; ETH_MAX_FRAME],
        }
    }
}

/// Zero-heap capability-gated Ethernet MAC TX ring + MMIO doorbell.
pub struct EthernetMac {
    port: MmioPort,
    tx_ring: [EthDesc; ETH_RING_LEN],
    head: usize,
    pub packets_sent: u64,
}

impl EthernetMac {
    const REG_DOORBELL: u64 = 0x00;

    pub const fn new(mmio_base: u64, resource_id: u16) -> Self {
        Self {
            port: MmioPort::new(mmio_base, resource_id),
            tx_ring: [EthDesc::empty(); ETH_RING_LEN],
            head: 0,
            packets_sent: 0,
        }
    }

    pub fn send_frame<const N: usize>(
        &mut self,
        auth: &mut MmioAuth<'_, N>,
        frame: &[u8],
    ) -> Result<(), DriverError> {
        if frame.is_empty() || frame.len() > ETH_MAX_FRAME {
            return Err(DriverError::Mpu(RegionError::InvalidRange));
        }
        let idx = self.head;
        self.tx_ring[idx].len = frame.len() as u16;
        self.tx_ring[idx].frame[..frame.len()].copy_from_slice(frame);
        self.port.write_u64(
            auth,
            Self::REG_DOORBELL,
            ((idx as u64) << 16) | (frame.len() as u64),
        )?;
        self.head = (idx + 1) % ETH_RING_LEN;
        self.packets_sent = self.packets_sent.saturating_add(1);
        Ok(())
    }
}
