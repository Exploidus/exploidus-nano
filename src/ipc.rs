//! Zero-heap capability-gated synchronous IPC endpoint for isolated tasks.

use crate::audit::{AuditKind, AuditLog};
use crate::cap::{CapError, CapabilityGate, CapabilityToken, PERM_READ, PERM_WRITE};

pub const IPC_MAX_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    Capability(CapError),
    PayloadTooLarge,
    EndpointFull,
    Empty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcMessage {
    pub sender_task: u16,
    pub len: usize,
    pub data: [u8; IPC_MAX_BYTES],
}

impl IpcMessage {
    const fn empty() -> Self {
        Self {
            sender_task: 0,
            len: 0,
            data: [0; IPC_MAX_BYTES],
        }
    }
}

/// Single-slot capability-gated IPC endpoint (zero-heap, deterministic).
pub struct IpcEndpoint {
    resource_id: u16,
    occupied: bool,
    slot: IpcMessage,
}

impl IpcEndpoint {
    pub const fn new(resource_id: u16) -> Self {
        Self {
            resource_id,
            occupied: false,
            slot: IpcMessage::empty(),
        }
    }

    pub const fn is_occupied(&self) -> bool {
        self.occupied
    }

    pub fn send<const N: usize>(
        &mut self,
        gate: &CapabilityGate,
        audit: &mut AuditLog<N>,
        token: &CapabilityToken,
        caller_task: u16,
        tick: u64,
        payload: &[u8],
    ) -> Result<(), IpcError> {
        if let Err(err) = gate.verify(token, caller_task, self.resource_id, PERM_WRITE) {
            audit.record(tick, caller_task, self.resource_id, AuditKind::CapDenied);
            return Err(IpcError::Capability(err));
        }
        if payload.len() > IPC_MAX_BYTES {
            return Err(IpcError::PayloadTooLarge);
        }
        if self.occupied {
            return Err(IpcError::EndpointFull);
        }

        let mut msg = IpcMessage::empty();
        msg.sender_task = caller_task;
        msg.len = payload.len();
        msg.data[..payload.len()].copy_from_slice(payload);
        self.slot = msg;
        self.occupied = true;
        Ok(())
    }

    pub fn recv<const N: usize>(
        &mut self,
        gate: &CapabilityGate,
        audit: &mut AuditLog<N>,
        token: &CapabilityToken,
        caller_task: u16,
        tick: u64,
    ) -> Result<IpcMessage, IpcError> {
        if let Err(err) = gate.verify(token, caller_task, self.resource_id, PERM_READ) {
            audit.record(tick, caller_task, self.resource_id, AuditKind::CapDenied);
            return Err(IpcError::Capability(err));
        }
        if !self.occupied {
            return Err(IpcError::Empty);
        }
        let msg = self.slot;
        self.occupied = false;
        self.slot = IpcMessage::empty();
        Ok(msg)
    }
}
