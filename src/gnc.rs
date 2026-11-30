//! Zero-allocation GNC state estimator and capability-gated actuator controller.

use crate::cap::{CapError, CapabilityGate, CapabilityToken, PERM_ACTUATE};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GncError {
    NonFinite,
    MeasurementGated,
    Unauthorized(CapError),
}

/// Scalar Kalman estimator with Joseph covariance update and 3-sigma innovation gating.
pub struct ScalarEstimator {
    pub x: f64,
    pub p: f64,
    pub q: f64,
    pub r: f64,
}

impl ScalarEstimator {
    pub const fn new(x0: f64, p0: f64, q: f64, r: f64) -> Self {
        Self { x: x0, p: p0, q, r }
    }

    pub fn predict(&mut self, u: f64) -> Result<f64, GncError> {
        if !u.is_finite() {
            return Err(GncError::NonFinite);
        }
        self.x += u;
        self.p += self.q;
        Ok(self.x)
    }

    pub fn update(&mut self, z: f64, gate_sigma: f64) -> Result<f64, GncError> {
        if !z.is_finite() || !gate_sigma.is_finite() || gate_sigma <= 0.0 {
            return Err(GncError::NonFinite);
        }
        let y = z - self.x;
        let s = self.p + self.r;
        if s <= 1e-15 || !s.is_finite() {
            return Err(GncError::NonFinite);
        }
        if (y * y) / s > gate_sigma * gate_sigma {
            return Err(GncError::MeasurementGated);
        }
        let k = self.p / s;
        self.x += k * y;
        let one_minus_k = 1.0 - k;
        self.p = one_minus_k * self.p * one_minus_k + k * self.r * k;
        Ok(self.x)
    }
}

pub struct ActuatorBus {
    pub resource_id: u16,
    pub last_command: f64,
    pub command_count: u64,
    pub blocked_count: u64,
}

impl ActuatorBus {
    pub const fn new(resource_id: u16) -> Self {
        Self {
            resource_id,
            last_command: 0.0,
            command_count: 0,
            blocked_count: 0,
        }
    }

    pub fn write_command(
        &mut self,
        gate: &CapabilityGate,
        token: &CapabilityToken,
        caller_task: u16,
        cmd: f64,
    ) -> Result<(), GncError> {
        if !cmd.is_finite() {
            return Err(GncError::NonFinite);
        }
        if let Err(err) = gate.verify(token, caller_task, self.resource_id, PERM_ACTUATE) {
            self.blocked_count += 1;
            return Err(GncError::Unauthorized(err));
        }
        self.last_command = cmd;
        self.command_count += 1;
        Ok(())
    }
}
