//! Fixed-capacity circular audit ring for capability denials, MPU faults, and WCET overruns.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    CapDenied,
    MpuDenied,
    WcetOverrun,
    SensorGated,
    ActuationOk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEvent {
    pub tick: u64,
    pub task_id: u16,
    pub resource_id: u16,
    pub kind: AuditKind,
}

impl AuditEvent {
    const fn empty() -> Self {
        Self {
            tick: 0,
            task_id: 0,
            resource_id: 0,
            kind: AuditKind::ActuationOk,
        }
    }
}

pub struct AuditLog<const N: usize> {
    ring: [AuditEvent; N],
    head: usize,
    count: usize,
    total_events: u64,
}

impl<const N: usize> Default for AuditLog<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AuditLog<N> {
    pub const fn new() -> Self {
        Self {
            ring: [AuditEvent::empty(); N],
            head: 0,
            count: 0,
            total_events: 0,
        }
    }

    pub fn record(&mut self, tick: u64, task_id: u16, resource_id: u16, kind: AuditKind) {
        if N == 0 {
            return;
        }
        self.ring[self.head] = AuditEvent {
            tick,
            task_id,
            resource_id,
            kind,
        };
        self.head = (self.head + 1) % N;
        if self.count < N {
            self.count += 1;
        }
        self.total_events += 1;
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn total_events(&self) -> u64 {
        self.total_events
    }

    pub fn latest(&self) -> Option<AuditEvent> {
        if self.count == 0 {
            return None;
        }
        let idx = if self.head == 0 { N - 1 } else { self.head - 1 };
        Some(self.ring[idx])
    }
}
