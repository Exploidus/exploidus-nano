//! Deterministic 100 Hz minor-frame cyclic scheduler with WCET budget accounting.

pub const MAX_FRAME_SLOTS: usize = 8;
pub const MINOR_FRAME_US: u32 = 10_000; // 100 Hz (10 ms)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedError {
    TableFull,
    ZeroBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotStatus {
    Ready,
    IsolatedOverrun,
}

pub type TaskFn = fn(u64, u32) -> u32;

#[derive(Clone, Copy)]
struct FrameSlot {
    active: bool,
    task_id: u16,
    wcet_us: u32,
    overruns: u32,
    status: SlotStatus,
    entry: Option<TaskFn>,
}

impl FrameSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            task_id: 0,
            wcet_us: 0,
            overruns: 0,
            status: SlotStatus::Ready,
            entry: None,
        }
    }
}

pub struct CyclicScheduler {
    slots: [FrameSlot; MAX_FRAME_SLOTS],
    frame_count: u64,
}

impl Default for CyclicScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl CyclicScheduler {
    pub const fn new() -> Self {
        Self {
            slots: [FrameSlot::empty(); MAX_FRAME_SLOTS],
            frame_count: 0,
        }
    }

    pub fn register(
        &mut self,
        task_id: u16,
        wcet_us: u32,
        entry: TaskFn,
    ) -> Result<(), SchedError> {
        if wcet_us == 0 {
            return Err(SchedError::ZeroBudget);
        }
        for slot in self.slots.iter_mut() {
            if !slot.active {
                slot.active = true;
                slot.task_id = task_id;
                slot.wcet_us = wcet_us;
                slot.overruns = 0;
                slot.status = SlotStatus::Ready;
                slot.entry = Some(entry);
                return Ok(());
            }
        }
        Err(SchedError::TableFull)
    }

    /// Executes one 100 Hz minor frame, isolating any task that exceeds its WCET budget.
    pub fn run_minor_frame(&mut self) -> u32 {
        let mut total_elapsed_us: u32 = 0;
        let frame_idx = self.frame_count;

        for slot in self.slots.iter_mut() {
            if !slot.active || slot.status == SlotStatus::IsolatedOverrun {
                continue;
            }
            if let Some(entry) = slot.entry {
                let elapsed = entry(frame_idx, slot.wcet_us);
                total_elapsed_us = total_elapsed_us.saturating_add(elapsed);
                if elapsed > slot.wcet_us {
                    slot.overruns += 1;
                    slot.status = SlotStatus::IsolatedOverrun;
                }
            }
        }

        self.frame_count += 1;
        total_elapsed_us
    }

    pub fn slot_status(&self, task_id: u16) -> Option<SlotStatus> {
        for slot in self.slots.iter() {
            if slot.active && slot.task_id == task_id {
                return Some(slot.status);
            }
        }
        None
    }

    pub fn frames_executed(&self) -> u64 {
        self.frame_count
    }
}
