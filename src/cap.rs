//! Unforgeable keyed capability tokens for gating hardware actuation and MMIO access.

pub const MAX_CAP_SLOTS: usize = 32;

pub const PERM_READ: u8 = 1 << 0;
pub const PERM_WRITE: u8 = 1 << 1;
pub const PERM_ACTUATE: u8 = 1 << 2;
pub const PERM_DELEGATE: u8 = 1 << 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapError {
    TableFull,
    Unauthorized,
    Revoked,
    InvalidDelegation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityToken {
    pub task_id: u16,
    pub resource_id: u16,
    pub perms: u8,
    pub generation: u16,
    pub tag: u64,
}

#[derive(Debug, Clone, Copy)]
struct CapSlot {
    active: bool,
    task_id: u16,
    resource_id: u16,
    perms: u8,
    generation: u16,
}

impl CapSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            task_id: 0,
            resource_id: 0,
            perms: 0,
            generation: 0,
        }
    }
}

/// Fixed-size, zero-heap capability gate.
pub struct CapabilityGate {
    secret: [u64; 2],
    slots: [CapSlot; MAX_CAP_SLOTS],
}

impl CapabilityGate {
    pub const fn new(secret: [u64; 2]) -> Self {
        Self {
            secret,
            slots: [CapSlot::empty(); MAX_CAP_SLOTS],
        }
    }

    pub fn mint(
        &mut self,
        task_id: u16,
        resource_id: u16,
        perms: u8,
    ) -> Result<CapabilityToken, CapError> {
        let secret = self.secret;
        for slot in self.slots.iter_mut() {
            if !slot.active {
                slot.active = true;
                slot.task_id = task_id;
                slot.resource_id = resource_id;
                slot.perms = perms;
                slot.generation = slot.generation.wrapping_add(1);
                let generation = slot.generation;
                let tag = compute_tag_with_secret(secret, task_id, resource_id, perms, generation);
                return Ok(CapabilityToken {
                    task_id,
                    resource_id,
                    perms,
                    generation,
                    tag,
                });
            }
        }
        Err(CapError::TableFull)
    }

    pub fn verify(
        &self,
        token: &CapabilityToken,
        caller_task: u16,
        resource_id: u16,
        required_perms: u8,
    ) -> Result<(), CapError> {
        if token.task_id != caller_task || token.resource_id != resource_id {
            return Err(CapError::Unauthorized);
        }
        if (token.perms & required_perms) != required_perms {
            return Err(CapError::Unauthorized);
        }
        let expected_tag = self.compute_tag(
            token.task_id,
            token.resource_id,
            token.perms,
            token.generation,
        );
        if constant_time_eq(token.tag, expected_tag) == 0 {
            return Err(CapError::Unauthorized);
        }

        for slot in self.slots.iter() {
            if slot.active
                && slot.task_id == token.task_id
                && slot.resource_id == token.resource_id
                && slot.generation == token.generation
            {
                return Ok(());
            }
        }
        Err(CapError::Revoked)
    }

    pub fn delegate(
        &mut self,
        parent: &CapabilityToken,
        caller_task: u16,
        target_task: u16,
        subset_perms: u8,
    ) -> Result<CapabilityToken, CapError> {
        self.verify(
            parent,
            caller_task,
            parent.resource_id,
            PERM_DELEGATE | subset_perms,
        )?;
        if (subset_perms & !parent.perms) != 0 {
            return Err(CapError::InvalidDelegation);
        }
        self.mint(target_task, parent.resource_id, subset_perms)
    }

    pub fn revoke(&mut self, task_id: u16, resource_id: u16) -> usize {
        let mut count = 0;
        for slot in self.slots.iter_mut() {
            if slot.active && slot.task_id == task_id && slot.resource_id == resource_id {
                slot.active = false;
                count += 1;
            }
        }
        count
    }

    fn compute_tag(&self, task_id: u16, resource_id: u16, perms: u8, generation: u16) -> u64 {
        compute_tag_with_secret(self.secret, task_id, resource_id, perms, generation)
    }
}

fn compute_tag_with_secret(
    secret: [u64; 2],
    task_id: u16,
    resource_id: u16,
    perms: u8,
    generation: u16,
) -> u64 {
    let m0 = ((task_id as u64) << 48)
        | ((resource_id as u64) << 32)
        | ((generation as u64) << 16)
        | (perms as u64);
    let mut v0 = secret[0] ^ 0x736f_6d65_7073_6575;
    let mut v1 = secret[1] ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = secret[0] ^ 0x6c79_6765_6e65_7261;
    let mut v3 = secret[1] ^ 0x7465_6462_7974_6573 ^ m0;

    for _ in 0..4 {
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^= m0;
    v2 ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

#[inline]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

#[inline]
fn constant_time_eq(a: u64, b: u64) -> u64 {
    let diff = a ^ b;
    let collapsed = diff | diff.wrapping_neg();
    ((collapsed >> 63) ^ 1) & 1
}
