# exploidus-nano

Minimal `#![no_std]`, zero-heap `x86_64` micro-unikernel (`< 24 KB`) with Ring-3 isolation, per-task `CR3` paging, capability-gated MMIO/IPC, and a 100 Hz control loop.

## Authors

- **Rahad Bhuiya** (`rahadbhuiya2021@gmail.com`): kernel architecture, `x86_64` bare-metal & UEFI boot, GDT/TSS/IDT, 4-level `CR3` paging, syscall gate, drivers, scheduler, and GNC loop.
- **Sonali Rani**: formal threat model, security invariants, verification specs ([docs/FORMAL_MODEL.md](docs/FORMAL_MODEL.md)), and comparative evaluation.

## Layout

- `src/main.rs` / `src/uefi_main.rs`: Multiboot1 (`0x1BADB002`) and Pure UEFI (`ExitBootServices`) entry points.
- `src/arch.rs`: GDT, 64-bit TSS (`RSP0`), IDT (`#UD`, `#DF`, `#GP`, `#PF`, `INT 0x80`, `IRQ0`), 8259 PIC, 100 Hz PIT, and Ring-3 entry/fault recovery.
- `src/paging.rs`: static-pool 4-level `CR3` page tables (`USER=0` for kernel, `W^X` for Ring-3).
- `src/cap.rs` / `src/mpu.rs` / `src/ipc.rs`: MAC capability tokens with `O(1)` generation revocation, non-overlapping MPU regions, and 64-byte gated IPC.
- `src/drivers.rs` / `src/serial.rs` / `src/vga.rs`: capability/MPU-checked `MmioPort`, COM1 (`0x3F8`), and 80x25 VGA (`0xB8000`).
- `src/sched.rs` / `src/gnc.rs` / `src/audit.rs` / `src/rng.rs`: 100 Hz cyclic WCET scheduler, Joseph-form scalar Kalman estimator, audit ring, and `RDRAND`/`RDTSC` seeding.
- `src/proofs.rs`: 7 Kani (`CBMC`) proof harnesses.

## Build and Run

Host tests and lints:
```bash
cargo fmt --check
cargo clippy --lib --tests -- -D warnings
cargo test
```

Legacy BIOS / Multiboot1 (`22,892` bytes ELF32):
```bash
cargo build --release --features baremetal --target x86_64-unknown-none
llvm-objcopy -O elf32-i386 target/x86_64-unknown-none/release/exploidus-nano target/x86_64-unknown-none/release/exploidus-nano.elf32
qemu-system-x86_64 -kernel target/x86_64-unknown-none/release/exploidus-nano.elf32 -nographic -no-reboot -m 32M
```

Pure UEFI (`13,824` bytes `BOOTX64.EFI`):
```bash
cargo build --release --features uefi --target x86_64-unknown-uefi
```

Kani proofs (Linux):
```bash
cargo kani --lib --output-format terse
```

## License

`GPL-2.0-only` (see [LICENSE](LICENSE)). Commercial dual-licensing is available for proprietary deployments.
