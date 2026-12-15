# DitDah-E2 Commercial Positioning and Design Objectives

<!-- SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com> -->
<!-- SPDX-License-Identifier: MIT -->

## Target Role

DitDah-E2 is a deterministic, high-efficiency three-stage (F/X/M) RV32IMC/B real-time microcontroller core (~25-30 kGE) designed for:

- Industrial automation, motor/FOC control, and automotive real-time RTOS subsystems (Zephyr/FreeRTOS).
- Wireless baseband (Wi-Fi/BLE), SSD/storage, and network interface firmware controllers.
- General-purpose high-performance 32-bit microcontrollers operating in the 200-800 MHz (mature/22nm) and 600-1000 MHz (advanced-node) sweet spot.

## Architectural Priorities

1. **Zero-wait deterministic execution**: provide optional native tightly-coupled memory (ITCM/DTCM) interfaces and low-latency vectored interrupt handling (including fast back-to-back tail-chaining) without AXI arbitration jitter.
2. **Real-time control and DSP completeness**: offer optional standard single-precision floating point (`RV32F` with `fcsr`/`fflags`/`frm`) and optional lightweight XIP instruction caching with zero area or power penalty when disabled.
3. **Balanced Fmax, area, and energy efficiency**: preserve the compact three-stage F/X/M pipeline and strong CoreMark/MHz (`>= 3.506`) while keeping dynamic and leakage power low at commercial operating frequencies.
4. **Zero functional or compliance regression**: keep all ISA, protected-mode, debug, trigger, Syntheke, and formal proofs green across enabled and disabled feature matrices.

## Explicit Non-Goals

- Do not stretch the pipeline to 5+ stages to chase >1.2-1.5 GHz at the expense of branch penalty, interrupt latency, and area.
- Do not add paged MMU/Linux support or multi-issue superscalar complexity (those belong in DitDah-A1).
- Do not introduce non-standard or vendor-specific ISA extensions.
