// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
#include "VDitDahE2SynthekePlatform.h"
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <unordered_map>

namespace {
struct AxiLiteSlave {
    uint32_t rom_base, rom_size, ram_base, ram_size;
    std::unordered_map<uint32_t, uint32_t> memory;
    bool aw_held = false, w_held = false, b_valid = false, r_valid = false;
    uint32_t aw_addr = 0, w_data = 0, w_strb = 0, r_data = 0;
    uint8_t b_resp = 0, r_resp = 0;

    bool in_rom(uint32_t a) const {
        return uint64_t(a) >= rom_base && uint64_t(a) < uint64_t(rom_base) + rom_size;
    }
    bool in_ram(uint32_t a) const {
        return uint64_t(a) >= ram_base && uint64_t(a) < uint64_t(ram_base) + ram_size;
    }

    uint32_t read_word(uint32_t addr) const {
        auto it = memory.find(addr & ~3u);
        return it == memory.end() ? 0u : it->second;
    }

    void write_word(uint32_t addr, uint32_t data, uint32_t strb) {
        const uint32_t aligned = addr & ~3u;
        uint32_t cur = read_word(aligned);
        for (unsigned lane = 0; lane < 4; ++lane) {
            if ((strb >> lane) & 1u) {
                const uint32_t mask = 0xFFu << (lane * 8u);
                cur = (cur & ~mask) | (data & mask);
            }
        }
        memory[aligned] = cur;
    }

    void drive(VDitDahE2SynthekePlatform &dut) const {
        dut.mem_aw_ready = !aw_held && !b_valid;
        dut.mem_w_ready = !w_held && !b_valid;
        dut.mem_b_valid = b_valid;
        dut.mem_b_bits_resp = b_resp;
        dut.mem_ar_ready = !r_valid;
        dut.mem_r_valid = r_valid;
        dut.mem_r_bits_data = r_data;
        dut.mem_r_bits_resp = r_resp;
    }

    void step(const VDitDahE2SynthekePlatform &dut) {
        if (dut.reset_reset) {
            aw_held = w_held = b_valid = r_valid = false;
            return;
        }
        const bool aw_fire = dut.mem_aw_valid && dut.mem_aw_ready;
        const bool w_fire = dut.mem_w_valid && dut.mem_w_ready;
        if (aw_fire) {
            aw_held = true;
            aw_addr = dut.mem_aw_bits_addr;
        }
        if (w_fire) {
            w_held = true;
            w_data = dut.mem_w_bits_data;
            w_strb = dut.mem_w_bits_strb;
        }
        if (b_valid && dut.mem_b_ready) {
            b_valid = false;
        }
        if (!b_valid && aw_held && w_held) {
            if (in_ram(aw_addr)) {
                write_word(aw_addr, w_data, w_strb);
                b_resp = 0;
            } else {
                b_resp = 2;
            }
            b_valid = true;
            aw_held = false;
            w_held = false;
        }
        if (r_valid && dut.mem_r_ready) {
            r_valid = false;
        }
        if (!r_valid && dut.mem_ar_valid && dut.mem_ar_ready) {
            const uint32_t addr = dut.mem_ar_bits_addr;
            if (in_rom(addr) || in_ram(addr)) {
                r_data = read_word(addr);
                r_resp = 0;
            } else {
                r_data = 0;
                r_resp = 2;
            }
            r_valid = true;
        }
    }
};
}  // namespace

int main(int argc, char **argv) {
    if (argc != 7) {
        std::cerr << "usage: sim image.hex rom_base rom_size ram_base ram_size done_pc\n";
        return 2;
    }
    AxiLiteSlave slave{
        static_cast<uint32_t>(std::stoul(argv[2], nullptr, 0)),
        static_cast<uint32_t>(std::stoul(argv[3], nullptr, 0)),
        static_cast<uint32_t>(std::stoul(argv[4], nullptr, 0)),
        static_cast<uint32_t>(std::stoul(argv[5], nullptr, 0)),
    };
    const uint32_t done_pc = static_cast<uint32_t>(std::stoul(argv[6], nullptr, 0));
    std::ifstream input(argv[1]);
    if (!input) {
        std::cerr << "cannot open image: " << argv[1] << "\n";
        return 2;
    }
    uint32_t addr = 0, word = 0;
    while (input >> std::hex >> addr >> word) {
        slave.memory[addr & ~3u] = word;
    }

    VDitDahE2SynthekePlatform dut;
    std::string console_out;
    uint32_t irq_count = 0, trap_count = 0, retired = 0;
    bool done = false;
    uint32_t tail_cycles = 0;

    for (uint32_t cycle = 0; cycle < 20000; ++cycle) {
        dut.clock_clock = 0;
        dut.reset_reset = cycle < 4 ? 1 : 0;
        dut.tick_tick = (cycle >= 4 && (cycle % 8 == 0)) ? 1 : 0;
        dut.transmit_ready = (!dut.reset_reset && (cycle % 3 != 0)) ? 1 : 0;
        slave.drive(dut);
        dut.eval();

        if (!dut.reset_reset) {
            if (dut.transmit_valid && dut.transmit_ready) {
                console_out.push_back(static_cast<char>(dut.transmit_bits & 0xFFu));
            }
            if (dut.interrupt_valid) {
                ++irq_count;
                std::cout << "IRQ " << cycle << " " << std::hex << dut.interrupt_pc
                          << " " << dut.interrupt_target << " " << dut.interrupt_cause
                          << std::dec << "\n";
            }
            if (dut.retire_valid) {
                ++retired;
                if (dut.retire_trap) {
                    ++trap_count;
                    std::cout << "TRAP " << cycle << " " << std::hex << dut.retire_pc
                              << " " << dut.retire_cause << " " << dut.retire_tval
                              << std::dec << "\n";
                }
                if (!dut.retire_trap && dut.retire_pc == done_pc) {
                    done = true;
                }
            }
        }
        slave.step(dut);

        dut.clock_clock = 1;
        dut.eval();

        if (done) {
            ++tail_cycles;
            if (tail_cycles >= 32) {
                break;
            }
        }
    }

    std::cout << "OUT " << console_out.size() << "\n";
    for (unsigned char ch : console_out) {
        std::cout << "BYTE " << static_cast<unsigned>(ch) << "\n";
    }
    std::cout << "SUMMARY done=" << (done ? 1 : 0)
              << " retired=" << retired
              << " irqs=" << irq_count
              << " traps=" << trap_count
              << " ram0=" << std::hex << slave.read_word(slave.ram_base)
              << std::dec << "\n";
    dut.final();
    return done ? 0 : 1;
}
