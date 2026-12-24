// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class CounterIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val retire = Flipped(Bool())
  val inhibit = Flipped(UInt(3))
  val writeCycle = Flipped(Bool())
  val writeInstret = Flipped(Bool())
  val high = Flipped(Bool())
  val writeData = Flipped(UInt(32))
  val cycleCount = Aligned(UInt(64))
  val instretCount = Aligned(UInt(64))

@generator
object Counters extends Generator[Parameters, UnitLayers, CounterIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2Counters"
  def architecture(p: Parameters) =
    val io = summon[Interface[CounterIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)
    val cycleLo = RegInit(0.U(32))
    val cycleHi = RegInit(0.U(32))
    val instretLo = RegInit(0.U(32))
    val instretHi = RegInit(0.U(32))
    val writeCycleLo = io.writeCycle & !io.high
    val writeCycleHi = io.writeCycle & io.high
    val writeInstretLo = io.writeInstret & !io.high
    val writeInstretHi = io.writeInstret & io.high
    val incCycle = !io.inhibit.asBits.bit(0) & !writeCycleLo
    val incInstret = io.retire & !io.inhibit.asBits.bit(2) & !writeInstretLo
    when(incCycle) {
      cycleLo := (cycleLo + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(incCycle & !writeCycleHi & (cycleLo === 0xffffffffL.U(32))) {
      cycleHi := (cycleHi + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(incInstret) {
      instretLo := (instretLo + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(incInstret & !writeInstretHi & (instretLo === 0xffffffffL.U(32))) {
      instretHi := (instretHi + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(writeCycleLo) { cycleLo := io.writeData }
    when(writeCycleHi) { cycleHi := io.writeData }
    when(writeInstretLo) { instretLo := io.writeData }
    when(writeInstretHi) { instretHi := io.writeData }
    io.cycleCount := (cycleHi.asBits ## cycleLo.asBits).asUInt
    io.instretCount := (instretHi.asBits ## instretLo.asBits).asUInt

    DitDahE2Formal.safety(p.enableFormalLayers) {
      val prevValid = RegInit(false.B)
      val prevCycleLo = RegInit(0.U(32))
      val prevCycleHi = RegInit(0.U(32))
      val prevInstretLo = RegInit(0.U(32))
      val prevInstretHi = RegInit(0.U(32))
      val prevRetire = RegInit(false.B)
      val prevInhibit = RegInit(0.U(3))
      val prevWriteCycle = RegInit(false.B)
      val prevWriteInstret = RegInit(false.B)
      val prevHigh = RegInit(false.B)
      val prevWriteData = RegInit(0.U(32))
      prevValid := true.B
      prevCycleLo := cycleLo
      prevCycleHi := cycleHi
      prevInstretLo := instretLo
      prevInstretHi := instretHi
      prevRetire := io.retire
      prevInhibit := io.inhibit
      prevWriteCycle := io.writeCycle
      prevWriteInstret := io.writeInstret
      prevHigh := io.high
      prevWriteData := io.writeData

      val cyIncEn = !prevInhibit.asBits.bit(0)
      val irIncEn = prevRetire & !prevInhibit.asBits.bit(2)
      val cyLoInc = (prevCycleLo + 1.U(32)).asBits.bits(31, 0).asUInt
      val cyHiInc = (prevCycleHi + 1.U(32)).asBits.bits(31, 0).asUInt
      val irLoInc = (prevInstretLo + 1.U(32)).asBits.bits(31, 0).asUInt
      val irHiInc = (prevInstretHi + 1.U(32)).asBits.bits(31, 0).asUInt
      val expCycleLo = (prevWriteCycle & !prevHigh).?(prevWriteData, cyIncEn.?(cyLoInc, prevCycleLo))
      val expCycleHi = (prevWriteCycle & prevHigh).?(
        prevWriteData,
        (!prevWriteCycle & cyIncEn & (prevCycleLo === 0xffffffffL.U(32))).?(cyHiInc, prevCycleHi)
      )
      val expInstretLo = (prevWriteInstret & !prevHigh).?(prevWriteData, irIncEn.?(irLoInc, prevInstretLo))
      val expInstretHi = (prevWriteInstret & prevHigh).?(
        prevWriteData,
        (!prevWriteInstret & irIncEn & (prevInstretLo === 0xffffffffL.U(32))).?(irHiInc, prevInstretHi)
      )

      DitDahE2Formal.assertAfterReset(
        (io.cycleCount === 0.U(64)) & (io.instretCount === 0.U(64)),
        "counters_reset_zero"
      )
      DitDahE2Formal.assertActive(
        !prevValid | (io.cycleCount === (expCycleHi.asBits ## expCycleLo.asBits).asUInt),
        "counters_cycle_next_state"
      )
      DitDahE2Formal.assertActive(
        !prevValid | (io.instretCount === (expInstretHi.asBits ## expInstretLo.asBits).asUInt),
        "counters_instret_next_state"
      )
    }
    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(
        io.writeCycle & io.high & !io.inhibit.asBits.bit(0),
        "counters_cycle_hi_write_inc_lo"
      )
      DitDahE2Formal.coverActive(
        io.writeInstret & io.high & io.retire & !io.inhibit.asBits.bit(2),
        "counters_instret_hi_write_inc_lo"
      )
      DitDahE2Formal.coverActive(
        io.writeCycle & io.high & !io.inhibit.asBits.bit(0) & (cycleLo === 0xffffffffL.U(32)),
        "counters_cycle_hi_write_wrap_lo"
      )
      DitDahE2Formal.coverActive(
        io.writeInstret & io.high & io.retire & !io.inhibit.asBits.bit(2) & (instretLo === 0xffffffffL.U(32)),
        "counters_instret_hi_write_wrap_lo"
      )
    }
