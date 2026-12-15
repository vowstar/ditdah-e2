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
    val incCycle = !io.inhibit.asBits.bit(0) & !io.writeCycle
    val incInstret = io.retire & !io.inhibit.asBits.bit(2) & !io.writeInstret
    when(incCycle) {
      cycleLo := (cycleLo + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(incCycle & (cycleLo === 0xffffffffL.U(32))) {
      cycleHi := (cycleHi + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(incInstret) {
      instretLo := (instretLo + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(incInstret & (instretLo === 0xffffffffL.U(32))) {
      instretHi := (instretHi + 1.U(32)).asBits.bits(31, 0).asUInt
    }
    when(io.writeCycle) {
      when(io.high) { cycleHi := io.writeData }.otherwise { cycleLo := io.writeData }
    }
    when(io.writeInstret) {
      when(io.high) { instretHi := io.writeData }.otherwise { instretLo := io.writeData }
    }
    io.cycleCount := (cycleHi.asBits ## cycleLo.asBits).asUInt
    io.instretCount := (instretHi.asBits ## instretLo.asBits).asUInt
