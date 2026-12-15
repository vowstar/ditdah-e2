// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*
import java.lang.foreign.Arena
import org.llvm.mlir.scalalib.capi.ir.{Block, Context}

class ClockMuxIO(p: Parameters) extends HWBundle(p):
  val select = Flipped(Bool())
  val clk0 = Flipped(Clock())
  val clk1 = Flipped(Clock())
  val out = Aligned(Clock())

@generator
object ClockMux extends Generator[Parameters, UnitLayers, ClockMuxIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2ClockMux"
  def architecture(p: Parameters) =
    val io = summon[Interface[ClockMuxIO]]
    io.out := io.select.?(io.clk1.asBool, io.clk0.asBool).asClock

class DitDahE2JtagDtmIO(p: Parameters) extends HWBundle(p):
  val tck = Flipped(Clock())
  val reset = Flipped(Reset())
  val trstN = Flipped(Bool())
  val tms = Flipped(Bool())
  val tdi = Flipped(Bool())
  val tdo = Aligned(Bool())
  val tdoEnable = Aligned(Bool())
  val dmi = Aligned(new DmiPort)
  val scanClock = Option.when(p.enableDft)(Flipped(Clock()))
  val testMode = Option.when(p.enableDft)(Flipped(Bool()))
  val jtagIdcode = Option.when(p.enableBootStraps)(Flipped(UInt(32)))

class DitDahE2DmiBridgeIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val tck = Flipped(Clock())
  val reset = Flipped(Reset())
  val upstream = Flipped(new DmiPort)
  val downstream = Aligned(new DmiPort)
  val testMode = Option.when(p.enableDft)(Flipped(Bool()))

private[ditdah_e2] object DebugReset:
  class Signal extends Bundle:
    val value = Aligned(Reset())
  class ClockSignal extends Bundle:
    val value = Aligned(Clock())
  def release(clock: Ref[Clock], reset: Ref[Reset], testMode: Option[Referable[Bool]] = None)
      (using Arena, Context, Block, InstanceContext) =
    given ClockScope = ClockScope.posedge(clock)
    given ResetScope = ResetScope.asyncActiveHigh(reset)
    val meta = RegInit(true.B)
    val held = RegInit(true.B)
    meta := false.B
    held := meta
    val released = Wire(new Signal)
    released.value := testMode.map(tm => tm.?(reset.asBool, held).asReset).getOrElse(held.asReset)
    released.value
