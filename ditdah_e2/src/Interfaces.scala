// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import com.vowstar.ditdah.protocol.*
import me.jiuyang.stdlib.*
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

object DitDahE2LayerSchema:
  val formalLayer: Layer = Layer(
    "Formal",
    Seq(Layer("Safety"), Layer("Assume"), Layer("Cover"), Layer("Liveness"))
  )

class UnitLayers(p: Parameters) extends LayerInterface(p):
  def layers = if p.enableFormalLayers then Seq(DitDahE2LayerSchema.formalLayer) else Seq.empty
class UnitProbe(p: Parameters) extends DVBundle[Parameters, UnitLayers](p)

class CoreLayers(p: Parameters) extends LayerInterface(p):
  def layers = if p.enableFormalLayers then Seq(DitDahE2LayerSchema.formalLayer) else Seq.empty
class CoreProbe(p: Parameters) extends DVBundle[Parameters, CoreLayers](p)

class DmiRequest extends Bundle:
  val address = Aligned(UInt(7))
  val data = Aligned(UInt(32))
  val op = Aligned(UInt(2))

class DmiResponse extends Bundle:
  val data = Aligned(UInt(32))
  val status = Aligned(UInt(2))

class DmiPort extends Bundle:
  val request = Aligned(Decoupled(new DmiRequest))
  val response = Flipped(Decoupled(new DmiResponse))

class MemoryRequest extends Bundle:
  val address = Aligned(UInt(32))
  val machine = Aligned(Bool())
  val write = Aligned(Bool())
  val data = Aligned(UInt(32))
  val mask = Aligned(UInt(4))
  val size = Aligned(UInt(2))
  val operation = Aligned(UInt(4))

class MemoryResponse extends Bundle:
  val data = Aligned(UInt(32))
  val fault = Aligned(Bool())

class MemoryPort extends Bundle:
  val request = Aligned(Decoupled(new MemoryRequest))
  val response = Flipped(Decoupled(new MemoryResponse))

class TcmPort extends Bundle:
  val enable = Aligned(Bool())
  val write = Aligned(Bool())
  val address = Aligned(UInt(32))
  val writeData = Aligned(UInt(32))
  val writeMask = Aligned(UInt(4))
  val readData = Flipped(UInt(32))
  val fault = Flipped(Bool())

class InterruptLevels extends Bundle:
  val software = Aligned(Bool())
  val timer = Aligned(Bool())
  val external = Aligned(Bool())

class DftBundle extends Bundle:
  val testMode = Aligned(Bool())
  val scanEnable = Aligned(Bool())

class CoreStatus(enableExtended: Boolean = false) extends Bundle:
  val sleeping = Aligned(Bool())
  val loadUse = Aligned(Bool())
  val forward = Aligned(Bool())
  val redirect = Aligned(Bool())
  val memoryWait = Aligned(Bool())
  val halted = Option.when(enableExtended)(Aligned(Bool()))
  val lockup = Option.when(enableExtended)(Aligned(Bool()))
  val debugWake = Option.when(enableExtended)(Aligned(Bool()))

class TimerStatus extends Bundle:
  val timeValue = Aligned(UInt(64))
  val timerInterrupt = Aligned(Bool())
  val softwareInterrupt = Aligned(Bool())

class InterruptEvent extends Bundle:
  val valid = Aligned(Bool())
  val userMode = Aligned(Bool())
  val csrMstatus = Aligned(new CsrState)
  val csrMepc = Aligned(new CsrState)
  val csrMcause = Aligned(new CsrState)
  val csrMtval = Aligned(new CsrState)
  val pc = Aligned(UInt(32))
  val target = Aligned(UInt(32))
  val cause = Aligned(UInt(32))

class ArithmeticActivity extends Bundle:
  val start = Aligned(Bool())
  val resultValid = Aligned(Bool())
  val finish = Aligned(Bool())
  val cancel = Aligned(Bool())
  val pc = Aligned(UInt(32))
  val value = Aligned(UInt(32))

class Instruction extends Bundle:
  val pc = Aligned(UInt(32))
  val word = Aligned(UInt(32))
  val length = Aligned(UInt(3))
  val fault = Aligned(Bool())
  val faultAddress = Aligned(UInt(32))

class CsrState(width: Int = 32) extends Bundle:
  val before = Aligned(UInt(width))
  val after = Aligned(UInt(width))
  val writeMask = Aligned(UInt(width))

class CsrAccess extends Bundle:
  val valid = Aligned(Bool())
  val address = Aligned(UInt(12))
  val readMask = Aligned(UInt(32))
  val writeMask = Aligned(UInt(32))
  val readData = Aligned(UInt(32))
  val writeData = Aligned(UInt(32))

class Completion extends Bundle:
  val instruction = Aligned(new Instruction)
  val rs1 = Aligned(UInt(5))
  val rs1Data = Aligned(UInt(32))
  val rs2 = Aligned(UInt(5))
  val rs2Data = Aligned(UInt(32))
  val userMode = Aligned(Bool())
  val debugBreak = Aligned(Bool())
  val injected = Aligned(Bool())
  val injectedSequence = Aligned(UInt(3))
  val injectedBreak = Aligned(Bool())
  val nextPc = Aligned(UInt(32))
  val rd = Aligned(UInt(5))
  val writes = Aligned(Bool())
  val value = Aligned(UInt(32))
  val load = Aligned(Bool())
  val store = Aligned(Bool())
  val address = Aligned(UInt(32))
  val atomicOperation = Aligned(UInt(4))
  val size = Aligned(UInt(2))
  val unsignedLoad = Aligned(Bool())
  val csr = Aligned(Bool())
  val mret = Aligned(Bool())
  val wfi = Aligned(Bool())
  val fenceI = Aligned(Bool())
  val trap = Aligned(Bool())
  val cause = Aligned(UInt(4))
  val tval = Aligned(UInt(32))

class InjectedRetirement extends Bundle:
  val valid = Aligned(Bool())
  val sequence = Aligned(UInt(3))
  val pc = Aligned(UInt(32))
  val word = Aligned(UInt(32))
  val length = Aligned(UInt(3))
  val rd = Aligned(UInt(5))
  val writes = Aligned(Bool())
  val value = Aligned(UInt(32))
  val fault = Aligned(Bool())
  val ebreak = Aligned(Bool())
  val csr = Aligned(Bool())
  val load = Aligned(Bool())
  val store = Aligned(Bool())
  val address = Aligned(UInt(32))

class Retirement extends Bundle:
  val order = Aligned(UInt(64))
  val length = Aligned(UInt(3))
  val insn = Aligned(UInt(32))
  val intr = Aligned(Bool())
  val rs1 = Aligned(UInt(5))
  val rs1Data = Aligned(UInt(32))
  val rs2 = Aligned(UInt(5))
  val rs2Data = Aligned(UInt(32))
  val memoryAddress = Aligned(UInt(32))
  val memoryReadMask = Aligned(UInt(4))
  val memoryWriteMask = Aligned(UInt(4))
  val memoryReadData = Aligned(UInt(32))
  val memoryWriteData = Aligned(UInt(32))
  val memoryOperation = Aligned(UInt(4))
  val memoryResponse = Aligned(UInt(32))
  val memoryOperand = Aligned(UInt(32))
  val memoryFault = Aligned(Bool())
  val faultReadMask = Aligned(UInt(4))
  val faultWriteMask = Aligned(UInt(4))
  val misa = Aligned(UInt(32))
  val csr = Aligned(new CsrAccess)
  val csrMstatus = Aligned(new CsrState)
  val csrMepc = Aligned(new CsrState)
  val csrMcause = Aligned(new CsrState)
  val csrMtval = Aligned(new CsrState)
  val csrCycle = Aligned(new CsrState(64))
  val csrInstret = Aligned(new CsrState(64))
  val csrTime = Aligned(UInt(64))
  val valid = Aligned(Bool())
  val userMode = Aligned(Bool())
  val pc = Aligned(UInt(32))
  val word = Aligned(UInt(32))
  val nextPc = Aligned(UInt(32))
  val rd = Aligned(UInt(5))
  val writes = Aligned(Bool())
  val value = Aligned(UInt(32))
  val trap = Aligned(Bool())
  val cause = Aligned(UInt(32))
  val tval = Aligned(UInt(32))

class FetchIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val resetVector = Option.when(p.enableBootStraps)(Flipped(UInt(32)))
  val machine = Flipped(Bool())
  val redirect = Flipped(Bool())
  val redirectRequest = Flipped(Bool())
  val target = Flipped(UInt(32))
  val predict = Flipped(Bool())
  val predictedTarget = Flipped(UInt(32))
  val pause = Flipped(Bool())
  val idle = Aligned(Bool())
  val memory = Aligned(new MemoryPort)
  val output = Aligned(Decoupled(new Instruction))

class CoreIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(new ClockBundle)
  val aonClock = Option.when(p.enableAlwaysOnClock)(Flipped(new ClockBundle))
  val reset = Flipped(new ResetBundle)
  val warmReset = Option.when(p.enableWarmReset)(Flipped(new ResetBundle))
  val dft = Option.when(p.enableDft)(Flipped(new DftBundle))
  val resetVector = Option.when(p.enableBootStraps)(Flipped(UInt(32)))
  val resethaltreq = Option.when(p.enableBootStraps && p.enableDebug)(Flipped(Bool()))
  val hartId = Option.when(p.enableBootStraps)(Flipped(UInt(32)))
  val mimpid = Option.when(p.enableBootStraps)(Flipped(UInt(32)))
  val jtagIdcode = Option.when(p.enableBootStraps && p.enableJtag)(Flipped(UInt(32)))
  val nmi = Option.when(p.enableNmi)(Flipped(Bool()))
  val nmiVector = Option.when(p.enableNmi)(Flipped(UInt(32)))
  val dmi = Option.when(p.enableDebug && !p.enableJtag)(Flipped(new DmiPort))
  val jtag = Option.when(p.enableJtag)(Flipped(new JtagBundle))
  val systemReset = Option.when(p.enableDebug)(Aligned(new ResetBundle))
  val reservationClear = Option.when(p.enableA)(Aligned(Bool()))
  val dataDebug = Option.when(p.enableA)(Aligned(Bool()))
  val msip = Flipped(new IrqLinesBundle(1))
  val mtip = Flipped(new IrqLinesBundle(1))
  val meip = Flipped(new IrqLinesBundle(1))
  val timeValue = Flipped(UInt(64))
  val instruction = Aligned(new MemoryPort)
  val data = Aligned(new MemoryPort)
  val itcm = Option.when(p.enableTcm && p.itcmSize > 0)(Aligned(new TcmPort))
  val dtcm = Option.when(p.enableTcm && p.dtcmSize > 0)(Aligned(new TcmPort))
  val systemBus = Option.when(p.enableSba)(Aligned(new MemoryPort))
  val retire = Option.when(p.enableTrace)(Aligned(new Retirement))
  val debugExecution = Option.when(p.enableDebug && p.enableTrace)(Aligned(new InjectedRetirement))
  val interrupt = Option.when(p.enableTrace)(Aligned(new InterruptEvent))
  val mulDiv = Option.when(p.enableTrace)(Aligned(new ArithmeticActivity))
  val status = Aligned(new CoreStatus(p.enableCoreStatus))
