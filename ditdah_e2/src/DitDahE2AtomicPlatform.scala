// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import com.vowstar.ditdah.protocol.{Axi4LiteBundle, ClockBundle, IrqLinesBundle, JtagBundle, PulseBundle, ResetBundle}
import me.jiuyang.stdlib.*
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class AtomicPlatformIO(p: PlatformParameters) extends HWBundle(p):
  val clock = Flipped(new ClockBundle)
  val reset = Flipped(new ResetBundle)
  val dmi = Option.when(p.core.enableDebug && !p.core.enableJtag)(Flipped(new DmiPort))
  val jtag = Option.when(p.core.enableJtag)(Flipped(new JtagBundle))
  val tick = Flipped(new PulseBundle)
  val meip = Flipped(new IrqLinesBundle(1))
  val transmit = Aligned(Decoupled(UInt(8)))
  val axi = Aligned(new Axi4LiteBundle(32, 32))
  val competitor = Flipped(new AtomicPort)
  val retire = Aligned(new Retirement)
  val interrupt = Aligned(new InterruptEvent)
  val mulDiv = Aligned(new ArithmeticActivity)
  val status = Aligned(new CoreStatus)
  val timer = Aligned(new TimerStatus)

@generator
object DitDahE2AtomicPlatform extends Generator[PlatformParameters, PlatformLayers, AtomicPlatformIO, PlatformProbe]:
  override def moduleName(p: PlatformParameters): String = "DitDahE2AtomicPlatform"
  def architecture(p: PlatformParameters) =
    require(p.core.enableA, "The atomic platform requires A instructions")
    require(p.core.enableTrace, "DitDahE2AtomicPlatform requires enableTrace")
    require(!p.core.enableDft && !p.core.enableWarmReset && !p.core.enableBootStraps &&
      !p.core.enableNmi && !p.core.enableAlwaysOnClock && !p.core.enableCoreStatus,
      "DitDahE2AtomicPlatform does not expose optional core control ports")
    require(p.ramSize <= Int.MaxValue, "Atomic SRAM size must fit the storage parameter")
    val io = summon[Interface[AtomicPlatformIO]]
    val core = DitDahE2.instantiate(p.core)
    val router = MemoryRouter.instantiate(p)
    val shared = AtomicRouter.instantiate(p)
    val atomic = AtomicMemory.instantiate(AtomicParameters(p.ramBase, p.ramSize.toInt, enableFormalLayers = p.core.enableFormalLayers))
    val bus = AxiLite.instantiate(p.core.copy(enableA = false))
    val console = Console.instantiate(p.core)
    val timer = MachineTimer.instantiate(p.core)
    core.io.clock :<= io.clock
    core.io.reset :<= io.reset
    val platformReset = Wire(Reset())
    platformReset := io.reset.reset
    if p.core.enableDebug then
      if p.core.enableJtag then
        core.io.jtag.get.tck := io.jtag.get.tck
        core.io.jtag.get.trstN := io.jtag.get.trstN
        core.io.jtag.get.tms := io.jtag.get.tms
        core.io.jtag.get.tdi := io.jtag.get.tdi
        io.jtag.get.tdo := core.io.jtag.get.tdo
        io.jtag.get.tdoEnable := core.io.jtag.get.tdoEnable
      else core.io.dmi.get :<>= io.dmi.get
      platformReset := (io.reset.reset.asBool | core.io.systemReset.get.reset.asBool).asReset
    router.io.clock := io.clock.clock
    router.io.reset := platformReset
    bus.io.clock :<= io.clock
    bus.io.reset.reset := platformReset
    console.io.clock := io.clock.clock
    console.io.reset := platformReset
    timer.io.clock := io.clock.clock
    timer.io.reset := platformReset
    router.io.instruction :<>= core.io.instruction
    if p.core.enableSba then
      val arbiter = MemoryArbiter.instantiate(p.core)
      arbiter.io.clock := io.clock.clock
      arbiter.io.reset := platformReset
      arbiter.io.first :<>= core.io.data
      arbiter.io.second :<>= core.io.systemBus.get
      arbiter.io.firstDebug := core.io.dataDebug.get
      router.io.data :<>= arbiter.io.output
      shared.io.dataDebug := arbiter.io.outputDebug
    else
      router.io.data :<>= core.io.data
      shared.io.dataDebug := core.io.dataDebug.get
    shared.io.clock := io.clock.clock
    shared.io.reset := platformReset
    shared.io.instruction :<>= router.io.memoryInstruction
    shared.io.data :<>= router.io.memoryData
    bus.io.instruction :<>= shared.io.externalInstruction
    bus.io.data :<>= shared.io.externalData
    atomic.io.clock := io.clock.clock
    // Warm reset must preserve accepted competing transactions.
    atomic.io.reset := io.reset.reset
    atomic.io.clearReservation := core.io.reservationClear.get
    atomic.io.instruction :<>= shared.io.atomicInstruction
    atomic.io.data :<>= shared.io.atomicData
    atomic.io.debug :<>= shared.io.atomicDebug
    atomic.io.competitor :<>= io.competitor
    console.io.memory :<>= router.io.console
    timer.io.memory :<>= router.io.timer
    io.axi :<>= bus.io.axi
    io.transmit :<>= console.io.transmit
    timer.io.tick := io.tick.tick
    core.io.timeValue := timer.io.timeValue
    core.io.msip.lines := timer.io.softwareInterrupt.asBits.asUInt
    core.io.mtip.lines := timer.io.timerInterrupt.asBits.asUInt
    core.io.meip :<= io.meip
    io.timer.timeValue := timer.io.timeValue
    io.timer.timerInterrupt := timer.io.timerInterrupt
    io.timer.softwareInterrupt := timer.io.softwareInterrupt
    io.retire :<= core.io.retire.get
    io.interrupt :<= core.io.interrupt.get
    io.mulDiv :<= core.io.mulDiv.get
    io.status :<= core.io.status
