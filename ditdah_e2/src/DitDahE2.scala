// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*
import java.lang.foreign.Arena
import org.llvm.mlir.scalalib.capi.ir.{Block, Context}

private class PipelineReset extends Bundle:
  val value = Aligned(Reset())

@generator
object DitDahE2 extends Generator[Parameters, CoreLayers, CoreIO, CoreProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2"
  // Keep retirement observation below the JVM method-size limit.
  private def observeRetirement(body: () => Unit): Unit = body()
  private def connectPrediction(body: () => Unit): Unit = body()
  private def updatePipeline(body: () => Unit): Unit = body()
  private def connectSubunits(body: () => Unit): Unit = body()
  private def executeValue(body: () => Referable[UInt]): Referable[UInt] = body()
  private def issueExecution(body: () => Wire[Bool]): Wire[Bool] = body()
  private def readRegisters(registers: Seq[Reg[UInt]], rs1: Referable[UInt], rs2: Referable[UInt])
      (using Arena, Context, Block, InstanceContext): (Wire[UInt], Wire[UInt]) =
    val r1 = Wire(UInt(32))
    val r2 = Wire(UInt(32))
    r1 := 0.U(32)
    r2 := 0.U(32)
    for i <- 1 to 31 do
      when(rs1 === i.U(5)) { r1 := registers(i - 1) }
      when(rs2 === i.U(5)) { r2 := registers(i - 1) }
    (r1, r2)
  private def decodeFrontRs(p: Parameters, frontWord: Referable[UInt], frontLength: Referable[UInt])
      (using Arena, Context, Block, InstanceContext): (Referable[UInt], Referable[UInt]) =
    val fw = frontWord.asBits
    val fullRs1 = fw.bits(19, 15).asUInt
    val fullRs2 = fw.bits(24, 20).asUInt
    if !p.enableC then (fullRs1, fullRs2)
    else
      val short = frontLength === 2.U(3)
      val q = fw.bits(1, 0)
      val f3 = fw.bits(15, 13)
      val cRd = fw.bits(11, 7).asUInt
      val cRs2Raw = fw.bits(6, 2).asUInt
      val cPrime1 = (1.B(2) ## fw.bits(9, 7)).asUInt
      val cPrime2 = (1.B(2) ## fw.bits(4, 2)).asUInt
      val cRs1Zero = ((q === 1.B(2)) & (f3 === 2.B(3))) |
        ((q === 2.B(2)) & (f3 === 4.B(3)) & !fw.bit(12) & (fw.bits(6, 2) =/= 0.B(5)))
      val cRs1Sp = ((q === 0.B(2)) & (f3 === 0.B(3))) |
        ((q === 1.B(2)) & (f3 === 3.B(3))) | ((q === 2.B(2)) & f3.bit(1))
      val cRs1Prime = ((q === 0.B(2)) & (f3 =/= 0.B(3))) | ((q === 1.B(2)) & f3.bit(2))
      val cRs1 = cRs1Zero.?(0.U(5), cRs1Sp.?(2.U(5), cRs1Prime.?(cPrime1, cRd)))
      val cRs2 = (q === 2.B(2)).?(cRs2Raw, ((q === 1.B(2)) & f3.bit(1)).?(0.U(5), cPrime2))
      (short.?(cRs1, fullRs1), short.?(cRs2, fullRs2))
  private def extractLoad(data: Referable[UInt], lane: Referable[UInt], size: Referable[UInt], unsigned: Referable[Bool])
      (using Arena, Context, Block, InstanceContext): Referable[UInt] =
    val respBits = data.asBits
    val respB0 = respBits.bits(7, 0)
    val respB1 = respBits.bits(15, 8)
    val respB2 = respBits.bits(23, 16)
    val respB3 = respBits.bits(31, 24)
    val lane0 = lane.asBits.bit(0)
    val lane1 = lane.asBits.bit(1)
    val loadB0 = lane1.?(lane0.?(respB3, respB2), lane0.?(respB1, respB0))
    val loadB1Raw = lane1.?(respB3, respB1)
    val isByte = size === 0.U(2)
    val isHalf = size === 1.U(2)
    val loadSignBit = isByte.?(loadB0.bit(7), loadB1Raw.bit(7)) & !unsigned
    val loadFill8 = loadSignBit.?(0xff.B(8), 0.B(8))
    val loadB1 = isByte.?(loadFill8, loadB1Raw)
    val loadUpper16 = (isByte | isHalf).?(loadFill8 ## loadFill8, respB3 ## respB2)
    (loadUpper16 ## loadB1 ## loadB0).asUInt
  private def sumEquals(lhs: Referable[UInt], rhs: Referable[UInt], target: Referable[UInt])
      (using Arena, Context, Block, InstanceContext): Referable[Bool] =
    val p = lhs.asBits ^ rhs.asBits
    val g = lhs.asBits & rhs.asBits
    val w = p ^ target.asBits
    val c = (g | (p & w)).bits(30, 0) ## 0.B(1)
    w === c
  private def frontPredictionMatches(p: Parameters, expBits: Referable[Bits], expOpcode: Referable[Bits],
      pc: Referable[UInt], length: Referable[UInt], predTarget: Referable[UInt])
      (using Arena, Context, Block, InstanceContext): (Referable[Bool], Referable[Bool]) =
    if !p.branchPrediction then (false.B, false.B)
    else
      val expSign = expBits.bit(31)
      val frontImmB = (expSign.?(0x7ffff.B(19), 0.B(19)) ## expBits.bits(31, 31) ## expBits.bits(7, 7) ## expBits.bits(30, 25) ## expBits.bits(11, 8) ## 0.B(1)).asUInt
      val frontImmJ = (expSign.?(0x7ff.B(11), 0.B(11)) ## expBits.bits(31, 31) ## expBits.bits(19, 12) ## expBits.bits(20, 20) ## expBits.bits(30, 21) ## 0.B(1)).asUInt
      val frontPcOffset = (expOpcode === 0x6f.B(7)).?(frontImmJ, frontImmB)
      val frontSeqU32 = (0.B(29) ## length.asBits).asUInt
      (sumEquals(pc, frontPcOffset, predTarget), sumEquals(pc, frontSeqU32, predTarget))
  private def triggerActions(p: Parameters, csr: Interface[CsrIO], x: Referable[Instruction],
      xValid: Referable[Bool], xInjected: Referable[Bool], xUser: Referable[Bool], debugAccess: Referable[Bool],
      mValid: Referable[Bool], eligibleInterrupt: Referable[Bool], sleeping: Referable[Bool],
      debugResume: Referable[Bool], trap: Referable[Bool], interrupt: Referable[Bool],
      returning: Referable[Bool])(using Arena, Context, Block, InstanceContext): (Wire[Bool], Wire[Bool], Wire[Bool]) =
    val matched = Wire(Bool())
    val native = Wire(Bool())
    val debug = Wire(Bool())
    matched := false.B
    native := false.B
    debug := false.B
    if p.triggerCount == 2 then
      csr.trigger.get.pc := x.pc
      csr.trigger.get.valid := xValid & !xInjected
      csr.trigger.get.user := xUser
      csr.trigger.get.debug := debugAccess
      csr.trigger.get.ready := !mValid & !eligibleInterrupt & !sleeping & !debugResume
      csr.trigger.get.trap := trap | interrupt
      csr.trigger.get.mret := returning
      matched := csr.trigger.get.matched
      native := csr.trigger.get.nativeAction
      debug := csr.trigger.get.debugAction
    (matched, native, debug)
  private def driveTrap(p: Parameters, csr: Interface[CsrIO], io: Interface[CoreIO], m: Referable[Completion],
      mCsrAddress: Referable[UInt], mCsrOperation: Referable[UInt], mCsrWrite: Referable[Bool],
      complete: Referable[Bool], failed: Referable[Bool], trap: Referable[Bool],
      interrupt: Referable[Bool], returning: Referable[Bool], debugBreakpoint: Referable[Bool],
      architecturalPc: Referable[UInt], activeTrapTarget: Referable[UInt], interruptCause: Referable[UInt],
      finalCause: Referable[UInt], finalTval: Referable[UInt], coreReset: Referable[Reset], sleeping: Referable[Bool])
      (using Arena, Context, Block, InstanceContext): Unit =
    csr.address := mCsrAddress
    csr.operand := m.value
    csr.operation := mCsrOperation
    csr.writeRequested := mCsrWrite
    val debugLocal = m.injected & m.csr & ((mCsrAddress === 0x7b0.U(12)) | (mCsrAddress === 0x7b1.U(12)))
    csr.commit := complete & m.csr & !failed & !debugLocal
    csr.trap := trap | interrupt
    csr.trapPc := interrupt.?(architecturalPc, m.instruction.pc)
    csr.cause := interrupt.?(interruptCause, finalCause)
    csr.tval := interrupt.?(0.U(32), finalTval)
    csr.mret := returning
    csr.retire := complete & !failed & !debugBreakpoint & !m.injected
    if p.enableTrace then
      io.interrupt.get.valid := interrupt & !coreReset.asBool
      io.interrupt.get.pc := architecturalPc
      io.interrupt.get.target := activeTrapTarget
      io.interrupt.get.cause := interruptCause
      io.interrupt.get.userMode := csr.userMode
      io.interrupt.get.csrMstatus :<= csr.statusTrace.get
      io.interrupt.get.csrMepc :<= csr.epcTrace.get
      io.interrupt.get.csrMcause :<= csr.causeTrace.get
      io.interrupt.get.csrMtval :<= csr.valueTrace.get
    io.status.sleeping := sleeping
  private def injectExecution(p: Parameters, debug: Interface[DebugHartIO], io: Interface[CoreIO],
      x: Reg[Instruction], xValid: Reg[Bool], xUser: Reg[Bool],
      xInjected: Reg[Bool], xSequence: Reg[UInt], xTruncated: Reg[Bool],
      xDecoded: Reg[UInt], xEncodingLegal: Reg[Bool], xA: Reg[UInt], xB: Reg[UInt],
      xFwdM1: Reg[Bool], xFwdM2: Reg[Bool],
      frontWord: Wire[UInt], frontLength: Wire[UInt],
      expanded: Referable[UInt], expansionLegal: Referable[Bool],
      nextXA: Referable[UInt], nextXB: Referable[UInt],
      expUsesRs1: Referable[Bool], expUsesRs2: Referable[Bool],
      m: Referable[Completion], mValid: Referable[Bool],
      mCsrAddress: Referable[UInt], mCsrOperation: Referable[UInt], mCsrWrite: Referable[Bool],
      complete: Referable[Bool], failed: Referable[Bool],
      actualWriteback: Referable[Bool], writeback: Referable[UInt], debugLocalSelected: Referable[Bool],
      debugStop: Referable[Bool], debugResume: Referable[Bool], coreReset: Referable[Reset])
      (using Arena, Context, Block, InstanceContext): Unit =
    debug.core.injection.ready := !xValid & !mValid & debugStop & !debugResume & !coreReset.asBool
    debug.core.injectedIdle := !(xValid & xInjected) & !(mValid & m.injected)
    debug.core.injectionDone.valid := complete & m.injected & !coreReset.asBool
    debug.core.injectionDone.sequence := m.injectedSequence
    debug.core.injectionDone.fault := complete & failed & m.injected
    debug.core.injectionDone.ebreak := complete & m.injectedBreak & !failed
    debug.core.localCsr.address := mCsrAddress
    debug.core.localCsr.operand := m.value
    debug.core.localCsr.operation := mCsrOperation
    debug.core.localCsr.writeRequested := mCsrWrite
    debug.core.localCsr.commit := complete & debugLocalSelected & mCsrWrite & !failed
    if p.enableTrace then
      io.debugExecution.get.valid := complete & m.injected & !coreReset.asBool
      io.debugExecution.get.sequence := m.injectedSequence
      io.debugExecution.get.pc := m.instruction.pc
      io.debugExecution.get.word := m.instruction.word
      io.debugExecution.get.length := m.instruction.length
      io.debugExecution.get.rd := actualWriteback.?(m.rd, 0.U(5))
      io.debugExecution.get.writes := actualWriteback
      io.debugExecution.get.value := actualWriteback.?(writeback, 0.U(32))
      io.debugExecution.get.fault := complete & failed & m.injected
      io.debugExecution.get.ebreak := complete & m.injectedBreak & !failed
      io.debugExecution.get.csr := m.csr
      io.debugExecution.get.load := m.load
      io.debugExecution.get.store := m.store
      io.debugExecution.get.address := (m.load | m.store).?(m.address, 0.U(32))
    val injectionFire = debug.core.injection.valid & debug.core.injection.ready
    when(injectionFire) {
      frontWord := debug.core.injection.bits.word
      frontLength := debug.core.injection.bits.length
      xValid := true.B
      x.pc := (debug.core.injection.bits.sequence.asBits ## 0.B(1)).asUInt
      x.word := debug.core.injection.bits.word
      x.length := debug.core.injection.bits.length
      x.fault := false.B
      x.faultAddress := 0.U(32)
      xUser := false.B
      xInjected := true.B
      xSequence := debug.core.injection.bits.sequence
      xTruncated := debug.core.injection.bits.truncated
      xDecoded := expanded
      xEncodingLegal := expansionLegal
      when(expUsesRs1) { xA := nextXA }
      when(expUsesRs2) { xB := nextXB }
      xFwdM1 := false.B
      xFwdM2 := false.B
    }

  private def debugBackend(debug: Interface[DebugHartIO], csr: Interface[CsrIO], dataBus: Wire[MemoryPort],
      registers: Seq[Reg[UInt]], debugAccess: Referable[Bool], debugInjectionActive: Referable[Bool],
      debugDataOwner: Wire[Bool], debugMemoryActive: Wire[Bool], programData: Wire[MemoryPort])
      (using Arena, Context, Block, InstanceContext): Unit =
    val register = debug.backend.register
    val gpr = (register >= 0x1000.U(16)) & (register <= 0x101f.U(16))
    val csrRegister = register <= 0x0fff.U(16)
    debug.backend.readData := csrRegister.?(csr.readData, 0.U(32))
    debug.backend.error := !(gpr | csrRegister) | (csrRegister & csr.illegal)
    for index <- 1 to 31 do
      when(register === (0x1000 + index).U(16)) {
        debug.backend.readData := registers(index - 1)
        when(debug.backend.writePulse) { registers(index - 1) := debug.backend.writeData }
      }
    when(debugAccess & !debugInjectionActive) {
      csr.address := register.asBits.bits(11, 0).asUInt
      csr.operand := debug.backend.writeData
      csr.operation := 1.U(2)
      csr.writeRequested := debug.backend.writeRequested
      csr.commit := debug.backend.writePulse & csrRegister
      csr.dataProtection.address := debug.protection.address
      csr.dataProtection.size := debug.protection.size
      csr.dataProtection.kind := debug.protection.write.?(1.U(2), 0.U(2))
    }
    debug.protection.allowed := csr.dataProtection.allowed
    debug.protection.machine := csr.dataMachine
    val debugMemory = debug.memory.request.valid | debug.memory.response.ready
    debugMemoryActive := debugMemory
    debugDataOwner := (debugAccess & !debugInjectionActive) | debugMemory
    debug.memory.request.ready := dataBus.request.ready & debugMemory
    debug.memory.response.valid := dataBus.response.valid & debugMemory
    debug.memory.response.bits :<= dataBus.response.bits
    when(debugMemory) {
      dataBus.request.valid := debug.memory.request.valid
      dataBus.request.bits :<= debug.memory.request.bits
      dataBus.response.ready := debug.memory.response.ready
      programData.request.ready := false.B
      programData.response.valid := false.B
    }

  private def alignStoreData(data: Referable[UInt], lane: Referable[UInt])
      (using Arena, Context, Block, InstanceContext): Referable[UInt] =
    val b0 = data.asBits.bits(7, 0)
    val b1 = data.asBits.bits(15, 8)
    val b2 = data.asBits.bits(23, 16)
    val b3 = data.asBits.bits(31, 24)
    val l0 = lane.asBits.bit(0)
    val l1 = lane.asBits.bit(1)
    val out0 = (l1 | l0).?(0.B(8), b0)
    val out1 = l1.?(0.B(8), l0.?(b0, b1))
    val out2 = l1.?(l0.?(0.B(8), b0), l0.?(b1, b2))
    val out3 = l1.?(l0.?(b0, b1), l0.?(b2, b3))
    (out3 ## out2 ## out1 ## out0).asUInt

  private def issueOrdinary(p: Parameters, port: Wire[MemoryPort], advance: Referable[Bool],
      load: Referable[Bool], store: Referable[Bool], fault: Referable[Bool],
      address: Referable[UInt], data: Referable[UInt], size: Referable[UInt])
      (using Arena, Context, Block, InstanceContext): Wire[Bool] =
    val accepted = Wire(Bool())
    accepted := false.B
    if !p.protectedMode && !p.enableDebug && !p.enableA then
      // Only the advancing owner may offer, after older faults resolve.
      val offer = advance & (load | store) & !fault
      val lane = address.asBits.bits(1, 0).asUInt
      val mask = (size === 0.U(2)).?(1.U(4), (size === 1.U(2)).?(3.U(4), 15.U(4)))
      when(offer) {
        port.request.valid := true.B
        port.request.bits.address := address
        port.request.bits.machine := true.B
        port.request.bits.write := store
        port.request.bits.data := store.?(alignStoreData(data, lane), 0.U(32))
        port.request.bits.mask := store.?((mask << lane).asBits.bits(3, 0).asUInt, 0.U(4))
        port.request.bits.size := size
        port.request.bits.operation := 0.U(4)
      }
      accepted := offer & port.request.ready
    accepted

  def architecture(p: Parameters) =
    val io = summon[Interface[CoreIO]]
    val aonClkBundle = if p.enableAlwaysOnClock then io.aonClock.get else io.clock
    val aonClk = aonClkBundle.clock
    given ClockScope = ClockScope.posedge(io.clock.clock)
    val systemReset = Wire(Bool())
    systemReset := false.B
    val externalWarmReset = io.warmReset.map(_.reset.asBool).getOrElse(false.B)
    val resets = Wire(new PipelineReset)
    val coreReset = resets.value
    coreReset := (io.reset.reset.asBool | externalWarmReset | systemReset).asReset
    given ResetScope = ResetScope.syncActiveHigh(coreReset)
    val debugStop = Wire(Bool())
    val debugResume = Wire(Bool())
    val debugResumePc = Wire(UInt(32))
    val debugResumeUser = Wire(Bool())
    val debugStep = Wire(Bool())
    val debugFreeze = Wire(Bool())
    val debugAccess = Wire(Bool())
    val debugBreakMachine = Wire(Bool())
    val debugBreakUser = Wire(Bool())
    debugStop := false.B
    debugResume := false.B
    debugResumePc := 0.U(32)
    debugResumeUser := false.B
    debugStep := false.B
    debugFreeze := false.B
    debugAccess := false.B
    debugBreakMachine := false.B
    debugBreakUser := false.B
    val debugDataOwner = Wire(Bool())
    debugDataOwner := false.B
    val debugMemoryActive = Wire(Bool())
    debugMemoryActive := false.B
    val debugInjectionActive = Wire(Bool())
    debugInjectionActive := false.B
    val debugEntry = Wire(Bool())
    debugEntry := false.B
    val debugLocalRead = Wire(UInt(32))
    debugLocalRead := 0.U(32)
    val programData = Wire(new MemoryPort)
    val dataBus = Wire(new MemoryPort)
    dataBus :<>= programData
    val instBus = Wire(new MemoryPort)
    val instExtBus = Wire(new MemoryPort)
    val icacheInvalidate = Wire(Bool())
    icacheInvalidate := false.B
    val icacheLineAllowed = Option.when(p.iCacheBytes > 0)(Wire(Bool()))
    icacheLineAllowed.foreach(_ := true.B)
    val sbaBus = Option.when(p.enableSba)(Wire(new MemoryPort))
    connectSubunits(() => {
      if p.enableTcm then
        val tcm = TcmInterface.instantiate(p)
        tcm.io.clock := io.clock.clock
        if p.enableSba && p.enableAlwaysOnClock then tcm.io.sbaClock.get := aonClk
        tcm.io.reset := (if p.enableWarmReset then (io.reset.reset.asBool | systemReset).asReset else coreReset)
        if p.enableWarmReset then
          tcm.io.coreReset.get := coreReset
          tcm.io.dataReset.get := (io.reset.reset.asBool | systemReset | (externalWarmReset & !debugMemoryActive)).asReset
        tcm.io.instCore :<>= instBus
        tcm.io.dataCore :<>= dataBus
        instExtBus :<>= tcm.io.instExt
        io.data :<>= tcm.io.dataExt
        if p.itcmSize > 0 then io.itcm.get :<>= tcm.io.itcm.get
        if p.dtcmSize > 0 then io.dtcm.get :<>= tcm.io.dtcm.get
        if p.enableSba then
          tcm.io.sbaCore.get :<>= sbaBus.get
          io.systemBus.get :<>= tcm.io.sbaExt.get
      else
        instExtBus :<>= instBus
        io.data :<>= dataBus
        if p.enableSba then io.systemBus.get :<>= sbaBus.get
      if p.iCacheBytes > 0 then
        val icache = InstructionCache.instantiate(p)
        icache.io.clock := io.clock.clock
        icache.io.reset := coreReset
        icache.io.invalidate := icacheInvalidate
        icache.io.lineFillAllowed := icacheLineAllowed.get
        icache.io.core :<>= instExtBus
        io.instruction :<>= icache.io.memory
      else
        io.instruction :<>= instExtBus
    })
    val fetch = Fetch.instantiate(p)
    fetch.io.clock := io.clock.clock
    fetch.io.reset := coreReset
    if p.enableBootStraps then fetch.io.resetVector.get := io.resetVector.get
    val csr = Csr.instantiate(p)
    connectSubunits(() => {
      csr.io.clock := io.clock.clock
      csr.io.reset := coreReset
      csr.io.interrupts.software := io.msip.lines.asBits.bit(0)
      csr.io.interrupts.timer := io.mtip.lines.asBits.bit(0)
      csr.io.interrupts.external := io.meip.lines.asBits.bit(0)
      csr.io.timeValue := io.timeValue
      if p.enableBootStraps then
        csr.io.resetVector.get := io.resetVector.get
        csr.io.hartId.get := io.hartId.get
        csr.io.mimpid.get := io.mimpid.get
      csr.io.debugAccess := debugAccess
      csr.io.debugHalted := debugFreeze
      csr.io.debugRestore := debugResume
      csr.io.debugUser := debugResumeUser
      csr.io.instructionProtection.address := fetch.io.memory.request.bits.address
      csr.io.instructionProtection.size := 2.U(2)
      csr.io.instructionProtection.machine := fetch.io.memory.request.bits.machine
      csr.io.instructionProtection.kind := 2.U(2)
      if p.protectedMode then
        val protection = MemoryProtection.instantiate(p)
        protection.io.clock := io.clock.clock
        protection.io.reset := coreReset
        protection.io.allowed := csr.io.instructionProtection.allowed
        if p.iCacheBytes > 0 then
          protection.io.lineAllowed.get := csr.io.instructionLineAllowed.get
          icacheLineAllowed.get := protection.io.outputLineAllowed.get
        protection.io.input :<>= fetch.io.memory
        instBus :<>= protection.io.output
      else instBus :<>= fetch.io.memory
    })
    val xValid = RegInit(false.B)
    val x = Reg(new Instruction)
    val xFaultSecondHalf = Reg(Bool())
    val xDecoded = Reg(UInt(32))
    val xEncodingLegal = Reg(Bool())
    val xA = Reg(UInt(32))
    val xB = Reg(UInt(32))
    val xFwdM1 = RegInit(false.B)
    val xFwdM2 = RegInit(false.B)
    val xPredPcMatch = RegInit(false.B)
    val xPredSeqMatch = RegInit(false.B)
    val xUser = RegInit(false.B)
    val xInjected = RegInit(false.B)
    val xSequence = RegInit(0.U(3))
    val xTruncated = RegInit(false.B)
    val mValid = RegInit(false.B)
    val m = Reg(new Completion)
    val mFpWrites = Option.when(p.enableFpu)(RegInit(false.B))
    val mFpLoad = Option.when(p.enableFpu)(RegInit(false.B))
    val mFpFlagsValid = Option.when(p.enableFpu)(RegInit(false.B))
    val mFpFlags = Option.when(p.enableFpu)(RegInit(0.U(5)))
    val sent = RegInit(false.B)
    val resetPc = if p.enableBootStraps then
      (if p.enableC then (io.resetVector.get.asBits.bits(31, 1) ## 0.B(1)).asUInt
       else (io.resetVector.get.asBits.bits(31, 2) ## 0.B(2)).asUInt)
    else BigInt(p.resetVector).U(32)
    val architecturalPc = if p.enableBootStraps then Reg(UInt(32)) else RegInit(BigInt(p.resetVector).U(32))
    val sleeping = RegInit(false.B)
    val lockup = Option.when(p.enableCoreStatus)(RegInit(false.B))
    val registers = Seq.fill(31)(RegInit(0.U(32)))
    val retirementOrderLo = Option.when(p.enableTrace)(RegInit(0.U(32)))
    val retirementOrderHi = Option.when(p.enableTrace)(RegInit(0.U(32)))
    val handlerPending = Option.when(p.enableTrace)(RegInit(false.B))
    val tailPrefetchValid = RegInit(false.B)
    val tailPrefetchKind = RegInit(0.U(2))
    val nmiPrev = Option.when(p.enableNmi) {
      given ClockScope = ClockScope.posedge(aonClk)
      RegInit(false.B)
    }
    val nmiEpochAon = Option.when(p.enableNmi) {
      given ClockScope = ClockScope.posedge(aonClk)
      RegInit(false.B)
    }
    val nmiAckCore = Option.when(p.enableNmi)(RegInit(false.B))
    val nmiTrigger = if p.enableNmi then io.nmi.get & !nmiPrev.get else false.B
    val nmiNextEpoch = if p.enableNmi then
      (nmiTrigger & (nmiEpochAon.get === nmiAckCore.get)).?(!nmiEpochAon.get, nmiEpochAon.get)
    else false.B
    val nmiPending = if p.enableNmi then (nmiEpochAon.get =/= nmiAckCore.get) | nmiTrigger else false.B

    val localWake = csr.io.interruptPending =/= 0.U(12)
    val eligibleInterrupt = localWake & csr.io.interruptsEnabled & !debugStop & !debugStep
    val nmiFire = if p.enableNmi then !mValid & nmiPending & !debugStop & !debugStep else false.B
    val stdInterrupt = if p.enableNmi then !mValid & eligibleInterrupt & !nmiFire else !mValid & eligibleInterrupt
    val interrupt = if p.enableNmi then nmiFire | stdInterrupt else stdInterrupt
    val interruptBlocking = if p.enableNmi then eligibleInterrupt | (nmiPending & !debugStop & !debugStep) else eligibleInterrupt
    val interruptKind = csr.io.interruptPending.asBits.bit(11).?(3.U(2),
      csr.io.interruptPending.asBits.bit(3).?(1.U(2), 2.U(2)))
    val stdInterruptCause = csr.io.interruptPending.asBits.bit(11).?(0x8000000bL.U(32),
      csr.io.interruptPending.asBits.bit(3).?(0x80000003L.U(32), 0x80000007L.U(32)))
    val interruptCause = if p.enableNmi then nmiFire.?(0x80000000L.U(32), stdInterruptCause) else stdInterruptCause
    val activeTrapTarget = if p.enableNmi then
      nmiFire.?((io.nmiVector.get.asBits.bits(31, 2) ## 0.B(2)).asUInt, csr.io.trapTarget)
    else csr.io.trapTarget
    val waking = if p.enableNmi then sleeping & (localWake | nmiPending) & !debugStop
                 else sleeping & localWake & !debugStop

    val memory = m.load | m.store
    val memoryAddress = if !p.protectedMode && !p.enableDebug && !p.enableA then m.tval else m.address
    csr.io.dataProtection.address := memoryAddress
    csr.io.dataProtection.size := m.size
    csr.io.dataProtection.machine := csr.io.dataMachine
    csr.io.dataProtection.kind := (m.atomicOperation >= 3.U(4)).?(3.U(2), m.store.?(1.U(2), 0.U(2)))
    val denied = mValid & memory & !m.trap & !csr.io.dataProtection.allowed
    programData.request.valid := mValid & memory & !m.trap & !sent & !denied
    programData.request.bits.address := memoryAddress
    programData.request.bits.machine := csr.io.dataMachine
    programData.request.bits.write := m.store
    val lane = memoryAddress.asBits.bits(1, 0).asUInt
    val retiringStoreData = alignStoreData(m.value, lane)
    programData.request.bits.data := m.store.?(retiringStoreData, 0.U(32))
    val mask = (m.size === 0.U(2)).?(1.U(4), (m.size === 1.U(2)).?(3.U(4), 15.U(4)))
    programData.request.bits.mask := m.store.?((mask << lane).asBits.bits(3, 0).asUInt, 0.U(4))
    programData.request.bits.size := m.size
    programData.request.bits.operation := m.atomicOperation
    programData.response.ready := mValid & memory & sent
    val response = programData.response.valid & programData.response.ready
    // CSR instructions are always 32-bit; derive fields from m.instruction.word when m.csr is set.
    val mWordBits = m.instruction.word.asBits
    val mCsrAddress = m.csr.?(mWordBits.bits(31, 20).asUInt, 0.U(12))
    val mCsrOpBits = mWordBits.bits(13, 12)
    val mCsrOperation = m.csr.?(mCsrOpBits.asUInt, 0.U(2))
    val mCsrWrite = m.csr & ((mCsrOpBits === 1.B(2)) | (mWordBits.bits(19, 15) =/= 0.B(5)))
    val mCsrRead = m.csr & ((mCsrOpBits =/= 1.B(2)) | (mWordBits.bits(11, 7) =/= 0.B(5)))
    val debugLocalSelected = m.injected & m.csr & ((mCsrAddress === 0x7b0.U(12)) | (mCsrAddress === 0x7b1.U(12)))
    val csrError = m.csr & csr.io.illegal & !debugLocalSelected
    val protectionUpdate = mValid & m.csr & mCsrWrite & csr.io.protectionSelected & !csrError & !m.trap
    val synchronize = m.fenceI | protectionUpdate
    val synchronizing = mValid & synchronize & !m.trap
    val complete = mValid & (m.trap | denied | (!memory & (!synchronize | fetch.io.idle)) | response)
    val failed = m.trap | csrError | denied | (response & programData.response.bits.fault)
    val trap = complete & failed & !m.injected
    val returning = complete & m.mret & !failed
    val waiting = complete & m.wfi & !failed
    val synchronized = complete & synchronize & !failed & !m.injected
    val debugBreakpoint = complete & m.debugBreak & !failed
    val triggerInterrupt = if p.enableNmi then
      ((localWake & csr.io.interruptsEnabled) | nmiPending) & !debugStep
    else
      localWake & csr.io.interruptsEnabled & !debugStep
    val (triggerMatched, triggerNative, triggerDebug) = triggerActions(p, csr.io, x, xValid, xInjected, xUser,
      debugAccess, mValid, triggerInterrupt, sleeping, debugResume, trap, interrupt, returning)
    if p.enableA then
      val permissionWrite = complete & m.csr & mCsrWrite & !failed &
        (csr.io.protectionSelected | (mCsrAddress === 0x300.U(12)))
      io.reservationClear.get := io.reset.reset.asBool | externalWarmReset | systemReset | trap | interrupt | returning |
        permissionWrite | debugEntry | debugResume
      io.dataDebug.get := debugDataOwner
    val finalCause = m.trap.?((0.B(28) ## m.cause.asBits).asUInt, csrError.?(2.U(32), m.store.?(7.U(32), 5.U(32))))
    val finalTval = if !p.protectedMode && !p.enableDebug && !p.enableA then m.tval
      else (m.trap | csrError).?(m.tval, m.address)
    driveTrap(p, csr.io, io, m, mCsrAddress, mCsrOperation, mCsrWrite, complete, failed, trap, interrupt, returning, debugBreakpoint,
      architecturalPc, activeTrapTarget, interruptCause, finalCause, finalTval, coreReset, sleeping)
    // Flat byte-lane load extraction keeps response-to-forward delay minimal.
    val loadValue = extractLoad(programData.response.bits.data, lane, m.size, m.unsignedLoad)
    val writeback = m.csr.?(debugLocalSelected.?(debugLocalRead, csr.io.readData), m.load.?(loadValue, m.value))
    val actualWriteback = complete & !debugBreakpoint & !failed & m.writes & (m.rd =/= 0.U(5)) & !coreReset.asBool
    if p.enableFpu then
      val fpCommit = complete & !debugBreakpoint & !failed & !m.injected & !coreReset.asBool
      csr.io.fpFlagsCommit.get := fpCommit & mFpFlagsValid.get
      csr.io.fpFlagsValue.get := mFpFlags.get
      csr.io.fpStateDirty.get := fpCommit & (mFpWrites.get | (mFpFlagsValid.get & (mFpFlags.get =/= 0.U(5))))
    val retireValid = complete & !debugBreakpoint & !coreReset.asBool & !m.injected
    val retireNextPc = failed.?(csr.io.trapTarget, m.mret.?(csr.io.returnPc, m.nextPc))
    val retireWrites = actualWriteback & !m.injected
    val retireRd = retireWrites.?(m.rd, 0.U(5))
    val interruptValid = interrupt & !coreReset.asBool
    if p.enableTrace then
      observeRetirement(() => {
        val retirementOrder = (retirementOrderHi.get.asBits ## retirementOrderLo.get.asBits).asUInt
        io.retire.get.valid := retireValid
        io.retire.get.userMode := m.userMode
        io.retire.get.pc := m.instruction.pc
        io.retire.get.word := m.instruction.word
        io.retire.get.nextPc := retireNextPc
        io.retire.get.rd := retireRd
        io.retire.get.writes := retireWrites
        io.retire.get.value := io.retire.get.writes.?(writeback, 0.U(32))
        io.retire.get.trap := trap
        io.retire.get.cause := finalCause
        io.retire.get.tval := finalTval
        io.retire.get.order := retirementOrder
        io.retire.get.length := m.instruction.length
        io.retire.get.insn := m.instruction.fault.?(0.U(32),
          (m.instruction.length === 2.U(3)).?((0.B(16) ## m.instruction.word.asBits.bits(15, 0)).asUInt, m.instruction.word))
        io.retire.get.intr := handlerPending.get
        io.retire.get.rs1 := m.rs1
        io.retire.get.rs1Data := (m.rs1 =/= 0.U(5)).?(m.rs1Data, 0.U(32))
        io.retire.get.rs2 := m.rs2
        io.retire.get.rs2Data := (m.rs2 =/= 0.U(5)).?(m.rs2Data, 0.U(32))
        val accessFault = trap & ((finalCause === 1.U(32)) | (finalCause === 5.U(32)) | (finalCause === 7.U(32)))
        val fetchFault = trap & (finalCause === 1.U(32))
        val accessMask = (mask << lane).asBits.bits(3, 0).asUInt
        val conditionalStore = m.atomicOperation === 2.U(4)
        val atomicModify = m.atomicOperation >= 3.U(4)
        val successfulStore = m.store & !failed & (!conditionalStore | (programData.response.bits.data === 0.U(32)))
        io.retire.get.memoryAddress := (memory & !m.instruction.fault).?((memoryAddress.asBits.bits(31, 2) ## 0.B(2)).asUInt, 0.U(32))
        io.retire.get.memoryReadMask := (memory & m.load & !conditionalStore & !failed).?(accessMask, 0.U(4))
        io.retire.get.memoryWriteMask := (successfulStore & !atomicModify).?(accessMask, 0.U(4))
        io.retire.get.memoryReadData := (io.retire.get.memoryReadMask =/= 0.U(4)).?(programData.response.bits.data, 0.U(32))
        io.retire.get.memoryWriteData := (memory & m.store & !failed).?(retiringStoreData, 0.U(32))
        io.retire.get.memoryOperation := (memory & !m.instruction.fault).?(m.atomicOperation, 0.U(4))
        io.retire.get.memoryResponse := response.?(programData.response.bits.data, 0.U(32))
        io.retire.get.memoryOperand := (memory & !m.instruction.fault & (m.atomicOperation =/= 0.U(4))).?(m.value, 0.U(32))
        io.retire.get.memoryFault := accessFault
        io.retire.get.faultReadMask := (accessFault & !fetchFault & m.load & !conditionalStore).?(accessMask, 0.U(4))
        io.retire.get.faultWriteMask := (accessFault & !fetchFault & m.store).?(accessMask, 0.U(4))
        io.retire.get.misa := csr.io.misa
        io.retire.get.csr.valid := m.csr & !failed
        io.retire.get.csr.address := mCsrAddress
        io.retire.get.csr.readMask := (m.csr & mCsrRead & !failed).?(0xffffffffL.U(32), 0.U(32))
        io.retire.get.csr.writeMask := (m.csr & !failed).?(csr.io.writeMask, 0.U(32))
        io.retire.get.csr.readData := csr.io.readData
        io.retire.get.csr.writeData := csr.io.writtenData
        io.retire.get.csrMstatus :<= csr.io.statusTrace.get
        io.retire.get.csrMepc :<= csr.io.epcTrace.get
        io.retire.get.csrMcause :<= csr.io.causeTrace.get
        io.retire.get.csrMtval :<= csr.io.valueTrace.get
        io.retire.get.csrCycle :<= csr.io.cycleTrace.get
        io.retire.get.csrInstret :<= csr.io.instretTrace.get
        io.retire.get.csrTime := io.timeValue
        when(io.retire.get.valid) {
          retirementOrderLo.get := (retirementOrderLo.get + 1.U(32)).asBits.bits(31, 0).asUInt
          when(retirementOrderLo.get === 0xffffffffL.U(32)) {
            retirementOrderHi.get := (retirementOrderHi.get + 1.U(32)).asBits.bits(31, 0).asUInt
          }
          handlerPending.get := false.B
        }
        when(trap | interrupt) { handlerPending.get := true.B }
      })
    connectSubunits(() => {
      when(complete & !debugBreakpoint & !m.injected) { architecturalPc := retireNextPc }
      when(debugResume) { architecturalPc := debugResumePc }
      when(interrupt) { architecturalPc := activeTrapTarget }
      if p.enableBootStraps then
        when(coreReset.asBool) { architecturalPc := resetPc }
      if p.enableCoreStatus then
        when(trap & (m.instruction.pc === csr.io.trapTarget)) { lockup.get := true.B }
        when(returning | debugResume) { lockup.get := false.B }
        io.status.lockup.get := lockup.get
      if p.enableNmi then
        nmiPrev.get := io.nmi.get
        nmiEpochAon.get := nmiNextEpoch
        when(nmiFire) { nmiAckCore.get := nmiNextEpoch }
      for i <- 1 to 31 do
        when(actualWriteback & (m.rd === i.U(5))) { registers(i - 1) := writeback }
    })

    val frontWord = Wire(UInt(32))
    val frontLength = Wire(UInt(3))
    frontWord := fetch.io.output.bits.word
    frontLength := fetch.io.output.bits.length
    val expanded = Wire(UInt(32))
    val expansionLegal = Wire(Bool())
    expanded := frontWord
    expansionLegal := true.B
    if p.enableC then
      val compressed = Compressed.instantiate(p)
      compressed.io.raw := frontWord.asBits.bits(15, 0).asUInt
      val short = frontLength === 2.U(3)
      expanded := short.?(compressed.io.instruction, frontWord)
      expansionLegal := short.?(compressed.io.legal, frontWord.asBits.bits(4, 0) =/= 31.B(5))
    // Decode source registers directly from raw words so RF reads bypass compressed legality.
    val expBits = expanded.asBits
    val expOpcode = expBits.bits(6, 0)
    val (frontRs1, frontRs2) = decodeFrontRs(p, frontWord, frontLength)
    val expUsesRs1 = (expOpcode =/= 0x37.B(7)) & (expOpcode =/= 0x17.B(7)) & (expOpcode =/= 0x6f.B(7)) &
      (expOpcode =/= 0x0f.B(7)) & !((expOpcode === 0x73.B(7)) & expBits.bit(14))
    val expUsesRs2 = (expOpcode === 0x33.B(7)) | (expOpcode === 0x23.B(7)) |
      (expOpcode === 0x63.B(7)) | (expOpcode === 0x2f.B(7))
    val (rf1, rf2) = readRegisters(registers, frontRs1, frontRs2)
    val nextXA = (actualWriteback & (frontRs1 === m.rd)).?(writeback, rf1)
    val nextXB = (actualWriteback & (frontRs2 === m.rd)).?(writeback, rf2)
    val decoded = if p.enableC then xDecoded else x.word
    val encodingLegal = if p.enableC then xEncodingLegal else true.B
    val rawInstruction = if p.enableC then (x.length === 2.U(3)).?(
      (0.B(16) ## x.word.asBits.bits(15, 0)).asUInt, xDecoded) else x.word
    val bits = decoded.asBits
    val opcode = bits.bits(6, 0)
    val rs1 = bits.bits(19, 15).asUInt
    val rs2 = bits.bits(24, 20).asUInt
    val funct3 = bits.bits(14, 12)
    val funct7 = bits.bits(31, 25)
    val isImmediate = (opcode === 0x13.B(7)) & (
      ((funct3 =/= 1.B(3)) & (funct3 =/= 5.B(3))) |
      (funct7 === 0.B(7)) | ((funct3 === 5.B(3)) & (funct7 === 32.B(7))))
    val isRegister = (opcode === 0x33.B(7)) & ((funct7 === 0.B(7)) |
      ((funct7 === 32.B(7)) & ((funct3 === 0.B(3)) | (funct3 === 5.B(3)))))
    val isMultiplyDivide = if p.enableM then (opcode === 0x33.B(7)) & (funct7 === 1.B(7)) else false.B
    val isAtomic = Wire(Bool())
    val atomicOperation = Wire(UInt(4))
    val atomicFunction = bits.bits(31, 27)
    val isLr = atomicFunction === 2.B(5)
    isAtomic := false.B
    atomicOperation := 0.U(4)
    if p.enableA then
      val validFunction = Seq(0, 1, 2, 3, 4, 8, 12, 16, 20, 24, 28)
        .map(code => atomicFunction === code.B(5)).reduce(_ | _)
      isAtomic := (opcode === 0x2f.B(7)) & (funct3 === 2.B(3)) & validFunction &
        (!isLr | (rs2 === 0.U(5)))
      for (function, operation) <- Seq(2 -> 1, 3 -> 2, 1 -> 3, 0 -> 4, 4 -> 5,
          12 -> 6, 8 -> 7, 16 -> 8, 20 -> 9, 24 -> 10, 28 -> 11) do
        when(isAtomic & (atomicFunction === function.B(5))) { atomicOperation := operation.U(4) }
    val isBit = Wire(Bool())
    val bitUsesRs2 = Wire(Bool())
    val bitValue = Wire(UInt(32))
    isBit := false.B
    bitUsesRs2 := false.B
    bitValue := 0.U(32)
    val isFlw = Wire(Bool()); isFlw := false.B
    val isFsw = Wire(Bool()); isFsw := false.B
    val isFpuExec = Wire(Bool()); isFpuExec := false.B
    val fpLegal = Wire(Bool()); fpLegal := false.B
    val fpWritesRd = Wire(Bool()); fpWritesRd := false.B
    val fpWritesIntRd = Wire(Bool()); fpWritesIntRd := false.B
    val fpUsesIntRs1 = Wire(Bool()); fpUsesIntRs1 := false.B
    val fpLoadUse = Wire(Bool()); fpLoadUse := false.B
    val fpStoreData = Wire(UInt(32)); fpStoreData := 0.U(32)
    val fpuReady = Wire(Bool()); fpuReady := true.B
    val fpuValue = Wire(UInt(32)); fpuValue := 0.U(32)
    val fpuFlags = Wire(UInt(5)); fpuFlags := 0.U(5)
    val isLui = opcode === 0x37.B(7)
    val isAuipc = opcode === 0x17.B(7)
    val isLoad = (opcode === 0x03.B(7)) & ((funct3.asUInt <= 2.U(3)) |
      (funct3 === 4.B(3)) | (funct3 === 5.B(3)))
    val isStore = (opcode === 0x23.B(7)) & (funct3.asUInt <= 2.U(3))
    val isBranch = (opcode === 0x63.B(7)) & (funct3.bits(2, 1) =/= 1.B(2))
    val isJal = opcode === 0x6f.B(7)
    val isJalr = (opcode === 0x67.B(7)) & (funct3 === 0.B(3))
    val isBreak = decoded === 0x00100073.U(32)
    val isDebugBreak = isBreak & !xInjected & xUser.?(debugBreakUser, debugBreakMachine)
    val isCall = decoded === 0x00000073.U(32)
    val isFence = (opcode === 0x0f.B(7)) & (funct3 === 0.B(3))
    val isFenceI = (opcode === 0x0f.B(7)) & (funct3 === 1.B(3))
    val isCsr = (opcode === 0x73.B(7)) & (funct3.bits(1, 0) =/= 0.B(2))
    val isMret = decoded === 0x30200073.U(32)
    val isWfi = decoded === 0x10500073.U(32)
    val legal = encodingLegal & (isImmediate | isRegister | isMultiplyDivide | isBit | isAtomic | isLui | isAuipc | isLoad | isStore | isBranch | isJal | isJalr | isBreak | isCall | isFence | isFenceI | isCsr | isMret | isWfi | fpLegal)
    val use1 = isImmediate | isRegister | isMultiplyDivide | isBit | isAtomic | isLoad | isStore | isBranch | isJalr | (isCsr & !funct3.bit(2)) | fpUsesIntRs1
    val use2 = isRegister | isMultiplyDivide | bitUsesRs2 | (isAtomic & !isLr) | isStore | isBranch
    val producer = mValid & m.writes & (m.rd =/= 0.U(5)) & !m.trap
    val rawMatch1 = xFwdM1 & mValid & !m.trap
    val rawMatch2 = xFwdM2 & mValid & !m.trap
    val match1 = rawMatch1 & use1
    val match2 = rawMatch2 & use2
    val returnedLoad = if !p.protectedMode && !p.enableDebug && !p.enableA then
      m.load & response & !programData.response.bits.fault else false.B
    val fwdAlu1 = rawMatch1 & !m.load
    val fwdAlu2 = rawMatch2 & !m.load
    val fwdLoad1 = rawMatch1 & returnedLoad
    val fwdLoad2 = rawMatch2 & returnedLoad
    val aBase = fwdAlu1.?(m.value, xA)
    val bBase = fwdAlu2.?(m.value, xB)
    val a = Wire(UInt(32))
    val b = Wire(UInt(32))
    a := fwdLoad1.?(loadValue, aBase)
    b := fwdLoad2.?(loadValue, bBase)
    if p.enableZba || p.enableZbb || p.enableZbs then
      val bit = BitOperations.instantiate(BitParameters(p.enableZba, p.enableZbb, p.enableZbs))
      bit.io.word := decoded
      bit.io.a := a
      bit.io.b := b
      isBit := bit.io.valid
      bitUsesRs2 := bit.io.usesRs2
      bitValue := bit.io.result
    val loadUse = m.load & (match1 | match2) & !returnedLoad
    val serialM = mValid & (m.csr | m.mret | m.wfi | m.fenceI)
    // CSR errors only occur when m.csr is set, which serialM already blocks.
    val nonCsrTrap = complete & (m.trap | denied | (response & programData.response.bits.fault)) & !m.injected
    val arithmeticReady = Wire(Bool())
    val arithmeticValue = Wire(UInt(32))
    arithmeticReady := true.B
    arithmeticValue := 0.U(32)
    val advance = triggerNative | (xValid & (!mValid | complete) & !loadUse & !fpLoadUse & !nonCsrTrap & !serialM &
      (!(isCsr | isMret | isWfi | isFenceI) | !mValid) & !interruptBlocking & !sleeping &
      (!isMultiplyDivide | x.fault | arithmeticReady) & (!isFpuExec | x.fault | fpuReady) & (!debugStop | xInjected) & !triggerMatched)
    connectSubunits(() => {
      if p.enableTrace then
        io.mulDiv.get.start := false.B
        io.mulDiv.get.resultValid := false.B
        io.mulDiv.get.finish := false.B
        io.mulDiv.get.cancel := false.B
        io.mulDiv.get.pc := 0.U(32)
        io.mulDiv.get.value := 0.U(32)
      if p.enableM then
        val multiplyDivide = MultiplyDivide.instantiate(p)
        val arithmeticPending = RegInit(false.B)
        multiplyDivide.io.clock := io.clock.clock
        multiplyDivide.io.reset := coreReset
        multiplyDivide.io.cancel := trap | interrupt | (debugStop & !debugInjectionActive)
        multiplyDivide.io.request.valid := xValid & isMultiplyDivide & !arithmeticPending &
          !loadUse & !serialM & !nonCsrTrap & !interruptBlocking & !sleeping & !x.fault & (!debugStop | xInjected) & !triggerMatched
        val mulOperandEnable = !arithmeticPending & isMultiplyDivide & xValid
        multiplyDivide.io.request.bits.operation := funct3.asUInt
        multiplyDivide.io.request.bits.left := mulOperandEnable.?(a, 0.U(32))
        multiplyDivide.io.request.bits.right := mulOperandEnable.?(b, 0.U(32))
        multiplyDivide.io.response.ready := advance & isMultiplyDivide
        val started = multiplyDivide.io.request.valid & multiplyDivide.io.request.ready
        val finished = multiplyDivide.io.response.valid & multiplyDivide.io.response.ready
        arithmeticReady := arithmeticPending & multiplyDivide.io.response.valid
        arithmeticValue := multiplyDivide.io.response.bits
        if p.enableTrace then
          io.mulDiv.get.start := started
          io.mulDiv.get.resultValid := arithmeticPending & multiplyDivide.io.response.valid
          io.mulDiv.get.finish := finished
          io.mulDiv.get.cancel := arithmeticPending & (trap | interrupt | (debugStop & !debugInjectionActive))
          io.mulDiv.get.pc := x.pc
          io.mulDiv.get.value := multiplyDivide.io.response.valid.?(multiplyDivide.io.response.bits, 0.U(32))
        when(started) { arithmeticPending := true.B }
        when(finished | trap | interrupt | (debugStop & !debugInjectionActive)) { arithmeticPending := false.B }
      if p.enableFpu then
        val fpuUnit = FpuUnit.instantiate(p)
        fpuUnit.io.clock := io.clock.clock
        fpuUnit.io.reset := coreReset
        fpuUnit.io.cancel := trap | interrupt | (debugStop & !debugInjectionActive)
        fpuUnit.io.decoded := decoded
        fpuUnit.io.intRs1Data := a
        fpuUnit.io.fpEnabled := csr.io.fpEnabled.get
        fpuUnit.io.frm := csr.io.fpFrm.get
        fpuUnit.io.canStart := xValid & !loadUse & !serialM & !nonCsrTrap & !interruptBlocking &
          !sleeping & !x.fault & (!debugStop | xInjected) & !triggerMatched
        fpuUnit.io.advance := advance
        fpuUnit.io.mValid := mValid
        fpuUnit.io.mTrap := m.trap
        fpuUnit.io.mRd := m.rd
        fpuUnit.io.mFpWrites := mFpWrites.get
        fpuUnit.io.mFpLoad := mFpLoad.get
        fpuUnit.io.mValue := m.value
        fpuUnit.io.loadValue := loadValue
        fpuUnit.io.returnedLoad := returnedLoad
        fpuUnit.io.commitWrite := complete & !debugBreakpoint & !failed & mFpWrites.get & !coreReset.asBool
        isFlw := fpuUnit.io.isFlw
        isFsw := fpuUnit.io.isFsw
        isFpuExec := fpuUnit.io.isFpuExec
        fpLegal := fpuUnit.io.fpLegal
        fpWritesRd := fpuUnit.io.fpWritesRd
        fpWritesIntRd := fpuUnit.io.fpWritesIntRd
        fpUsesIntRs1 := fpuUnit.io.fpUsesIntRs1
        fpLoadUse := fpuUnit.io.fpLoadUse
        fpStoreData := fpuUnit.io.fpStoreData
        fpuReady := fpuUnit.io.fpuReady
        fpuValue := fpuUnit.io.fpuValue
        fpuFlags := fpuUnit.io.fpuFlags
    })
    io.status.loadUse := xValid & loadUse
    io.status.forward := advance & (!m.load | returnedLoad) & (match1 | match2)
    io.status.memoryWait := mValid & memory & !complete

    val sign = bits.bit(31)
    val immI = (sign.?(0xfffff.B(20), 0.B(20)) ## bits.bits(31, 20)).asUInt
    val immS = (sign.?(0xfffff.B(20), 0.B(20)) ## bits.bits(31, 25) ## bits.bits(11, 7)).asUInt
    val immB = (sign.?(0x7ffff.B(19), 0.B(19)) ## bits.bits(31, 31) ## bits.bits(7, 7) ## bits.bits(30, 25) ## bits.bits(11, 8) ## 0.B(1)).asUInt
    val immJ = (sign.?(0x7ff.B(11), 0.B(11)) ## bits.bits(31, 31) ## bits.bits(19, 12) ## bits.bits(20, 20) ## bits.bits(30, 21) ## 0.B(1)).asUInt
    val sequential = (x.pc + x.length).asBits.bits(31, 0).asUInt
    // Separate PC-relative and register-relative adders keep branch targets off the forwarding cone.
    val pcOffset = isAuipc.?((bits.bits(31, 12) ## 0.B(12)).asUInt, isJal.?(immJ, immB))
    val pcTarget = (x.pc + pcOffset).asBits.bits(31, 0).asUInt
    val isLoadAny = isLoad | isFlw
    val isStoreAny = isStore | isFsw
    val regOffset = isStoreAny.?(immS, immI)
    val regTarget = (a + regOffset).asBits.bits(31, 0).asUInt
    val address = isAtomic.?(a, regTarget)
    // Shared 33-bit adder/subtractor for ALU ADD/SUB/SLT/SLTU and branch comparisons.
    val usesRegRhs = isRegister | isBranch
    val aluRhsBase = usesRegRhs.?(bBase, immI)
    val aluRhs = (fwdLoad2 & usesRegRhs).?(loadValue, aluRhsBase)
    val aluSub = isBranch | (isRegister & (funct3 === 0.B(3)) & bits.bit(30)) |
      (funct3 === 2.B(3)) | (funct3 === 3.B(3))
    val aluOpB = aluSub.?(~aluRhs.asBits, aluRhs.asBits)
    val aluSum33 = ((0.B(1) ## a.asBits).asUInt + (0.B(1) ## aluOpB).asUInt + aluSub.?(1.U(33), 0.U(33))).asBits
    val addSubtract = aluSum33.bits(31, 0).asUInt
    val unsignedLess = !aluSum33.bit(32)
    val signedLess = (a.asBits.bit(31) ^ aluRhs.asBits.bit(31)) ^ unsignedLess
    val ltCompare = unsignedLess ^ (!funct3.bit(1) & (a.asBits.bit(31) ^ b.asBits.bit(31)))
    val compare = funct3.bit(2).?(ltCompare, a === b)
    val branchTaken = compare ^ funct3.bit(0)
    val jump = isJal | isJalr | (isBranch & branchTaken)
    val target = isJalr.?((regTarget.asBits.bits(31, 1) ## 0.B(1)).asUInt, pcTarget)
    val badTarget = jump & (if p.enableC then target.asBits.bit(0) else target.asBits.bits(1, 0) =/= 0.B(2))
    val size = funct3.bits(1, 0).asUInt
    val badData = (isLoadAny | isStoreAny | isAtomic) & (
      ((size === 2.U(2)) & (address.asBits.bits(1, 0) =/= 0.B(2))) |
      ((size === 1.U(2)) & address.asBits.bit(0)))
    val injectedControl = xInjected & (isBranch | isJal | isJalr | isAuipc | isMret | isFenceI)
    val systemFault = (isMret & xUser) | (isWfi & csr.io.wfiIllegal & !xInjected)
    val fault = triggerNative | x.fault | xTruncated | injectedControl | !legal |
      (isBreak & !xInjected & !isDebugBreak) | isCall | badTarget | badData | systemFault
    // A second-half fetch fault only occurs on crossing 4-byte instructions (pc[1]=1, length=4).
    val xFaultAddress = xFaultSecondHalf.?((sequential.asBits.bits(31, 2) ## 0.B(1) ## x.pc.asBits.bits(0, 0)).asUInt, x.pc)
    val cause = Wire(UInt(4))
    val tval = Wire(UInt(32))
    cause := 2.U(4)
    tval := rawInstruction
    when(isBreak) { cause := 3.U(4); tval := x.pc }
    when(isCall) { cause := xUser.?(8.U(4), 11.U(4)); tval := 0.U(32) }
    when(badData) { cause := (isStoreAny | (isAtomic & !isLr)).?(6.U(4), 4.U(4)); tval := address }
    when(badTarget) { cause := 0.U(4); tval := target }
    when(x.fault) { cause := 1.U(4); tval := xFaultAddress }
    when(triggerNative) { cause := 3.U(4); tval := x.pc }
    val xDataAccepted = issueExecution(() => {
      val storePayload = isFsw.?(fpStoreData, b)
      if !p.protectedMode && !p.enableDebug && !p.enableA then
        val memoryEligible = xValid & (!mValid | complete) & !loadUse & !fpLoadUse & !nonCsrTrap & !serialM &
          !interruptBlocking & !sleeping & !triggerMatched & !triggerNative
        val memoryFault = x.fault | xTruncated | !encodingLegal | badData
        issueOrdinary(p, programData, memoryEligible, isLoadAny, isStoreAny, memoryFault, address, storePayload, size)
      else issueOrdinary(p, programData, advance, isLoadAny, isStoreAny, fault, address, storePayload, size)
    })
    val csrOperand = funct3.bit(2).?((0.B(27) ## bits.bits(19, 15)).asUInt, a)
    val value = executeValue(() => {
      val amount = aluRhs.asBits.bits(4, 0).asUInt
      def gated(condition: Referable[Bool], result: Referable[UInt]): Referable[Bits] =
        condition.?(result, 0.U(32)).asBits
      def reverse32(v: Referable[Bits]): Referable[Bits] =
        (0 until 32).map[Referable[Bits]](idx => v.bits(idx, idx)).reduce(_ ## _)
      val shiftLeft = funct3 === 1.B(3)
      val shiftIn = shiftLeft.?(reverse32(a.asBits), a.asBits)
      val shiftFill = !shiftLeft & bits.bit(30) & a.asBits.bit(31)
      val shiftedRaw = ((shiftFill.asBits ## shiftIn).asSInt >> amount).asBits.bits(31, 0)
      val shiftResult = shiftLeft.?(reverse32(shiftedRaw), shiftedRaw).asUInt
      val alu = Seq(
        gated(funct3 === 0.B(3), addSubtract),
        gated(funct3 === 1.B(3), shiftResult),
        gated(funct3 === 2.B(3), (0.B(31) ## signedLess.asBits).asUInt),
        gated(funct3 === 3.B(3), (0.B(31) ## unsignedLess.asBits).asUInt),
        gated(funct3 === 4.B(3), (a.asBits ^ aluRhs.asBits).asUInt),
        gated(funct3 === 5.B(3), shiftResult),
        gated(funct3 === 6.B(3), (a.asBits | aluRhs.asBits).asUInt),
        gated(funct3 === 7.B(3), (a.asBits & aluRhs.asBits).asUInt)).reduce(_ | _).asUInt
      // Result overrides are disjoint; select them without a priority chain.
      Seq(
        gated(!(isLui | isAuipc | isJal | isJalr | isMultiplyDivide | isBit | isCsr | isLoadAny | isStoreAny | isAtomic | isFpuExec), alu),
        gated(isLui, (bits.bits(31, 12) ## 0.B(12)).asUInt),
        gated(isAuipc, pcTarget),
        gated(isJal | isJalr, sequential),
        gated(isMultiplyDivide, arithmeticValue),
        gated(isBit, bitValue),
        gated(isCsr, csrOperand),
        gated(isFpuExec, fpuValue),
        gated(isFsw, fpStoreData),
        gated(isLoad | isStore | isAtomic, b)).reduce(_ | _).asUInt
    })

    val predicted = Wire(Bool())
    val predictionCorrection = Wire(Bool())
    val predTarget = Wire(UInt(32))
    predicted := false.B
    predictionCorrection := false.B
    predTarget := 0.U(32)
    fetch.io.predict := false.B
    fetch.io.predictedTarget := 0.U(32)
    val tailChain = Wire(Bool())
    val tailHit = Wire(Bool())
    val tailMiss = Wire(Bool())
    val branchRedirect = Wire(Bool())
    val redirect = Wire(Bool())
    val xNextPc = Wire(UInt(32))
    connectPrediction(() => {
      if p.branchPrediction then
        val prediction = BranchPrediction.instantiate(p)
        prediction.io.clock := io.clock.clock
        prediction.io.reset := coreReset
        prediction.io.fetchPc := fetch.io.output.bits.pc
        prediction.io.fetchMachine := !csr.io.userMode | tailHit
        prediction.io.fetchFault := fetch.io.output.bits.fault
        prediction.io.fetchAccepted := fetch.io.output.valid & fetch.io.output.ready
        prediction.io.learn := advance & isBranch & branchTaken & bits.bit(31) & !fault & !xInjected
        prediction.io.learnPc := x.pc
        prediction.io.learnTarget := pcTarget
        prediction.io.learnMachine := !xUser
        prediction.io.executeAccepted := advance
        // Use F-stage pre-matched flags for PC-relative ops and regTarget for JALR.
        val predTgt = prediction.io.target
        predTarget := predTgt
        val jalrTargetMatch = predTgt === (regTarget.asBits.bits(31, 1) ## 0.B(1)).asUInt
        val predMatch = jump.?(isJalr.?(jalrTargetMatch, xPredPcMatch), xPredSeqMatch)
        prediction.io.executeNextPc := predMatch.?(predTgt, (predTgt.asBits ^ 1.B(32)).asUInt)
        prediction.io.clear := trap | interrupt | returning | tailMiss | waiting | waking | synchronized |
          synchronizing | debugStop | debugResume | (advance & isFenceI)
        fetch.io.predict := prediction.io.predict
        fetch.io.predictedTarget := prediction.io.target
        predicted := prediction.io.executePredicted
        predictionCorrection := prediction.io.correction
    })
    connectSubunits(() => {
      tailChain := returning & localWake & csr.io.tailChainEnabled & !debugStop & !debugStep & !nmiPending
      tailHit := tailPrefetchValid & stdInterrupt & (interruptKind === tailPrefetchKind)
      tailMiss := tailPrefetchValid & !stdInterrupt & !debugStop & !debugResume
      val returningOffer = returning & (tailChain | !csr.io.mppUser) & !debugStop & !debugStep
      val interruptOffer = interrupt & !tailHit & !csr.io.userMode
      icacheInvalidate := synchronized
      fetch.io.machine := !csr.io.userMode | tailHit
      branchRedirect := advance & !fault & ((jump & !predicted) | predictionCorrection)
      val otherRedirect = trap | (interrupt & !tailHit) | returning | tailMiss | waiting | waking | synchronized | debugResume
      redirect := otherRedirect | branchRedirect
      xNextPc := jump.?(target, sequential)
      val nonBranchTarget = debugResume.?(debugResumePc, (trap | interrupt).?(activeTrapTarget,
        returning.?(tailChain.?(csr.io.tailChainTarget, csr.io.returnPc),
          (waiting | synchronized).?(m.nextPc, architecturalPc))))
      fetch.io.redirect := redirect
      fetch.io.redirectRequest := branchRedirect | interruptOffer | returningOffer | tailMiss
      fetch.io.target := otherRedirect.?(nonBranchTarget, xNextPc)
      fetch.io.pause := trap | (sleeping & !interrupt) | waiting | synchronizing | (advance & isFenceI & !fault) | debugStop
      // Fetch already gates output.valid and assemble with !flush (!redirect & !pause).
      fetch.io.output.ready := (!xValid | advance) & !sleeping & (!interruptBlocking | tailHit) & !debugStop
      io.status.redirect := redirect
    })
    val xRd = bits.bits(11, 7).asUInt
    val xWrites = isImmediate | isRegister | isMultiplyDivide | isBit | isAtomic | isLui | isAuipc | isLoad | isJal | isJalr | isCsr | fpWritesIntRd
    val xValueNeeded = (xWrites & !isLoad) | isStoreAny | fpWritesRd | isAtomic | isCsr
    val xUse1Valid = use1 & legal & !x.fault
    val xUse2Valid = use2 & legal & !x.fault
    val nextMProducer = advance.?(xWrites & (xRd =/= 0.U(5)), producer & !complete)
    val nextMRd = advance.?(xRd, m.rd)
    val nextXFwdM1 = nextMProducer & (frontRs1 === nextMRd)
    val nextXFwdM2 = nextMProducer & (frontRs2 === nextMRd)
    val (nextXPredPcMatch, nextXPredSeqMatch) = frontPredictionMatches(
      p, expBits, expOpcode, fetch.io.output.bits.pc, fetch.io.output.bits.length, predTarget)
    updatePipeline(() => {
      when(complete) {
        mValid := false.B
        xFwdM1 := false.B
        xFwdM2 := false.B
      }
      when(programData.request.valid & programData.request.ready) { sent := true.B }
      when(advance) {
        xValid := false.B
        mValid := true.B
        sent := xDataAccepted
        m.instruction :<= x
        m.instruction.word := rawInstruction
        m.rs1 := xUse1Valid.?(rs1, 0.U(5))
        when(xUse1Valid & (rs1 =/= 0.U(5))) { m.rs1Data := a }
        m.rs2 := xUse2Valid.?(rs2, 0.U(5))
        when(xUse2Valid & (rs2 =/= 0.U(5))) { m.rs2Data := b }
        m.userMode := xUser
        m.debugBreak := isDebugBreak
        m.injected := xInjected
        m.injectedSequence := xSequence
        m.injectedBreak := xInjected & isBreak
        m.nextPc := xNextPc
        m.rd := xRd
        m.writes := xWrites
        when(xValueNeeded) { m.value := value }
        m.load := isLoadAny | isAtomic
        m.store := isStoreAny | (isAtomic & !isLr)
        m.atomicOperation := atomicOperation
        if p.enableFpu then
          mFpWrites.get := fpWritesRd
          mFpLoad.get := isFlw
          mFpFlagsValid.get := isFpuExec
          when(isFpuExec) { mFpFlags.get := fpuFlags }
        if p.protectedMode || p.enableDebug || p.enableA then
          when(isLoadAny | isStoreAny | isAtomic) { m.address := address }
        m.size := size
        m.unsignedLoad := funct3.bit(2)
        m.csr := isCsr
        m.mret := isMret
        m.wfi := isWfi & !xInjected
        m.fenceI := isFenceI
        m.trap := fault
        when(fault) { m.cause := cause }
        when(fault | isLoadAny | isStoreAny | isAtomic | isCsr) {
          m.tval := (if !p.protectedMode && !p.enableDebug && !p.enableA then
            (!fault & (isLoadAny | isStoreAny)).?(address, tval) else tval)
        }
      }
      when(xValid & !advance & actualWriteback & (rs1 === m.rd)) { xA := writeback }
      when(xValid & !advance & actualWriteback & (rs2 === m.rd)) { xB := writeback }
      when(fetch.io.output.valid & fetch.io.output.ready) {
        xValid := true.B
        x :<= fetch.io.output.bits
        xFaultSecondHalf := fetch.io.output.bits.faultAddress.asBits.bit(1) =/= fetch.io.output.bits.pc.asBits.bit(1)
        xDecoded := expanded
        xEncodingLegal := expansionLegal
        when(expUsesRs1) { xA := nextXA }
        when(expUsesRs2) { xB := nextXB }
        xFwdM1 := nextXFwdM1
        xFwdM2 := nextXFwdM2
        if p.branchPrediction then
          xPredPcMatch := nextXPredPcMatch
          xPredSeqMatch := nextXPredSeqMatch
        xUser := tailHit.?(false.B, csr.io.userMode)
        xInjected := false.B
        xSequence := 0.U(3)
        xTruncated := false.B
      }
      tailPrefetchValid := tailChain
      when(tailChain) { tailPrefetchKind := interruptKind }
      when(waiting) { sleeping := !localWake & !nmiPending & !debugStep }
      when(waking | trap | interrupt | debugStop | debugResume) { sleeping := false.B }
      when(trap | (interrupt & !tailHit) | returning | tailMiss | waiting | waking | synchronized) { xValid := false.B; mValid := false.B }
      when(debugResume | (debugStop & !xInjected)) { xValid := false.B }
    })
    val debugHaltedStatus = Option.when(p.enableCoreStatus)(Wire(Bool()))
    val debugWakeDebug = Option.when(p.enableCoreStatus)(Wire(Bool()))
    debugHaltedStatus.foreach(_ := false.B)
    debugWakeDebug.foreach(_ := false.B)
    connectSubunits(() => {
      if p.enableDebug then
        val dm = DebugModule.instantiate(p)
        val debug = DebugHart.instantiate(DebugHartParameters(p.resetVector, p.enableC, p.protectedMode,
          p.enableWarmReset, p.enableBootStraps))
        dm.io.clock := aonClk
        dm.io.reset := io.reset.reset
        if p.enableSba then sbaBus.get :<>= dm.io.systemBus.get
        if p.enableJtag then
          DitDahE2DebugTransport.connect(p, aonClkBundle, io.reset, io.jtag.get, dm.io.dmi,
            io.dft.map(_.testMode), io.jtagIdcode)
        else dm.io.dmi :<>= io.dmi.get
        debug.io.clock := io.clock.clock
        debug.io.reset := io.reset.reset
        if p.enableWarmReset then debug.io.warmReset.get := externalWarmReset
        if p.enableBootStraps then
          debug.io.resetVector.get := io.resetVector.get
          debug.io.resethaltreq.get := io.resethaltreq.get
        debug.io.debug :<>= dm.io.hart
        debug.io.core.empty := !mValid
        debug.io.core.fetchIdle := fetch.io.idle
        debug.io.core.architecturalPc := architecturalPc
        debug.io.core.userMode := csr.io.userMode
        debug.io.core.completed := complete & !debugBreakpoint & !m.injected
        debug.io.core.breakpoint := debugBreakpoint | triggerDebug
        debug.io.core.breakpointPc := triggerDebug.?(x.pc, m.instruction.pc)
        debugStop := debug.io.core.stop
        debugResume := debug.io.core.resume
        debugResumePc := debug.io.core.resumePc
        debugResumeUser := debug.io.core.resumeUser
        debugStep := debug.io.core.singleStep
        debugFreeze := debug.io.core.freezeCounters
        debugAccess := debug.io.debug.status.halted | debugInjectionActive
        debugBreakMachine := debug.io.core.ebreakMachine
        debugBreakUser := debug.io.core.ebreakUser
        debugInjectionActive := debug.io.core.injectionActive
        debugEntry := debug.io.core.entry
        debugLocalRead := debug.io.core.localCsr.readData
        systemReset := debug.io.core.coreReset
        io.systemReset.get.reset := systemReset.asReset
        if p.enableCoreStatus then
          debugHaltedStatus.get := debug.io.debug.status.halted
          val sbaActive = if p.enableSba then sbaBus.get.request.valid | sbaBus.get.response.ready else false.B
          val dmiReqSynced = dm.io.dmi.request.valid | dm.io.dmi.response.valid | dm.io.dmi.response.ready
          debugWakeDebug.get := dm.io.hart.control.active | dm.io.hart.control.halt | debugStop | dmiReqSynced | sbaActive
        injectExecution(p, debug.io, io, x, xValid, xUser, xInjected, xSequence, xTruncated,
          xDecoded, xEncodingLegal, xA, xB, xFwdM1, xFwdM2, frontWord, frontLength, expanded, expansionLegal,
          nextXA, nextXB, expUsesRs1, expUsesRs2, m, mValid, mCsrAddress, mCsrOperation, mCsrWrite,
          complete, failed, actualWriteback, writeback, debugLocalSelected, debugStop, debugResume, coreReset)
        debugBackend(debug.io, csr.io, dataBus, registers, debugAccess, debugInjectionActive, debugDataOwner, debugMemoryActive, programData)
    })
    if p.enableCoreStatus then
      io.status.halted.get := debugHaltedStatus.get
      io.status.debugWake.get := localWake | nmiPending | externalWarmReset | debugWakeDebug.get
    connectSubunits(() => {
      val fRetireValid = if p.enableTrace then io.retire.get.valid else retireValid
      val fRetireWrites = if p.enableTrace then io.retire.get.writes else retireWrites
      val fRetireRd = if p.enableTrace then io.retire.get.rd else retireRd
      val fRetireTrap = if p.enableTrace then io.retire.get.trap else trap
      val fRetireNextPc = if p.enableTrace then io.retire.get.nextPc else retireNextPc
      val fInterruptValid = if p.enableTrace then io.interrupt.get.valid else interruptValid
      DitDahE2Formal.safety(p.enableFormalLayers) {
        val alignMask = if p.enableC then 1.U(32) else 3.U(32)
        DitDahE2Formal.assertActive(!(fRetireValid & fRetireWrites) | (fRetireRd =/= 0.U(5)), "core_retire_x0_never_written")
        DitDahE2Formal.assertActive(!(fRetireValid & fRetireTrap) | !fRetireWrites, "core_trap_never_writes_rd")
        DitDahE2Formal.assertActive(!io.status.sleeping | !fRetireValid, "core_sleep_no_retire")
        DitDahE2Formal.assertActive(
          !(fRetireValid & !fRetireTrap) | ((fRetireNextPc.asBits & alignMask.asBits).asUInt === 0.U(32)),
          "core_retire_nextpc_aligned"
        )
        // Core instruction and data bus request stability and protocol discipline.
        val instReqPayload = io.instruction.request.bits.address.asBits ##
          io.instruction.request.bits.machine.asBits ##
          io.instruction.request.bits.write.asBits ##
          io.instruction.request.bits.data.asBits ##
          io.instruction.request.bits.mask.asBits ##
          io.instruction.request.bits.size.asBits ##
          io.instruction.request.bits.operation.asBits
        val dataReqPayload = io.data.request.bits.address.asBits ##
          io.data.request.bits.machine.asBits ##
          io.data.request.bits.write.asBits ##
          io.data.request.bits.data.asBits ##
          io.data.request.bits.mask.asBits ##
          io.data.request.bits.size.asBits ##
          io.data.request.bits.operation.asBits
        DitDahE2Formal.assertDecoupledStable(
          io.instruction.request.valid, io.instruction.request.ready, instReqPayload, 76, "core_inst_req_stable"
        )
        DitDahE2Formal.assertDecoupledStable(
          io.data.request.valid, io.data.request.ready, dataReqPayload, 76, "core_data_req_stable"
        )
        DitDahE2Formal.assertActive(
          !io.instruction.request.valid | (!io.instruction.request.bits.write &
            (io.instruction.request.bits.size === 2.U(2)) &
            (io.instruction.request.bits.operation === 0.U(4)) &
            (io.instruction.request.bits.address.asBits.bits(1, 0) === 0.B(2))),
          "core_inst_req_protocol"
        )
        // IRQ tail-chaining privilege and redirect invariants.
        DitDahE2Formal.assertActive(!(sleeping & mValid), "core_sleep_no_m_valid")
        DitDahE2Formal.assertActive(!(sleeping & tailPrefetchValid), "core_sleep_no_tail_prefetch")
        DitDahE2Formal.assertActive(
          !tailHit | (tailPrefetchValid & stdInterrupt & (interruptKind === tailPrefetchKind)),
          "core_tail_hit_requires_prefetch_irq"
        )
        DitDahE2Formal.assertActive(!(tailHit & tailMiss), "core_tail_hit_miss_exclusive")
        DitDahE2Formal.assertActive(!tailHit | fetch.io.machine, "core_tail_hit_machine_priv")
        DitDahE2Formal.assertActive(!tailHit | !redirect, "core_tail_hit_no_redirect_flush")
        DitDahE2Formal.assertActive(!tailMiss | (redirect & fetch.io.redirectRequest), "core_tail_miss_redirects")
        val prevTailChain = RegInit(false.B)
        val prevTailHitFetch = RegInit(false.B)
        prevTailChain := tailChain
        prevTailHitFetch := tailHit & fetch.io.output.valid & fetch.io.output.ready
        DitDahE2Formal.assertActive(!prevTailChain | tailPrefetchValid, "core_tail_chain_sets_prefetch")
        DitDahE2Formal.assertActive(!prevTailHitFetch | (xValid & !xUser), "core_tail_hit_x_machine_mode")
        if p.enableFpu then
          DitDahE2Formal.assertActive(
            !csr.io.fpFlagsCommit.get | (fRetireValid & !fRetireTrap),
            "core_fflags_only_on_non_trap_retire"
          )
          DitDahE2Formal.assertActive(
            !csr.io.fpStateDirty.get | (fRetireValid & !fRetireTrap),
            "core_fs_dirty_only_on_non_trap_retire"
          )
        // Fetch fault composition from Fetch.faultAddress through X/M into CSR mepc/mtval.
        val mFaultSecondHalf = RegInit(false.B)
        when(advance) { mFaultSecondHalf := xFaultSecondHalf }
        val fFetchFaultRetire = fRetireValid & fRetireTrap & (finalCause === 1.U(32))
        val fExpectedFetchTval = mFaultSecondHalf.?(
          (m.instruction.pc + 2.U(32)).asBits.bits(31, 0).asUInt,
          m.instruction.pc
        )
        val prevFetchFault = RegInit(false.B)
        val prevFetchFaultPc = RegInit(0.U(32))
        val prevFetchFaultTval = RegInit(0.U(32))
        prevFetchFault := fFetchFaultRetire
        when(fFetchFaultRetire) {
          prevFetchFaultPc := m.instruction.pc
          prevFetchFaultTval := fExpectedFetchTval
        }
        val fSameCycleCsrOk = if p.enableTrace then
          (csr.io.epcTrace.get.after === m.instruction.pc) &
            (csr.io.valueTrace.get.after === fExpectedFetchTval) &
            (io.retire.get.tval === fExpectedFetchTval)
        else
          (csr.io.trapPc === m.instruction.pc) & (csr.io.tval === fExpectedFetchTval)
        val fNextCycleCsrOk = if p.enableTrace then
          (csr.io.returnPc === prevFetchFaultPc) &
            (csr.io.epcTrace.get.before === prevFetchFaultPc) &
            (csr.io.valueTrace.get.before === prevFetchFaultTval)
        else
          csr.io.returnPc === prevFetchFaultPc
        DitDahE2Formal.assertActive(
          !(xValid & x.fault) |
            ((x.faultAddress === xFaultSecondHalf.?((x.pc + 2.U(32)).asBits.bits(31, 0).asUInt, x.pc)) &
              (!xFaultSecondHalf | (x.pc.asBits.bit(1) & (x.length === 4.U(3))))),
          "core_x_fetch_fault_invariant"
        )
        DitDahE2Formal.assertActive(
          !(mValid & m.trap & (m.cause === 1.U(4))) |
            (m.instruction.fault &
              (m.instruction.faultAddress === fExpectedFetchTval) &
              (m.tval === fExpectedFetchTval)),
          "core_m_fetch_fault_invariant"
        )
        DitDahE2Formal.assertActive(
          (!fFetchFaultRetire |
            (m.instruction.fault &
              (m.instruction.faultAddress === fExpectedFetchTval) &
              (finalTval === fExpectedFetchTval) &
              fSameCycleCsrOk)) &
            (!prevFetchFault | fNextCycleCsrOk),
          "core_fetch_fault_epc_tval_compose"
        )
        DitDahE2Formal.assertActive(
          !fetch.io.output.bits.fault | !fetch.io.predict,
          "core_btb_no_predict_on_fault"
        )
        if p.protectedMode && p.iCacheBytes > 0 then
          val icacheActive = RegInit(false.B)
          val icacheReqAddr = RegInit(0.U(32))
          val icacheReqMachine = RegInit(true.B)
          val icacheReqLineAllowed = RegInit(true.B)
          val icacheBeatCount = RegInit(0.U(3))
          val icacheAccept = instExtBus.request.valid & instExtBus.request.ready
          val icacheComplete = instExtBus.response.valid & instExtBus.response.ready
          val extInstReqFire = io.instruction.request.valid & io.instruction.request.ready
          when(icacheComplete) {
            icacheActive := false.B
            icacheBeatCount := 0.U(3)
          }
          when(icacheAccept) {
            icacheActive := true.B
            icacheReqAddr := instExtBus.request.bits.address
            icacheReqMachine := instExtBus.request.bits.machine
            icacheReqLineAllowed := icacheLineAllowed.get
            icacheBeatCount := 0.U(3)
          }
          when(!icacheAccept & extInstReqFire) {
            icacheBeatCount := (icacheBeatCount + 1.U(3)).asBits.bits(2, 0).asUInt
          }
          val instReqWordAddr = (icacheReqAddr.asBits.bits(31, 2) ## 0.B(2)).asUInt
          val sameCacheLine = io.instruction.request.bits.address.asBits.bits(31, 4) === icacheReqAddr.asBits.bits(31, 4)
          val partialLineSafe = icacheReqLineAllowed |
            ((io.instruction.request.bits.address === instReqWordAddr) & (icacheBeatCount === 0.U(3)))
          DitDahE2Formal.assertActive(
            (!instBus.request.valid |
              (csr.io.instructionProtection.allowed & (icacheLineAllowed.get === csr.io.instructionLineAllowed.get))) &
              (!io.instruction.request.valid |
                (icacheActive &
                  (io.instruction.request.bits.machine === icacheReqMachine) &
                  sameCacheLine &
                  partialLineSafe)),
            "core_icache_pmp_boundary_no_cross_fill"
          )
          DitDahE2Formal.assertActive(
            !io.instruction.request.valid | sameCacheLine,
            "core_icache_pmp_same_line"
          )
          DitDahE2Formal.assertActive(
            !io.instruction.request.valid | partialLineSafe,
            "core_icache_pmp_partial_single_word"
          )
      }
      DitDahE2Formal.cover(p.enableFormalLayers) {
        DitDahE2Formal.coverActive(fRetireValid, "core_retire_valid")
        DitDahE2Formal.coverActive(fRetireValid & fRetireTrap, "core_retire_trap")
        DitDahE2Formal.coverActive(fInterruptValid, "core_interrupt_taken")
        DitDahE2Formal.coverActive(tailChain, "core_tail_chain")
        DitDahE2Formal.coverActive(tailHit, "core_tail_hit")
        DitDahE2Formal.coverActive(tailMiss, "core_tail_miss")
        DitDahE2Formal.coverActive(io.instruction.request.valid & io.instruction.request.ready, "core_inst_req_fire")
        DitDahE2Formal.coverActive(io.data.request.valid & io.data.request.ready, "core_data_req_fire")
        if p.enableFpu then DitDahE2Formal.coverActive(csr.io.fpFlagsCommit.get, "core_fp_flags_commit")
        if p.enableC then
          val covFetchFaultRetire = fRetireValid & fRetireTrap & (finalCause === 1.U(32))
          val covSecondHalf = covFetchFaultRetire &
            (finalTval === (m.instruction.pc + 2.U(32)).asBits.bits(31, 0).asUInt)
          DitDahE2Formal.coverActive(covSecondHalf, "core_fetch_fault_second_half_retire")
          DitDahE2Formal.coverActive(
            covSecondHalf & (m.instruction.pc === 0xfffffffeL.U(32)) & (finalTval === 0.U(32)),
            "core_fetch_fault_wraparound_retire"
          )
        if p.branchPrediction then
          DitDahE2Formal.coverActive(fetch.io.output.valid & fetch.io.predict, "core_btb_predict_hit")
          DitDahE2Formal.coverActive(
            fetch.io.output.valid & fetch.io.output.bits.fault & !fetch.io.predict,
            "core_btb_suppress_on_fault"
          )
        if p.protectedMode && p.iCacheBytes > 0 then
          val covIcacheReqAddr = RegInit(0.U(32))
          val covIcacheLineAllowed = RegInit(true.B)
          when(instExtBus.request.valid & instExtBus.request.ready) {
            covIcacheReqAddr := instExtBus.request.bits.address
            covIcacheLineAllowed := icacheLineAllowed.get
          }
          DitDahE2Formal.coverActive(
            io.instruction.request.valid & !covIcacheLineAllowed,
            "core_icache_pmp_partial_single_word_bypass"
          )
          DitDahE2Formal.coverActive(
            io.instruction.request.valid & covIcacheLineAllowed &
              (covIcacheReqAddr === 0x00000ffcL.U(32)) &
              (io.instruction.request.bits.address === 0x00000ff0L.U(32)),
            "core_icache_pmp_page_boundary_0ffc_fill"
          )
          DitDahE2Formal.coverActive(
            fetch.io.memory.request.valid & fetch.io.memory.request.ready &
              (fetch.io.memory.request.bits.address === 0x00001000L.U(32)) &
              !csr.io.instructionProtection.allowed & !instBus.request.valid,
            "core_icache_pmp_page_boundary_1000_denied"
          )
          DitDahE2Formal.coverActive(
            fetch.io.memory.request.valid & fetch.io.memory.request.ready &
              (fetch.io.memory.request.bits.address === 0x00000000L.U(32)) &
              !csr.io.instructionProtection.allowed & !instBus.request.valid,
            "core_icache_pmp_wraparound_00000000_denied"
          )
      }
    })
