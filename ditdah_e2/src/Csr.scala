// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class CsrIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val address = Flipped(UInt(12))
  val operand = Flipped(UInt(32))
  val operation = Flipped(UInt(2))
  val writeRequested = Flipped(Bool())
  val commit = Flipped(Bool())
  val trap = Flipped(Bool())
  val trapPc = Flipped(UInt(32))
  val cause = Flipped(UInt(32))
  val tval = Flipped(UInt(32))
  val mret = Flipped(Bool())
  val retire = Flipped(Bool())
  val debugAccess = Flipped(Bool())
  val debugHalted = Flipped(Bool())
  val debugRestore = Flipped(Bool())
  val debugUser = Flipped(Bool())
  val interrupts = Flipped(new InterruptLevels)
  val timeValue = Flipped(UInt(64))
  val resetVector = Option.when(p.enableBootStraps)(Flipped(UInt(32)))
  val hartId = Option.when(p.enableBootStraps)(Flipped(UInt(32)))
  val mimpid = Option.when(p.enableBootStraps)(Flipped(UInt(32)))
  val readData = Aligned(UInt(32))
  val writeMask = Aligned(UInt(32))
  val writtenData = Aligned(UInt(32))
  val misa = Aligned(UInt(32))
  val statusTrace = Option.when(p.enableTrace)(Aligned(new CsrState))
  val epcTrace = Option.when(p.enableTrace)(Aligned(new CsrState))
  val causeTrace = Option.when(p.enableTrace)(Aligned(new CsrState))
  val valueTrace = Option.when(p.enableTrace)(Aligned(new CsrState))
  val cycleTrace = Option.when(p.enableTrace)(Aligned(new CsrState(64)))
  val instretTrace = Option.when(p.enableTrace)(Aligned(new CsrState(64)))
  val illegal = Aligned(Bool())
  val trapTarget = Aligned(UInt(32))
  val returnPc = Aligned(UInt(32))
  val tailChainTarget = Aligned(UInt(32))
  val tailChainEnabled = Aligned(Bool())
  val mppUser = Aligned(Bool())
  val interruptPending = Aligned(UInt(12))
  val interruptsEnabled = Aligned(Bool())
  val userMode = Aligned(Bool())
  val dataMachine = Aligned(Bool())
  val wfiIllegal = Aligned(Bool())
  val protectionSelected = Aligned(Bool())
  val instructionProtection = Aligned(new PmpAccess)
  val instructionLineAllowed = Option.when(p.protectedMode && p.iCacheBytes > 0)(Aligned(Bool()))
  val dataProtection = Aligned(new PmpAccess)
  val trigger = Option.when(p.triggerCount == 2)(Aligned(new TriggerCorePort))
  val fpFlagsCommit = Option.when(p.enableFpu)(Flipped(Bool()))
  val fpFlagsValue = Option.when(p.enableFpu)(Flipped(UInt(5)))
  val fpStateDirty = Option.when(p.enableFpu)(Flipped(Bool()))
  val fpFrm = Option.when(p.enableFpu)(Aligned(UInt(3)))
  val fpEnabled = Option.when(p.enableFpu)(Aligned(Bool()))

@generator
object Csr extends Generator[Parameters, UnitLayers, CsrIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2Csr"
  def architecture(p: Parameters) =
    val io = summon[Interface[CsrIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)
    val mie = RegInit(false.B)
    val mpie = RegInit(false.B)
    val userMode = RegInit(false.B)
    val mppUser = RegInit(false.B)
    val mprv = RegInit(false.B)
    val tw = RegInit(false.B)
    val counterEnable = RegInit(0.U(3))
    io.userMode := (if p.protectedMode then userMode else false.B)
    io.dataMachine := (if p.protectedMode then (!userMode | io.debugAccess) & !(mprv & mppUser) else true.B)
    io.wfiIllegal := (if p.protectedMode then userMode & tw else false.B)
    val triggerSelected = Wire(Bool())
    val triggerRead = Wire(UInt(32))
    val triggerWriteMask = Wire(UInt(32))
    val triggerWrittenData = Wire(UInt(32))
    triggerSelected := false.B
    triggerRead := 0.U(32)
    triggerWriteMask := 0.U(32)
    triggerWrittenData := 0.U(32)
    if p.triggerCount == 2 then
      val trigger = DitDahE2Trigger.instantiate(p)
      trigger.io.clock := io.clock
      trigger.io.reset := io.reset
      trigger.io.address := io.address
      trigger.io.operand := io.operand
      trigger.io.operation := io.operation
      trigger.io.writeRequested := io.writeRequested
      trigger.io.commit := io.commit
      trigger.io.debugAccess := io.debugAccess
      io.trigger.get :<>= trigger.io.core
      triggerSelected := trigger.io.implemented
      triggerRead := trigger.io.readData
      triggerWriteMask := trigger.io.writeMask
      triggerWrittenData := trigger.io.writtenData
    val protectionRead = Wire(UInt(32))
    val protectionWrite = Wire(Bool())
    val protectionWriteData = Wire(UInt(32))
    val protectionMask = Wire(UInt(32))
    val protectionAfter = Wire(UInt(32))
    protectionMask := 0.U(32)
    protectionAfter := 0.U(32)
    protectionRead := 0.U(32)
    io.protectionSelected := false.B
    if p.protectedMode then
      val pmp = Pmp.instantiate(p)
      pmp.io.clock := io.clock
      pmp.io.reset := io.reset
      pmp.io.address := io.address
      pmp.io.commitWrite := protectionWrite
      pmp.io.writeData := protectionWriteData
      io.instructionProtection :<>= pmp.io.instruction
      if p.iCacheBytes > 0 then io.instructionLineAllowed.get := pmp.io.instructionLineAllowed.get
      io.dataProtection :<>= pmp.io.data
      io.protectionSelected := pmp.io.implemented
      protectionRead := pmp.io.readData
      protectionMask := pmp.io.writeMask
      protectionAfter := pmp.io.writtenData
    else
      io.instructionProtection.allowed := true.B
      io.dataProtection.allowed := true.B
    val interruptEnables = RegInit(0.U(12))
    val inhibit = RegInit(0.U(3))
    val counters = Counters.instantiate(p)
    counters.io.clock := io.clock
    counters.io.reset := io.reset
    counters.io.retire := io.retire
    counters.io.inhibit := (inhibit.asBits | io.debugHalted.?(5.B(3), 0.B(3))).asUInt
    counters.io.high := io.address.asBits.bit(7)
    val mtvecReset = if p.enableBootStraps then (io.resetVector.get.asBits.bits(31, 2) ## 0.B(2)).asUInt
                     else BigInt(p.resetVector & 0xfffffffcL).U(32)
    val mtvec = if p.enableBootStraps then Reg(UInt(32)) else RegInit(BigInt(p.resetVector & 0xfffffffcL).U(32))
    val mscratch = RegInit(0.U(32))
    val mepc = RegInit(0.U(32))
    val mcause = RegInit(0.U(32))
    val mtval = RegInit(0.U(32))
    val fpFs = Option.when(p.enableFpu)(RegInit(0.U(2)))
    val fpFlags = Option.when(p.enableFpu)(RegInit(0.U(5)))
    val fpFrmReg = Option.when(p.enableFpu)(RegInit(0.U(3)))
    val fpFsNext = Option.when(p.enableFpu)(Wire(UInt(2)))
    val fpFlagsNext = Option.when(p.enableFpu)(Wire(UInt(5)))
    val fpFrmNext = Option.when(p.enableFpu)(Wire(UInt(3)))
    if p.enableFpu then
      fpFsNext.get := fpFs.get
      fpFlagsNext.get := fpFlags.get
      fpFrmNext.get := fpFrmReg.get
      io.fpFrm.get := fpFrmReg.get
      io.fpEnabled.get := fpFs.get =/= 0.U(2)
    val mieNext = Wire(Bool())
    mieNext := mie
    val mpieNext = Wire(Bool())
    mpieNext := mpie
    val userModeNext = Wire(Bool())
    userModeNext := userMode
    val mppUserNext = Wire(Bool())
    mppUserNext := mppUser
    val mprvNext = Wire(Bool())
    mprvNext := mprv
    val twNext = Wire(Bool())
    twNext := tw
    val counterEnableNext = Wire(UInt(3))
    counterEnableNext := counterEnable
    val interruptEnablesNext = Wire(UInt(12))
    interruptEnablesNext := interruptEnables
    val inhibitNext = Wire(UInt(3))
    inhibitNext := inhibit
    val mtvecNext = Wire(UInt(32))
    mtvecNext := mtvec
    val mscratchNext = Wire(UInt(32))
    mscratchNext := mscratch
    val mepcNext = Wire(UInt(32))
    mepcNext := mepc
    val mcauseNext = Wire(UInt(32))
    mcauseNext := mcause
    val mtvalNext = Wire(UInt(32))
    mtvalNext := mtval
    val status = if p.enableFpu then
      val sdBit = (fpFs.get === 3.U(2)).asBits
      if p.protectedMode then
        (sdBit ## 0.B(9) ## tw.asBits ## 0.B(3) ## mprv.asBits ## 0.B(2) ## fpFs.get.asBits ##
          mppUser.?(0.B(2), 3.B(2)) ## 0.B(3) ## mpie.asBits ## 0.B(3) ## mie.asBits ## 0.B(3)).asUInt
      else
        (sdBit ## 0.B(16) ## fpFs.get.asBits ## 3.B(2) ## 0.B(3) ## mpie.asBits ## 0.B(3) ## mie.asBits ## 0.B(3)).asUInt
    else if p.protectedMode then
      (0.B(10) ## tw.asBits ## 0.B(3) ## mprv.asBits ## 0.B(4) ##
        mppUser.?(0.B(2), 3.B(2)) ## 0.B(3) ## mpie.asBits ## 0.B(3) ## mie.asBits ## 0.B(3)).asUInt
    else (0.B(19) ## 3.B(2) ## 0.B(3) ## mpie.asBits ## 0.B(3) ## mie.asBits ## 0.B(3)).asUInt
    val addrHi = io.address.asBits.bits(11, 8)
    val addrLo = io.address.asBits.bits(7, 0)
    val is3xx = addrHi === 0x3.B(4)
    val isBxx = addrHi === 0xb.B(4)
    val isCxx = addrHi === 0xc.B(4)
    val isFxx = addrHi === 0xf.B(4)
    val sel300 = is3xx & (addrLo === 0x00.B(8))
    val sel301 = is3xx & (addrLo === 0x01.B(8))
    val sel304 = is3xx & (addrLo === 0x04.B(8))
    val sel305 = is3xx & (addrLo === 0x05.B(8))
    val sel310 = is3xx & (addrLo === 0x10.B(8))
    val sel320 = is3xx & (addrLo === 0x20.B(8))
    val sel340 = is3xx & (addrLo === 0x40.B(8))
    val sel341 = is3xx & (addrLo === 0x41.B(8))
    val sel342 = is3xx & (addrLo === 0x42.B(8))
    val sel343 = is3xx & (addrLo === 0x43.B(8))
    val sel344 = is3xx & (addrLo === 0x44.B(8))
    val selMenv = if p.protectedMode then (io.address === 0x30a.U(12)) | (io.address === 0x31a.U(12)) else false.B
    val counterAccess = if p.protectedMode then is3xx & (addrLo === 0x06.B(8)) else false.B
    val sel323_33f = is3xx & (addrLo.bits(7, 5) === 1.B(3)) & (addrLo.bits(4, 0).asUInt >= 3.U(5))
    val selBValid = isBxx & (addrLo.bits(6, 5) === 0.B(2)) & (addrLo.bits(4, 0) =/= 1.B(5))
    val selCValid = isCxx & (addrLo.bits(6, 2) === 0.B(5)) & (addrLo.bits(1, 0) =/= 3.B(2))
    val selFValid = isFxx & (addrLo.bits(7, 3) === 2.B(5)) &
      (addrLo.bits(2, 0).asUInt >= 1.U(3)) & (addrLo.bits(2, 0).asUInt <= 5.U(3))
    val selMimpid = if p.enableBootStraps then isFxx & (addrLo === 0x13.B(8)) else false.B
    val selMhartid = if p.enableBootStraps then isFxx & (addrLo === 0x14.B(8)) else false.B
    val selFflags = if p.enableFpu then io.address === 0x001.U(12) else false.B
    val selFrm = if p.enableFpu then io.address === 0x002.U(12) else false.B
    val selFcsr = if p.enableFpu then io.address === 0x003.U(12) else false.B
    val fpCsrSelected = selFflags | selFrm | selFcsr
    val implemented = sel300 | sel301 | sel304 | sel305 | sel310 | sel320 |
      sel340 | sel341 | sel342 | sel343 | sel344 | selMenv | sel323_33f |
      selBValid | selCValid | selFValid | io.protectionSelected | counterAccess | triggerSelected | fpCsrSelected
    val selCycleLo = (isBxx | isCxx) & (addrLo === 0x00.B(8))
    val selCycleHi = (isBxx | isCxx) & (addrLo === 0x80.B(8))
    val selInstretLo = (isBxx | isCxx) & (addrLo === 0x02.B(8))
    val selInstretHi = (isBxx | isCxx) & (addrLo === 0x82.B(8))
    val selTimeLo = isCxx & (addrLo === 0x01.B(8))
    val selTimeHi = isCxx & (addrLo === 0x81.B(8))
    val pending = (io.interrupts.external.asBits ## 0.B(3) ## io.interrupts.timer.asBits ##
      0.B(3) ## io.interrupts.software.asBits ## 0.B(3)).asUInt
    io.interruptPending := (pending.asBits & interruptEnables.asBits).asUInt
    io.interruptsEnabled := mie | io.userMode
    val readOnly = io.address.asBits.bits(11, 10) === 3.B(2)
    val userCounterDenied = Wire(Bool())
    userCounterDenied := false.B
    if p.protectedMode then
      for index <- 0 until 3 do
        when((io.address === (0xc00 + index).U(12)) | (io.address === (0xc80 + index).U(12))) {
          userCounterDenied := !counterEnable.asBits.bit(index)
        }
    val fpCsrDisabled = if p.enableFpu then fpCsrSelected & !io.fpEnabled.get & !io.debugAccess else false.B
    io.illegal := !implemented | fpCsrDisabled | (io.writeRequested & readOnly) |
      (io.userMode & !io.debugAccess & ((io.address.asBits.bits(9, 8) =/= 0.B(2)) | userCounterDenied))
    val misa = 0x40000100L | (if p.enableA then 1L else 0L) | (if p.enableM then 0x1000L else 0L) | (if p.enableC then 4L else 0L) |
      (if p.enableFpu then 0x20L else 0L) |
      (if p.enableZba && p.enableZbb && p.enableZbs then 2L else 0L) |
      (if p.protectedMode then 0x100000L else 0L)
    io.misa := misa.U(32)
    def gatedCsr(cond: Referable[Bool], v: Referable[UInt]): Referable[Bits] = cond.?(v, 0.U(32)).asBits
    io.readData := Seq(
      gatedCsr(sel300, status),
      gatedCsr(sel301, misa.U(32)),
      gatedCsr(sel304, interruptEnables),
      gatedCsr(sel305, mtvec),
      gatedCsr(sel340, mscratch),
      gatedCsr(sel341, mepc),
      gatedCsr(sel342, mcause),
      gatedCsr(sel343, mtval),
      gatedCsr(sel344, pending),
      gatedCsr(sel320, inhibit),
      gatedCsr(counterAccess, counterEnable),
      gatedCsr(triggerSelected, triggerRead),
      gatedCsr(io.protectionSelected, protectionRead),
      gatedCsr(selCycleLo, counters.io.cycleCount.asBits.bits(31, 0).asUInt),
      gatedCsr(selCycleHi, counters.io.cycleCount.asBits.bits(63, 32).asUInt),
      gatedCsr(selInstretLo, counters.io.instretCount.asBits.bits(31, 0).asUInt),
      gatedCsr(selInstretHi, counters.io.instretCount.asBits.bits(63, 32).asUInt),
      gatedCsr(selTimeLo, io.timeValue.asBits.bits(31, 0).asUInt),
      gatedCsr(selTimeHi, io.timeValue.asBits.bits(63, 32).asUInt),
      gatedCsr(selMimpid, if p.enableBootStraps then io.mimpid.get else 0.U(32)),
      gatedCsr(selMhartid, if p.enableBootStraps then io.hartId.get else 0.U(32)),
      gatedCsr(selFflags, if p.enableFpu then (0.B(27) ## fpFlags.get.asBits).asUInt else 0.U(32)),
      gatedCsr(selFrm, if p.enableFpu then (0.B(29) ## fpFrmReg.get.asBits).asUInt else 0.U(32)),
      gatedCsr(selFcsr, if p.enableFpu then (0.B(24) ## fpFrmReg.get.asBits ## fpFlags.get.asBits).asUInt else 0.U(32))
    ).reduce(_ | _).asUInt
    val vectorBase = (mtvec.asBits.bits(31, 2) ## 0.B(2)).asUInt
    // Pre-compute constant-offset vectored IRQ targets from registered mtvec to keep IRQ inputs off the adder.
    val vecSw = (vectorBase + 12.U(32)).asBits.bits(31, 0).asUInt
    val vecTimer = (vectorBase + 28.U(32)).asBits.bits(31, 0).asUInt
    val vecExt = (vectorBase + 44.U(32)).asBits.bits(31, 0).asUInt
    val vecSelected = io.cause.asBits.bit(3).?(vecExt, io.cause.asBits.bit(2).?(vecTimer, vecSw))
    io.trapTarget := (mtvec.asBits.bit(0) & io.cause.asBits.bit(31)).?(vecSelected, vectorBase)
    val pendExt = io.interruptPending.asBits.bit(11)
    val pendSw = io.interruptPending.asBits.bit(3)
    val tailVec = pendExt.?(vecExt, pendSw.?(vecSw, vecTimer))
    io.tailChainTarget := mtvec.asBits.bit(0).?(tailVec, vectorBase)
    io.tailChainEnabled := mpie | (if p.protectedMode then mppUser else false.B)
    io.mppUser := (if p.protectedMode then mppUser else false.B)
    io.returnPc := mepc

    val writeData = Wire(UInt(32))
    writeData := io.operand
    when(io.operation === 2.U(2)) { writeData := (io.readData.asBits | io.operand.asBits).asUInt }
    when(io.operation === 3.U(2)) { writeData := (io.readData.asBits & ~io.operand.asBits).asUInt }
    counters.io.writeData := writeData
    val write = io.commit & io.writeRequested & !io.illegal & !io.trap & !io.mret
    protectionWrite := write
    protectionWriteData := writeData
    counters.io.writeCycle := write & isBxx & ((addrLo === 0x00.B(8)) | (addrLo === 0x80.B(8)))
    counters.io.writeInstret := write & isBxx & ((addrLo === 0x02.B(8)) | (addrLo === 0x82.B(8)))
    when(write) {
      when(sel300) {
        mieNext := writeData.asBits.bit(3)
        mpieNext := writeData.asBits.bit(7)
        if p.enableFpu then
          fpFsNext.get := writeData.asBits.bits(14, 13).asUInt
        if p.protectedMode then
          mppUserNext := writeData.asBits.bits(12, 11) === 0.B(2)
          mprvNext := writeData.asBits.bit(17)
          twNext := writeData.asBits.bit(21)
      }
      if p.enableFpu then
        when(selFflags) {
          fpFlagsNext.get := writeData.asBits.bits(4, 0).asUInt
          fpFsNext.get := 3.U(2)
        }
        when(selFrm) {
          fpFrmNext.get := writeData.asBits.bits(2, 0).asUInt
          fpFsNext.get := 3.U(2)
        }
        when(selFcsr) {
          fpFlagsNext.get := writeData.asBits.bits(4, 0).asUInt
          fpFrmNext.get := writeData.asBits.bits(7, 5).asUInt
          fpFsNext.get := 3.U(2)
        }
      when(counterAccess) { counterEnableNext := writeData.asBits.bits(2, 0).asUInt }
      when(sel304) { interruptEnablesNext := (writeData.asBits.bits(11, 0) & 0x888.B(12)).asUInt }
      when(sel305) {
        mtvecNext := (writeData.asBits.bits(31, 2) ## 0.B(1) ## (writeData.asBits.bits(1, 0) === 1.B(2)).asBits).asUInt
      }
      when(sel320) { inhibitNext := (writeData.asBits.bits(2, 0) & 5.B(3)).asUInt }
      when(sel340) { mscratchNext := writeData }
    }
    val alignedWriteEpc = (if p.enableC then writeData.asBits.bits(31, 1) ## 0.B(1) else writeData.asBits.bits(31, 2) ## 0.B(2)).asUInt
    val alignedTrapPc = (if p.enableC then io.trapPc.asBits.bits(31, 1) ## 0.B(1) else io.trapPc.asBits.bits(31, 2) ## 0.B(2)).asUInt
    // Keep trap/CSR next-state muxes independent of the 32b trace writeMask fanout nets.
    mepcNext := io.trap.?(alignedTrapPc, (write & sel341).?(alignedWriteEpc, mepc))
    mcauseNext := io.trap.?(io.cause, (write & sel342).?(writeData, mcause))
    mtvalNext := io.trap.?(io.tval, (write & sel343).?(writeData, mtval))
    when(io.mret & !io.trap) {
      mieNext := mpie
      mpieNext := true.B
      if p.protectedMode then
        userModeNext := mppUser
        mppUserNext := true.B
        when(mppUser) { mprvNext := false.B }
    }
    if p.protectedMode then
      when(io.debugRestore) {
        userModeNext := io.debugUser
        when(io.debugUser) { mprvNext := false.B }
      }
    when(io.trap) {
      mieNext := false.B
      mpieNext := mie
      if p.protectedMode then
        mppUserNext := userMode
        userModeNext := false.B
    }

    mie := mieNext
    mpie := mpieNext
    userMode := userModeNext
    mppUser := mppUserNext
    mprv := mprvNext
    tw := twNext
    counterEnable := counterEnableNext
    interruptEnables := interruptEnablesNext
    inhibit := inhibitNext
    mtvec := (if p.enableBootStraps then io.reset.asBool.?(mtvecReset, mtvecNext) else mtvecNext)
    mscratch := mscratchNext
    mepc := mepcNext
    mcause := mcauseNext
    mtval := mtvalNext


    if p.enableFpu then
      when(io.fpFlagsCommit.get) {
        fpFlagsNext.get := (fpFlags.get.asBits | io.fpFlagsValue.get.asBits).asUInt
      }
      when(io.fpStateDirty.get) {
        fpFsNext.get := 3.U(2)
      }
      fpFs.get := fpFsNext.get
      fpFlags.get := fpFlagsNext.get
      fpFrmReg.get := fpFrmNext.get

    val nextStatus = if p.enableFpu then
      val sdNextBit = (fpFsNext.get === 3.U(2)).asBits
      if p.protectedMode then
        (sdNextBit ## 0.B(9) ## twNext.asBits ## 0.B(3) ## mprvNext.asBits ## 0.B(2) ## fpFsNext.get.asBits ##
          mppUserNext.?(0.B(2), 3.B(2)) ## 0.B(3) ## mpieNext.asBits ## 0.B(3) ## mieNext.asBits ## 0.B(3)).asUInt
      else
        (sdNextBit ## 0.B(16) ## fpFsNext.get.asBits ## 3.B(2) ## 0.B(3) ## mpieNext.asBits ## 0.B(3) ## mieNext.asBits ## 0.B(3)).asUInt
    else if p.protectedMode then
      (0.B(10) ## twNext.asBits ## 0.B(3) ## mprvNext.asBits ## 0.B(4) ##
        mppUserNext.?(0.B(2), 3.B(2)) ## 0.B(3) ## mpieNext.asBits ## 0.B(3) ## mieNext.asBits ## 0.B(3)).asUInt
    else (0.B(19) ## 3.B(2) ## 0.B(3) ## mpieNext.asBits ## 0.B(3) ## mieNext.asBits ## 0.B(3)).asUInt
    if p.enableTrace then
      io.statusTrace.get.before := status
      io.statusTrace.get.after := nextStatus
      io.statusTrace.get.writeMask := 0.U(32)
      io.epcTrace.get.before := mepc
      io.epcTrace.get.after := mepcNext
      io.epcTrace.get.writeMask := 0.U(32)
      io.causeTrace.get.before := mcause
      io.causeTrace.get.after := mcauseNext
      io.causeTrace.get.writeMask := 0.U(32)
      io.valueTrace.get.before := mtval
      io.valueTrace.get.after := mtvalNext
      io.valueTrace.get.writeMask := 0.U(32)
      io.cycleTrace.get.before := counters.io.cycleCount
      io.cycleTrace.get.after := counters.io.cycleCount
      io.cycleTrace.get.writeMask := 0.U(64)
      io.instretTrace.get.before := counters.io.instretCount
      io.instretTrace.get.after := counters.io.instretCount
      io.instretTrace.get.writeMask := 0.U(64)
    io.writeMask := 0.U(32)
    io.writtenData := io.readData
    val epcMask = (if p.enableC then 0xfffffffeL else 0xfffffffcL).U(32)
    val statusMask = ((if p.protectedMode then 0x221888L else 0x88L) | (if p.enableFpu then 0x80006000L else 0L)).U(32)
    when(write) {
      when(triggerSelected) {
        io.writeMask := triggerWriteMask
        io.writtenData := triggerWrittenData
      }
      when(sel300) {
        io.writeMask := statusMask
        io.writtenData := nextStatus
        if p.enableTrace then io.statusTrace.get.writeMask := statusMask
      }
      when(sel304) { io.writeMask := 0x888.U(32); io.writtenData := interruptEnablesNext }
      when(sel305) { io.writeMask := 0xfffffffdL.U(32); io.writtenData := mtvecNext }
      when(sel320) { io.writeMask := 5.U(32); io.writtenData := inhibitNext }
      when(counterAccess) { io.writeMask := 7.U(32); io.writtenData := counterEnableNext }
      when(sel340) { io.writeMask := 0xffffffffL.U(32); io.writtenData := mscratchNext }
      when(sel341) {
        io.writeMask := epcMask
        io.writtenData := mepcNext
        if p.enableTrace then io.epcTrace.get.writeMask := epcMask
      }
      when(sel342) {
        io.writeMask := 0xffffffffL.U(32)
        io.writtenData := mcauseNext
        if p.enableTrace then io.causeTrace.get.writeMask := 0xffffffffL.U(32)
      }
      when(sel343) {
        io.writeMask := 0xffffffffL.U(32)
        io.writtenData := mtvalNext
        if p.enableTrace then io.valueTrace.get.writeMask := 0xffffffffL.U(32)
      }
      when(io.protectionSelected) { io.writeMask := protectionMask; io.writtenData := protectionAfter }
      if p.enableFpu then
        when(selFflags) {
          io.writeMask := 0x1f.U(32)
          io.writtenData := (0.B(27) ## fpFlagsNext.get.asBits).asUInt
          if p.enableTrace then io.statusTrace.get.writeMask := 0x80006000L.U(32)
        }
        when(selFrm) {
          io.writeMask := 0x7.U(32)
          io.writtenData := (0.B(29) ## fpFrmNext.get.asBits).asUInt
          if p.enableTrace then io.statusTrace.get.writeMask := 0x80006000L.U(32)
        }
        when(selFcsr) {
          io.writeMask := 0xff.U(32)
          io.writtenData := (0.B(24) ## fpFrmNext.get.asBits ## fpFlagsNext.get.asBits).asUInt
          if p.enableTrace then io.statusTrace.get.writeMask := 0x80006000L.U(32)
        }
      when(counters.io.writeCycle | counters.io.writeInstret) {
        io.writeMask := 0xffffffffL.U(32)
        io.writtenData := writeData
      }
    }
    if p.enableTrace then
      if p.enableFpu then
        when(io.fpStateDirty.get) { io.statusTrace.get.writeMask := 0x80006000L.U(32) }
      val counterMask = counters.io.high.?(BigInt("ffffffff00000000", 16).U(64), 0xffffffffL.U(64))
      when(counters.io.writeCycle) {
        io.cycleTrace.get.writeMask := counterMask
        io.cycleTrace.get.after := counters.io.high.?(
          (writeData.asBits ## counters.io.cycleCount.asBits.bits(31, 0)).asUInt,
          (counters.io.cycleCount.asBits.bits(63, 32) ## writeData.asBits).asUInt)
      }
      when(counters.io.writeInstret) {
        io.instretTrace.get.writeMask := counterMask
        io.instretTrace.get.after := counters.io.high.?(
          (writeData.asBits ## counters.io.instretCount.asBits.bits(31, 0)).asUInt,
          (counters.io.instretCount.asBits.bits(63, 32) ## writeData.asBits).asUInt)
      }
      when(io.mret & !io.trap) {
        io.statusTrace.get.writeMask := (if p.protectedMode then
          (0x1888.B(32) | mppUser.?(0x20000.B(32), 0.B(32))).asUInt else 0x88.U(32))
      }
      if p.protectedMode then
        when(io.debugRestore & io.debugUser) { io.statusTrace.get.writeMask := 0x20000.U(32) }
      when(io.trap) {
        io.statusTrace.get.writeMask := (if p.protectedMode then 0x1888L else 0x88L).U(32)
        io.epcTrace.get.writeMask := epcMask
        io.causeTrace.get.writeMask := 0xffffffffL.U(32)
        io.valueTrace.get.writeMask := 0xffffffffL.U(32)
      }
