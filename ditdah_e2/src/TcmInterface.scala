// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class TcmInterfaceIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val sbaClock = Option.when(p.enableSba && p.enableAlwaysOnClock)(Flipped(Clock()))
  val coreReset = Option.when(p.enableWarmReset)(Flipped(Reset()))
  val dataReset = Option.when(p.enableWarmReset)(Flipped(Reset()))
  val instCore = Flipped(new MemoryPort)
  val dataCore = Flipped(new MemoryPort)
  val sbaCore = Option.when(p.enableSba)(Flipped(new MemoryPort))
  val instExt = Aligned(new MemoryPort)
  val dataExt = Aligned(new MemoryPort)
  val sbaExt = Option.when(p.enableSba)(Aligned(new MemoryPort))
  val itcm = Option.when(p.itcmSize > 0)(Aligned(new TcmPort))
  val dtcm = Option.when(p.dtcmSize > 0)(Aligned(new TcmPort))

@generator
object TcmInterface extends Generator[Parameters, UnitLayers, TcmInterfaceIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2TcmInterface"

  private def isPow2Aligned(base: Long, size: Long): Boolean =
    size > 0 && (size & (size - 1L)) == 0L && (base & (size - 1L)) == 0L

  private def hitRegion(addr: Referable[UInt], base: Long, size: Long)
      (using java.lang.foreign.Arena, org.llvm.mlir.scalalib.capi.ir.Context,
       org.llvm.mlir.scalalib.capi.ir.Block, InstanceContext): Referable[Bool] =
    if size <= 0L then false.B
    else if isPow2Aligned(base, size) then
      val shift = java.lang.Long.numberOfTrailingZeros(size)
      if shift >= 32 then true.B
      else addr.asBits.bits(31, shift) === (base >>> shift).B(32 - shift)
    else
      val wide = (0.B(1) ## addr.asBits).asUInt
      (wide >= BigInt(base).U(33)) & (wide < BigInt(base + size).U(33))

  def architecture(p: Parameters) =
    val io = summon[Interface[TcmInterfaceIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)

    // Master indices: 0 = instruction, 1 = data, optional 2 = SBA.
    val cores = if p.enableSba then Seq(io.instCore, io.dataCore, io.sbaCore.get)
                else Seq(io.instCore, io.dataCore)
    val exts = if p.enableSba then Seq(io.instExt, io.dataExt, io.sbaExt.get)
               else Seq(io.instExt, io.dataExt)
    val n = cores.size

    val slotClocks = Seq(
      io.clock,
      io.clock,
      io.sbaClock.getOrElse(io.clock)
    )
    val slotResets = Seq(
      io.coreReset.getOrElse(io.reset),
      io.dataReset.getOrElse(io.reset),
      io.reset
    )
    val active = Seq.tabulate(n) { i =>
      given ClockScope = ClockScope.posedge(slotClocks(i))
      given ResetScope = ResetScope.syncActiveHigh(slotResets(i))
      RegInit(false.B)
    }
    val dest = Seq.tabulate(n) { i =>
      given ClockScope = ClockScope.posedge(slotClocks(i))
      given ResetScope = ResetScope.syncActiveHigh(slotResets(i))
      RegInit(0.U(2))
    } // 0=ext, 1=itcm, 2=dtcm, 3=localFault
    val writeReq = Seq.tabulate(n) { i =>
      given ClockScope = ClockScope.posedge(slotClocks(i))
      given ResetScope = ResetScope.syncActiveHigh(slotResets(i))
      RegInit(false.B)
    }
    val heldValid = Seq.tabulate(n) { i =>
      given ClockScope = ClockScope.posedge(slotClocks(i))
      given ResetScope = ResetScope.syncActiveHigh(slotResets(i))
      RegInit(false.B)
    }
    val heldData = Seq.tabulate(n) { i =>
      given ClockScope = ClockScope.posedge(slotClocks(i))
      Reg(UInt(32))
    }
    val heldFault = Seq.tabulate(n) { i =>
      given ClockScope = ClockScope.posedge(slotClocks(i))
      given ResetScope = ResetScope.syncActiveHigh(slotResets(i))
      RegInit(false.B)
    }

    val itcmReadData = Wire(UInt(32))
    val itcmFault = Wire(Bool())
    val dtcmReadData = Wire(UInt(32))
    val dtcmFault = Wire(Bool())
    itcmReadData := io.itcm.map(_.readData).getOrElse(0.U(32))
    itcmFault := io.itcm.map(_.fault).getOrElse(false.B)
    dtcmReadData := io.dtcm.map(_.readData).getOrElse(0.U(32))
    dtcmFault := io.dtcm.map(_.fault).getOrElse(false.B)

    // Response path per master: external passthrough or 0-wait TCM response with backpressure skid hold.
    val complete = Seq.fill(n)(Wire(Bool()))
    val capacity = Seq.fill(n)(Wire(Bool()))
    for i <- 0 until n do
      val core = cores(i)
      val ext = exts(i)
      val isExt = dest(i) === 0.U(2)
      val isItcm = dest(i) === 1.U(2)
      val isDtcm = dest(i) === 2.U(2)
      val isFault = dest(i) === 3.U(2)
      val tcmFlt = isFault | isItcm.?(itcmFault, dtcmFault)
      val respValid = active(i) & isExt.?(ext.response.valid, true.B)
      // Flat one-hot AND-OR response mux keeps TCM readData -> core load-use delay minimal.
      val selItcmLive = isItcm & !heldValid(i) & !writeReq(i)
      val selDtcmLive = isDtcm & !heldValid(i) & !writeReq(i)
      val selHeld = !isExt & heldValid(i)
      val liveData = (selItcmLive.?(itcmReadData, 0.U(32)).asBits | selDtcmLive.?(dtcmReadData, 0.U(32)).asBits).asUInt
      val respData = (
        isExt.?(ext.response.bits.data, 0.U(32)).asBits |
        selItcmLive.?(itcmReadData, 0.U(32)).asBits |
        selDtcmLive.?(dtcmReadData, 0.U(32)).asBits |
        selHeld.?(heldData(i), 0.U(32)).asBits
      ).asUInt
      val respFault = isExt.?(ext.response.bits.fault, heldValid(i).?(heldFault(i), tcmFlt))

      core.response.valid := respValid
      core.response.bits.data := respData
      core.response.bits.fault := respFault
      ext.response.ready := active(i) & isExt & core.response.ready

      val done = respValid & core.response.ready
      complete(i) := done
      capacity(i) := !active(i) | done

      // Capture TCM output if downstream stalls response acceptance.
      when(active(i) & !isExt & !heldValid(i) & !core.response.ready) {
        heldValid(i) := true.B
        heldData(i) := liveData
        heldFault(i) := tcmFlt
      }
      when(done) {
        active(i) := false.B
        heldValid(i) := false.B
      }

    // Classify incoming requests per master.
    // Atomic operations (operation != 0) targeting private TCM ranges return a deterministic
    // local access fault rather than bypassing TCM onto the external bus.
    val inTcmVec = Seq.fill(n)(Wire(Bool()))
    val wantItcm = Seq.fill(n)(Wire(Bool()))
    val wantDtcm = Seq.fill(n)(Wire(Bool()))
    val wantFault = Seq.fill(n)(Wire(Bool()))
    val wantExt = Seq.fill(n)(Wire(Bool()))
    for i <- 0 until n do
      val core = cores(i)
      val ordinary = core.request.bits.operation === 0.U(4)
      val inI = if p.itcmSize > 0 then hitRegion(core.request.bits.address, p.itcmBase, p.itcmSize) else false.B
      val inD = if p.dtcmSize > 0 then hitRegion(core.request.bits.address, p.dtcmBase, p.dtcmSize) else false.B
      val inTcm = inI | inD
      inTcmVec(i) := inTcm
      val slotInReset = if p.enableWarmReset && i < 2 then slotResets(i).asBool else false.B
      val eligible = !slotInReset & capacity(i) & core.request.valid
      wantItcm(i) := eligible & ordinary & inI
      wantDtcm(i) := eligible & ordinary & inD
      wantFault(i) := eligible & !ordinary & inTcm
      wantExt(i) := eligible & !inTcm

    // Fair arbitration per TCM bank (including fair cross-access alternation with SBA):
    // ITCM natural owner = inst (0), cross-accesses = data (1) / sba (2).
    // DTCM natural owner = data (1), cross-accesses = inst (0) / sba (2).
    val itcmPreferCross = RegInit(true.B)
    val dtcmPreferCross = RegInit(false.B)
    val itcmCrossPreferSba = Option.when(p.enableSba)(RegInit(false.B))
    val dtcmCrossPreferSba = Option.when(p.enableSba)(RegInit(false.B))

    val grantItcm = Seq.fill(n)(Wire(Bool()))
    val grantDtcm = Seq.fill(n)(Wire(Bool()))
    for i <- 0 until n do
      grantItcm(i) := false.B
      grantDtcm(i) := false.B

    if p.itcmSize > 0 then
      val dataWants = wantItcm(1)
      val sbaWants = if p.enableSba then wantItcm(2) else false.B
      val instWants = wantItcm(0)
      val crossWants = dataWants | sbaWants
      val pickCross = crossWants & (!instWants | itcmPreferCross)
      val pickSba = if p.enableSba then sbaWants & (!dataWants | itcmCrossPreferSba.get) else false.B
      grantItcm(0) := instWants & !pickCross
      grantItcm(1) := pickCross & dataWants & !pickSba
      if p.enableSba then
        grantItcm(2) := pickCross & pickSba
        when(pickCross & dataWants & sbaWants) { itcmCrossPreferSba.get := !pickSba }

      val tcm = io.itcm.get
      val gData = grantItcm(1)
      val gSba = if p.enableSba then grantItcm(2) else false.B
      val selBits = Wire(new MemoryRequest)
      selBits :<= io.instCore.request.bits
      when(gData) { selBits :<= io.dataCore.request.bits }
      if p.enableSba then when(gSba) { selBits :<= io.sbaCore.get.request.bits }

      tcm.enable := grantItcm(0) | gData | gSba
      tcm.write := selBits.write
      tcm.address := (selBits.address.asBits.bits(31, 2) ## 0.B(2)).asUInt
      tcm.writeData := selBits.data
      tcm.writeMask := selBits.write.?(selBits.mask, 0.U(4))
      when(instWants & crossWants) { itcmPreferCross := !pickCross }

    if p.dtcmSize > 0 then
      val dataWants = wantDtcm(1)
      val instWants = wantDtcm(0)
      val sbaWants = if p.enableSba then wantDtcm(2) else false.B
      val crossWants = instWants | sbaWants
      val pickCross = crossWants & (!dataWants | dtcmPreferCross)
      val pickSba = if p.enableSba then sbaWants & (!instWants | dtcmCrossPreferSba.get) else false.B
      grantDtcm(1) := dataWants & !pickCross
      grantDtcm(0) := pickCross & instWants & !pickSba
      if p.enableSba then
        grantDtcm(2) := pickCross & pickSba
        when(pickCross & instWants & sbaWants) { dtcmCrossPreferSba.get := !pickSba }

      val tcm = io.dtcm.get
      val gInst = grantDtcm(0)
      val gSba = if p.enableSba then grantDtcm(2) else false.B
      val selBits = Wire(new MemoryRequest)
      selBits :<= io.dataCore.request.bits
      when(gInst) { selBits :<= io.instCore.request.bits }
      if p.enableSba then when(gSba) { selBits :<= io.sbaCore.get.request.bits }

      tcm.enable := grantDtcm(1) | gInst | gSba
      tcm.write := selBits.write
      tcm.address := (selBits.address.asBits.bits(31, 2) ## 0.B(2)).asUInt
      tcm.writeData := selBits.data
      tcm.writeMask := selBits.write.?(selBits.mask, 0.U(4))
      when(dataWants & crossWants) { dtcmPreferCross := !pickCross }

    // Drive external ports, master request.ready, and next-cycle active state.
    for i <- 0 until n do
      val core = cores(i)
      val ext = exts(i)
      ext.request.valid := wantExt(i)
      ext.request.bits :<= core.request.bits
      val extFire = wantExt(i) & ext.request.ready
      val faultFire = wantFault(i)
      core.request.ready := grantItcm(i) | grantDtcm(i) | faultFire | (wantExt(i) & ext.request.ready)
      when(grantItcm(i) | grantDtcm(i) | faultFire | extFire) {
        active(i) := true.B
        dest(i) := faultFire.?(3.U(2), grantItcm(i).?(1.U(2), grantDtcm(i).?(2.U(2), 0.U(2))))
        writeReq(i) := core.request.bits.write & !faultFire
        heldValid(i) := false.B
      }

    DitDahE2Formal.assume(p.enableFormalLayers) {
      for i <- 0 until n do
        val coreReqPayload = cores(i).request.bits.address.asBits ##
          cores(i).request.bits.machine.asBits ##
          cores(i).request.bits.write.asBits ##
          cores(i).request.bits.data.asBits ##
          cores(i).request.bits.mask.asBits ##
          cores(i).request.bits.size.asBits ##
          cores(i).request.bits.operation.asBits
        DitDahE2Formal.assumeDecoupledStable(
          cores(i).request.valid, cores(i).request.ready, coreReqPayload, 76, s"tcm_core_req_stable_$i"
        )
        DitDahE2Formal.assumeDecoupledStable(
          exts(i).response.valid, exts(i).response.ready,
          exts(i).response.bits.data.asBits ## exts(i).response.bits.fault.asBits,
          33, s"tcm_ext_resp_stable_$i"
        )
    }

    DitDahE2Formal.safety(p.enableFormalLayers) {
      // Cross-access arbitration mutual exclusion per TCM bank.
      if p.itcmSize > 0 then
        DitDahE2Formal.assertActive(!(grantItcm(0) & grantItcm(1)), "tcm_itcm_mutex_inst_data")
        if p.enableSba then
          DitDahE2Formal.assertActive(!(grantItcm(0) & grantItcm(2)), "tcm_itcm_mutex_inst_sba")
          DitDahE2Formal.assertActive(!(grantItcm(1) & grantItcm(2)), "tcm_itcm_mutex_data_sba")
        val tcm = io.itcm.get
        DitDahE2Formal.assertActive(!tcm.enable | (tcm.address.asBits.bits(1, 0) === 0.B(2)), "tcm_itcm_addr_aligned")
        DitDahE2Formal.assertActive(!(tcm.enable & !tcm.write) | (tcm.writeMask === 0.U(4)), "tcm_itcm_read_zero_mask")

      if p.dtcmSize > 0 then
        DitDahE2Formal.assertActive(!(grantDtcm(0) & grantDtcm(1)), "tcm_dtcm_mutex_inst_data")
        if p.enableSba then
          DitDahE2Formal.assertActive(!(grantDtcm(0) & grantDtcm(2)), "tcm_dtcm_mutex_inst_sba")
          DitDahE2Formal.assertActive(!(grantDtcm(1) & grantDtcm(2)), "tcm_dtcm_mutex_data_sba")
        val tcm = io.dtcm.get
        DitDahE2Formal.assertActive(!tcm.enable | (tcm.address.asBits.bits(1, 0) === 0.B(2)), "tcm_dtcm_addr_aligned")
        DitDahE2Formal.assertActive(!(tcm.enable & !tcm.write) | (tcm.writeMask === 0.U(4)), "tcm_dtcm_read_zero_mask")

      // Per-master destination mutual exclusion, atomic fault isolation, zero-wait TCM, and skid integrity.
      for i <- 0 until n do
        val core = cores(i)
        val ext = exts(i)
        val isExt = dest(i) === 0.U(2)
        DitDahE2Formal.assertActive(!(grantItcm(i) & grantDtcm(i)), s"tcm_dest_mutex_itcm_dtcm_$i")
        DitDahE2Formal.assertActive(!((grantItcm(i) | grantDtcm(i)) & wantExt(i)), s"tcm_dest_mutex_tcm_ext_$i")
        DitDahE2Formal.assertActive(!((grantItcm(i) | grantDtcm(i) | wantExt(i)) & wantFault(i)), s"tcm_dest_mutex_fault_$i")
        // Local TCM addresses (including atomics) never leak onto external buses.
        DitDahE2Formal.assertActive(!ext.request.valid | !inTcmVec(i), s"tcm_no_ext_leak_$i")
        val extReqPayload = ext.request.bits.address.asBits ##
          ext.request.bits.machine.asBits ##
          ext.request.bits.write.asBits ##
          ext.request.bits.data.asBits ##
          ext.request.bits.mask.asBits ##
          ext.request.bits.size.asBits ##
          ext.request.bits.operation.asBits
        DitDahE2Formal.assertDecoupledStable(
          ext.request.valid, ext.request.ready, extReqPayload, 76, s"tcm_ext_req_stable_$i"
        )
        DitDahE2Formal.assertDecoupledStable(
          core.response.valid, core.response.ready,
          core.response.bits.data.asBits ## core.response.bits.fault.asBits,
          33, s"tcm_core_resp_stable_$i"
        )
        DitDahE2Formal.assertAfterReset(!active(i) & !heldValid(i) & !core.response.valid, s"tcm_reset_idle_$i")
        // Skid buffer integrity.
        DitDahE2Formal.assertActive(
          !heldValid(i) | (active(i) & !isExt & core.response.valid &
            (core.response.bits.data === heldData(i)) & (core.response.bits.fault === heldFault(i))),
          s"tcm_skid_integrity_$i"
        )
        // Zero-wait TCM and local atomic fault response on the immediately following cycle.
        val prevLocalGrant = RegInit(false.B)
        val prevLocalFault = RegInit(false.B)
        prevLocalGrant := grantItcm(i) | grantDtcm(i) | wantFault(i)
        prevLocalFault := wantFault(i)
        DitDahE2Formal.assertActive(!prevLocalGrant | core.response.valid, s"tcm_zero_wait_resp_$i")
        DitDahE2Formal.assertActive(!prevLocalFault | (core.response.valid & core.response.bits.fault), s"tcm_atomic_local_fault_$i")

      // Fairness bounds: <= 1 cycle wait for 2-way contention, <= 3 cycles under full 3-way contention.
      if p.itcmSize > 0 then
        val crossWantI = wantItcm(1) | (if p.enableSba then wantItcm(2) else false.B)
        val crossGrantI = grantItcm(1) | (if p.enableSba then grantItcm(2) else false.B)
        val prevInstWaitI = RegInit(false.B)
        val prevCrossWaitI = RegInit(false.B)
        prevInstWaitI := wantItcm(0) & !grantItcm(0)
        prevCrossWaitI := crossWantI & !crossGrantI
        DitDahE2Formal.assertActive(!(prevInstWaitI & wantItcm(0)) | grantItcm(0), "tcm_itcm_inst_fairness_1cyc")
        DitDahE2Formal.assertActive(!(prevCrossWaitI & crossWantI) | crossGrantI, "tcm_itcm_cross_fairness_1cyc")
        if p.enableSba then
          val prevSbaLostDataI = RegInit(false.B)
          val prevSbaLostInstI = RegInit(false.B)
          prevSbaLostDataI := wantItcm(2) & grantItcm(1)
          prevSbaLostInstI := wantItcm(2) & !wantItcm(1) & grantItcm(0)
          DitDahE2Formal.assertActive(
            !(prevSbaLostDataI & wantItcm(2) & !wantItcm(0)) | grantItcm(2),
            "tcm_itcm_sba_vs_data_1cyc"
          )
          DitDahE2Formal.assertActive(
            !(prevSbaLostInstI & wantItcm(2) & !wantItcm(1)) | grantItcm(2),
            "tcm_itcm_sba_vs_inst_1cyc"
          )
          val sbaWaitI = RegInit(0.U(2))
          when(wantItcm(2) & !grantItcm(2)) {
            sbaWaitI := (sbaWaitI + 1.U(2)).asBits.bits(1, 0).asUInt
          }.otherwise {
            sbaWaitI := 0.U(2)
          }
          DitDahE2Formal.assertActive(!(sbaWaitI >= 1.U(2)) | (itcmPreferCross | itcmCrossPreferSba.get), "tcm_itcm_sba_wait1_inv")
          DitDahE2Formal.assertActive(!(sbaWaitI >= 2.U(2)) | itcmCrossPreferSba.get, "tcm_itcm_sba_wait2_inv")
          DitDahE2Formal.assertActive(!(sbaWaitI === 3.U(2)) | (itcmPreferCross & itcmCrossPreferSba.get), "tcm_itcm_sba_wait3_inv")
          DitDahE2Formal.assertActive(!((sbaWaitI === 3.U(2)) & wantItcm(2)) | grantItcm(2), "tcm_itcm_sba_bounded_wait")

      if p.dtcmSize > 0 then
        val crossWantD = wantDtcm(0) | (if p.enableSba then wantDtcm(2) else false.B)
        val crossGrantD = grantDtcm(0) | (if p.enableSba then grantDtcm(2) else false.B)
        val prevDataWaitD = RegInit(false.B)
        val prevCrossWaitD = RegInit(false.B)
        prevDataWaitD := wantDtcm(1) & !grantDtcm(1)
        prevCrossWaitD := crossWantD & !crossGrantD
        DitDahE2Formal.assertActive(!(prevDataWaitD & wantDtcm(1)) | grantDtcm(1), "tcm_dtcm_data_fairness_1cyc")
        DitDahE2Formal.assertActive(!(prevCrossWaitD & crossWantD) | crossGrantD, "tcm_dtcm_cross_fairness_1cyc")
        if p.enableSba then
          val prevSbaLostInstD = RegInit(false.B)
          val prevSbaLostDataD = RegInit(false.B)
          prevSbaLostInstD := wantDtcm(2) & grantDtcm(0)
          prevSbaLostDataD := wantDtcm(2) & !wantDtcm(0) & grantDtcm(1)
          DitDahE2Formal.assertActive(
            !(prevSbaLostInstD & wantDtcm(2) & !wantDtcm(1)) | grantDtcm(2),
            "tcm_dtcm_sba_vs_inst_1cyc"
          )
          DitDahE2Formal.assertActive(
            !(prevSbaLostDataD & wantDtcm(2) & !wantDtcm(0)) | grantDtcm(2),
            "tcm_dtcm_sba_vs_data_1cyc"
          )
          val sbaWaitD = RegInit(0.U(2))
          when(wantDtcm(2) & !grantDtcm(2)) {
            sbaWaitD := (sbaWaitD + 1.U(2)).asBits.bits(1, 0).asUInt
          }.otherwise {
            sbaWaitD := 0.U(2)
          }
          DitDahE2Formal.assertActive(!(sbaWaitD >= 1.U(2)) | (dtcmPreferCross | dtcmCrossPreferSba.get), "tcm_dtcm_sba_wait1_inv")
          DitDahE2Formal.assertActive(!(sbaWaitD >= 2.U(2)) | dtcmCrossPreferSba.get, "tcm_dtcm_sba_wait2_inv")
          DitDahE2Formal.assertActive(!(sbaWaitD === 3.U(2)) | (dtcmPreferCross & dtcmCrossPreferSba.get), "tcm_dtcm_sba_wait3_inv")
          DitDahE2Formal.assertActive(!((sbaWaitD === 3.U(2)) & wantDtcm(2)) | grantDtcm(2), "tcm_dtcm_sba_bounded_wait")
    }

    DitDahE2Formal.cover(p.enableFormalLayers) {
      if p.itcmSize > 0 then
        DitDahE2Formal.coverActive(grantItcm(0), "tcm_itcm_inst_grant")
        DitDahE2Formal.coverActive(grantItcm(1), "tcm_itcm_data_cross_grant")
        DitDahE2Formal.coverActive(wantItcm(0) & wantItcm(1), "tcm_itcm_contention")
        if p.enableSba then DitDahE2Formal.coverActive(grantItcm(2), "tcm_itcm_sba_grant")
      if p.dtcmSize > 0 then
        DitDahE2Formal.coverActive(grantDtcm(1), "tcm_dtcm_data_grant")
        DitDahE2Formal.coverActive(grantDtcm(0), "tcm_dtcm_inst_cross_grant")
        DitDahE2Formal.coverActive(wantDtcm(0) & wantDtcm(1), "tcm_dtcm_contention")
        if p.enableSba then DitDahE2Formal.coverActive(grantDtcm(2), "tcm_dtcm_sba_grant")
      DitDahE2Formal.coverActive(wantFault(1), "tcm_data_atomic_local_fault")
      DitDahE2Formal.coverActive(heldValid(0), "tcm_inst_skid_held")
      DitDahE2Formal.coverActive(heldValid(1), "tcm_data_skid_held")
      DitDahE2Formal.coverActive(exts(0).request.valid & exts(0).request.ready, "tcm_inst_ext_bypass")
      DitDahE2Formal.coverActive(exts(1).request.valid & exts(1).request.ready, "tcm_data_ext_bypass")
    }
