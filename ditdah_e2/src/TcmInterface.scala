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

    val active = Seq.fill(n)(RegInit(false.B))
    val dest = Seq.fill(n)(RegInit(0.U(2))) // 0=ext, 1=itcm, 2=dtcm, 3=localFault
    val writeReq = Seq.fill(n)(RegInit(false.B))
    val heldValid = Seq.fill(n)(RegInit(false.B))
    val heldData = Seq.fill(n)(Reg(UInt(32)))
    val heldFault = Seq.fill(n)(RegInit(false.B))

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
      val eligible = capacity(i) & core.request.valid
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
