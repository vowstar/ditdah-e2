// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import com.vowstar.ditdah.protocol.{*, given}
import java.nio.file.{Files, Path}
import me.jiuyang.stdlib.*
import me.jiuyang.stdlib.default.{*, given}
import me.jiuyang.syntheke.*
import me.jiuyang.syntheke.circt.Elaborator
import me.jiuyang.syntheke.zaozi.zaozi
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{generator as hwGenerator, *, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*
import upickle.default.{ReadWriter, Writer, writeJs}

case class DitDahE2ClkDistParameter(frequencyHz: Long = 50000000L) extends Parameter derives ReadWriter:
  require(frequencyHz > 0L)

class DitDahE2ClkDistLayers(p: DitDahE2ClkDistParameter) extends LayerInterface(p):
  def layers = Seq.empty
class DitDahE2ClkDistProbe(p: DitDahE2ClkDistParameter) extends DVBundle[DitDahE2ClkDistParameter, DitDahE2ClkDistLayers](p)

class DitDahE2ClkDistIO(p: DitDahE2ClkDistParameter) extends HWBundle(p):
  val in = Flipped(new ClockBundle)
  val platform = Aligned(new ClockBundle)
  val router = Aligned(new ClockBundle)
  val periph = Aligned(new ClockBundle)

@hwGenerator
object DitDahE2ClkDist extends Generator[DitDahE2ClkDistParameter, DitDahE2ClkDistLayers, DitDahE2ClkDistIO, DitDahE2ClkDistProbe]:
  override def moduleName(p: DitDahE2ClkDistParameter): String = "DitDahE2ClkDist"
  def architecture(p: DitDahE2ClkDistParameter) =
    val io = summon[Interface[DitDahE2ClkDistIO]]
    io.platform :<= io.in
    io.router :<= io.in
    io.periph :<= io.in

case class DitDahE2RstDistParameter(activeHigh: Boolean = true, synchronous: Boolean = true)
    extends Parameter derives ReadWriter

class DitDahE2RstDistLayers(p: DitDahE2RstDistParameter) extends LayerInterface(p):
  def layers = Seq.empty
class DitDahE2RstDistProbe(p: DitDahE2RstDistParameter) extends DVBundle[DitDahE2RstDistParameter, DitDahE2RstDistLayers](p)

class DitDahE2RstDistIO(p: DitDahE2RstDistParameter) extends HWBundle(p):
  val in = Flipped(new ResetBundle)
  val platform = Aligned(new ResetBundle)
  val router = Aligned(new ResetBundle)
  val periph = Aligned(new ResetBundle)

@hwGenerator
object DitDahE2RstDist extends Generator[DitDahE2RstDistParameter, DitDahE2RstDistLayers, DitDahE2RstDistIO, DitDahE2RstDistProbe]:
  override def moduleName(p: DitDahE2RstDistParameter): String = "DitDahE2RstDist"
  def architecture(p: DitDahE2RstDistParameter) =
    val io = summon[Interface[DitDahE2RstDistIO]]
    io.platform :<= io.in
    io.router :<= io.in
    io.periph :<= io.in

case class DitDahE2AxiLiteRouterParameter(
  addressBits: Int = 32,
  dataBits: Int = 32,
  periphRegion: AddressRange = AddressRange("irq_periph", BigInt("30000000", 16), BigInt("1000", 16)),
  memRegions: Vector[AddressRange] = Vector(
    AddressRange("rom", BigInt("00000000", 16), BigInt("00010000", 16)),
    AddressRange("sram", BigInt("20000000", 16), BigInt("00010000", 16))
  ),
  enableFormalLayers: Boolean = false
) extends Parameter derives ReadWriter:
  require(addressBits >= 12 && addressBits <= 64, s"addressBits must be in [12, 64], got $addressBits")
  require(dataBits == 32 || dataBits == 64, s"dataBits must be 32 or 64, got $dataBits")
  private val addrLimit = BigInt(1) << addressBits
  private val allRegions = memRegions :+ periphRegion
  require(memRegions.nonEmpty, "AXI4-Lite router requires at least one memory region")
  require(
    allRegions.forall(r => r.size > 0 && r.base >= 0 && r.end <= addrLimit),
    s"AXI4-Lite router regions must have positive size and fit $addressBits-bit address space"
  )
  require(
    allRegions.indices.forall(i => ((i + 1) until allRegions.size).forall(j => !allRegions(i).overlaps(allRegions(j)))),
    "AXI4-Lite router regions must not overlap"
  )

class DitDahE2AxiLiteRouterLayers(p: DitDahE2AxiLiteRouterParameter) extends LayerInterface(p):
  def layers = if p.enableFormalLayers then Seq(DitDahE2LayerSchema.formalLayer) else Seq.empty
class DitDahE2AxiLiteRouterProbe(p: DitDahE2AxiLiteRouterParameter)
    extends DVBundle[DitDahE2AxiLiteRouterParameter, DitDahE2AxiLiteRouterLayers](p)

class DitDahE2AxiLiteRouterIO(p: DitDahE2AxiLiteRouterParameter) extends HWBundle(p):
  val clock = Flipped(new ClockBundle)
  val reset = Flipped(new ResetBundle)
  val cpu = Flipped(new Axi4LiteBundle(p.addressBits, p.dataBits))
  val mem = Aligned(new Axi4LiteBundle(p.addressBits, p.dataBits))
  val periph = Aligned(new Axi4LiteBundle(p.addressBits, p.dataBits))

private given mainargs.TokensReader.Simple[AddressRange] with
  def shortName: String = "address-range"
  def read(values: Seq[String]): Either[String, AddressRange] =
    scala.util.Try(upickle.default.read[AddressRange](values.head)).toEither.left.map(_.getMessage)

private given mainargs.TokensReader.Simple[Vector[AddressRange]] with
  def shortName: String = "address-ranges"
  def read(values: Seq[String]): Either[String, Vector[AddressRange]] =
    scala.util.Try(upickle.default.read[Vector[AddressRange]](values.head)).toEither.left.map(_.getMessage)

@hwGenerator
object DitDahE2AxiLiteRouter
    extends Generator[DitDahE2AxiLiteRouterParameter, DitDahE2AxiLiteRouterLayers, DitDahE2AxiLiteRouterIO, DitDahE2AxiLiteRouterProbe]:
  override def moduleName(p: DitDahE2AxiLiteRouterParameter): String = "DitDahE2AxiLiteRouter"
  def architecture(p: DitDahE2AxiLiteRouterParameter) =
    val io = summon[Interface[DitDahE2AxiLiteRouterIO]]
    given ClockScope = ClockScope.posedge(io.clock.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset.reset)

    val addrW = p.addressBits
    val dataW = p.dataBits

    def inRange(addr: Referable[UInt], r: AddressRange)(using org.llvm.mlir.scalalib.capi.ir.Block): Referable[Bool] =
      (addr >= r.base.U(addrW)) & (addr <= (r.end - 1).U(addrW))

    // Targets: 0 = mem, 1 = periph, 2 = decode error (DECERR)
    def decodeTarget(addr: Referable[UInt])(using org.llvm.mlir.scalalib.capi.ir.Block): Wire[UInt] =
      val t = Wire(UInt(2))
      t := 2.U(2)
      val hitMem = p.memRegions.foldLeft[Referable[Bool]](false.B)((acc, r) => acc | inRange(addr, r))
      when(hitMem) { t := 0.U(2) }
      when(inRange(addr, p.periphRegion)) { t := 1.U(2) }
      t

    val slaves = Seq(io.mem, io.periph)

    // Independent write channel: capture AW and W in either order, forward to target, wait for B.
    val wAwHeld = RegInit(false.B)
    val wWHeld = RegInit(false.B)
    val wAwReg = Reg(new Axi4LiteAw(addrW))
    val wWReg = Reg(new Axi4LiteW(dataW))
    val wState = RegInit(0.U(2)) // 0=IDLE, 1=FORWARD, 2=RESP
    val wTarget = RegInit(2.U(2))
    val wAwSent = RegInit(false.B)
    val wWSent = RegInit(false.B)

    io.cpu.aw.ready := (wState === 0.U(2)) & !wAwHeld
    io.cpu.w.ready := (wState === 0.U(2)) & !wWHeld
    val awFire = io.cpu.aw.valid & io.cpu.aw.ready
    val wFire = io.cpu.w.valid & io.cpu.w.ready
    val awHave = wAwHeld | awFire
    val wHave = wWHeld | wFire
    val nextAwAddr = awFire.?(io.cpu.aw.bits.addr, wAwReg.addr)

    when(awFire) {
      wAwHeld := true.B
      wAwReg :<= io.cpu.aw.bits
    }
    when(wFire) {
      wWHeld := true.B
      wWReg :<= io.cpu.w.bits
    }
    when((wState === 0.U(2)) & awHave & wHave) {
      val tgt = decodeTarget(nextAwAddr)
      wTarget := tgt
      wAwSent := false.B
      wWSent := false.B
      wState := (tgt === 2.U(2)).?(2.U(2), 1.U(2))
    }

    for (s, idx) <- slaves.zipWithIndex do
      val sel = wTarget === idx.U(2)
      s.aw.valid := (wState === 1.U(2)) & sel & !wAwSent
      s.aw.bits :<= wAwReg
      s.w.valid := (wState === 1.U(2)) & sel & !wWSent
      s.w.bits :<= wWReg
      s.b.ready := (wState === 2.U(2)) & sel & io.cpu.b.ready

    val selAwReady = Wire(Bool()); selAwReady := false.B
    val selWReady = Wire(Bool()); selWReady := false.B
    val selBValid = Wire(Bool()); selBValid := true.B
    val selBResp = Wire(UInt(2)); selBResp := 3.U(2) // DECERR
    for (s, idx) <- slaves.zipWithIndex do
      when(wTarget === idx.U(2)) {
        selAwReady := s.aw.ready
        selWReady := s.w.ready
        selBValid := s.b.valid
        selBResp := s.b.bits.resp
      }

    when(wState === 1.U(2)) {
      val awDone = wAwSent | selAwReady
      val wDone = wWSent | selWReady
      when(selAwReady) { wAwSent := true.B }
      when(selWReady) { wWSent := true.B }
      when(awDone & wDone) { wState := 2.U(2) }
    }

    io.cpu.b.valid := (wState === 2.U(2)) & selBValid
    io.cpu.b.bits.resp := selBResp
    when((wState === 2.U(2)) & io.cpu.b.valid & io.cpu.b.ready) {
      wState := 0.U(2)
      wAwHeld := false.B
      wWHeld := false.B
    }

    // Independent read channel: 0=IDLE, 1=AR, 2=R
    val rState = RegInit(0.U(2))
    val rTarget = RegInit(2.U(2))
    val rArReg = Reg(new Axi4LiteAr(addrW))

    io.cpu.ar.ready := rState === 0.U(2)
    when((rState === 0.U(2)) & io.cpu.ar.valid) {
      val tgt = decodeTarget(io.cpu.ar.bits.addr)
      rArReg :<= io.cpu.ar.bits
      rTarget := tgt
      rState := (tgt === 2.U(2)).?(2.U(2), 1.U(2))
    }

    for (s, idx) <- slaves.zipWithIndex do
      val sel = rTarget === idx.U(2)
      s.ar.valid := (rState === 1.U(2)) & sel
      s.ar.bits :<= rArReg
      s.r.ready := (rState === 2.U(2)) & sel & io.cpu.r.ready

    val selArReady = Wire(Bool()); selArReady := false.B
    val selRValid = Wire(Bool()); selRValid := true.B
    val selRData = Wire(UInt(dataW)); selRData := 0.U(dataW)
    val selRResp = Wire(UInt(2)); selRResp := 3.U(2) // DECERR
    for (s, idx) <- slaves.zipWithIndex do
      when(rTarget === idx.U(2)) {
        selArReady := s.ar.ready
        selRValid := s.r.valid
        selRData := s.r.bits.data
        selRResp := s.r.bits.resp
      }

    when((rState === 1.U(2)) & selArReady) { rState := 2.U(2) }
    io.cpu.r.valid := (rState === 2.U(2)) & selRValid
    io.cpu.r.bits.data := selRData
    io.cpu.r.bits.resp := selRResp
    when((rState === 2.U(2)) & io.cpu.r.valid & io.cpu.r.ready) { rState := 0.U(2) }

    val strbW = dataW / 8
    DitDahE2Formal.assume(p.enableFormalLayers) {
      DitDahE2Formal.assumeDecoupledStable(
        io.cpu.aw.valid, io.cpu.aw.ready,
        io.cpu.aw.bits.addr.asBits ## io.cpu.aw.bits.prot.asBits, addrW + 3, "router_cpu_aw_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.cpu.w.valid, io.cpu.w.ready,
        io.cpu.w.bits.data.asBits ## io.cpu.w.bits.strb.asBits, dataW + strbW, "router_cpu_w_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.cpu.ar.valid, io.cpu.ar.ready,
        io.cpu.ar.bits.addr.asBits ## io.cpu.ar.bits.prot.asBits, addrW + 3, "router_cpu_ar_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.mem.b.valid, io.mem.b.ready, io.mem.b.bits.resp.asBits, 2, "router_mem_b_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.periph.b.valid, io.periph.b.ready, io.periph.b.bits.resp.asBits, 2, "router_periph_b_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.mem.r.valid, io.mem.r.ready,
        io.mem.r.bits.data.asBits ## io.mem.r.bits.resp.asBits, dataW + 2, "router_mem_r_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.periph.r.valid, io.periph.r.ready,
        io.periph.r.bits.data.asBits ## io.periph.r.bits.resp.asBits, dataW + 2, "router_periph_r_stable"
      )
    }

    DitDahE2Formal.safety(p.enableFormalLayers) {
      // One-hot slave decode and state legality.
      DitDahE2Formal.assertActive(wState <= 2.U(2), "router_w_state_legal")
      DitDahE2Formal.assertActive(rState <= 2.U(2), "router_r_state_legal")
      DitDahE2Formal.assertActive(wTarget <= 2.U(2), "router_w_target_legal")
      DitDahE2Formal.assertActive(rTarget <= 2.U(2), "router_r_target_legal")
      DitDahE2Formal.assertActive(!(io.mem.aw.valid & io.periph.aw.valid), "router_aw_onehot")
      DitDahE2Formal.assertActive(!(io.mem.w.valid & io.periph.w.valid), "router_w_onehot")
      DitDahE2Formal.assertActive(!(io.mem.b.ready & io.periph.b.ready), "router_b_ready_onehot")
      DitDahE2Formal.assertActive(!(io.mem.ar.valid & io.periph.ar.valid), "router_ar_onehot")
      DitDahE2Formal.assertActive(!(io.mem.r.ready & io.periph.r.ready), "router_r_ready_onehot")
      DitDahE2Formal.assertActive(!(wState === 1.U(2)) | (wTarget =/= 2.U(2)), "router_w_decerr_never_forwards")
      DitDahE2Formal.assertActive(!(rState === 1.U(2)) | (rTarget =/= 2.U(2)), "router_r_decerr_never_forwards")
      DitDahE2Formal.assertActive(
        !((wState === 2.U(2)) & (wTarget === 2.U(2))) | (io.cpu.b.valid & (io.cpu.b.bits.resp === 3.U(2))),
        "router_w_decerr_resp"
      )
      DitDahE2Formal.assertActive(
        !((rState === 2.U(2)) & (rTarget === 2.U(2))) | (io.cpu.r.valid & (io.cpu.r.bits.resp === 3.U(2))),
        "router_r_decerr_resp"
      )

      // Address range legality on forwarded channels (inductive over state/target).
      val wInMem = p.memRegions.foldLeft[Referable[Bool]](false.B)((acc, r) => acc | inRange(wAwReg.addr, r))
      val wInPeriph = inRange(wAwReg.addr, p.periphRegion)
      val rInMem = p.memRegions.foldLeft[Referable[Bool]](false.B)((acc, r) => acc | inRange(rArReg.addr, r))
      val rInPeriph = inRange(rArReg.addr, p.periphRegion)
      DitDahE2Formal.assertActive(!((wState === 1.U(2)) & (wTarget === 0.U(2))) | wInMem, "router_mem_aw_in_range")
      DitDahE2Formal.assertActive(!((wState === 1.U(2)) & (wTarget === 1.U(2))) | wInPeriph, "router_periph_aw_in_range")
      DitDahE2Formal.assertActive(!((rState === 1.U(2)) & (rTarget === 0.U(2))) | rInMem, "router_mem_ar_in_range")
      DitDahE2Formal.assertActive(!((rState === 1.U(2)) & (rTarget === 1.U(2))) | rInPeriph, "router_periph_ar_in_range")

      // Reset-low valids.
      DitDahE2Formal.assertAfterReset(
        !io.mem.aw.valid & !io.mem.w.valid & !io.mem.ar.valid &
          !io.periph.aw.valid & !io.periph.w.valid & !io.periph.ar.valid &
          !io.cpu.b.valid & !io.cpu.r.valid,
        "router_reset_valids_low"
      )

      // AXI4-Lite channel stability across downstream master and upstream slave ports.
      DitDahE2Formal.assertDecoupledStable(
        io.mem.aw.valid, io.mem.aw.ready,
        io.mem.aw.bits.addr.asBits ## io.mem.aw.bits.prot.asBits, addrW + 3, "router_mem_aw_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.mem.w.valid, io.mem.w.ready,
        io.mem.w.bits.data.asBits ## io.mem.w.bits.strb.asBits, dataW + strbW, "router_mem_w_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.mem.ar.valid, io.mem.ar.ready,
        io.mem.ar.bits.addr.asBits ## io.mem.ar.bits.prot.asBits, addrW + 3, "router_mem_ar_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.periph.aw.valid, io.periph.aw.ready,
        io.periph.aw.bits.addr.asBits ## io.periph.aw.bits.prot.asBits, addrW + 3, "router_periph_aw_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.periph.w.valid, io.periph.w.ready,
        io.periph.w.bits.data.asBits ## io.periph.w.bits.strb.asBits, dataW + strbW, "router_periph_w_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.periph.ar.valid, io.periph.ar.ready,
        io.periph.ar.bits.addr.asBits ## io.periph.ar.bits.prot.asBits, addrW + 3, "router_periph_ar_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.cpu.b.valid, io.cpu.b.ready, io.cpu.b.bits.resp.asBits, 2, "router_cpu_b_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.cpu.r.valid, io.cpu.r.ready,
        io.cpu.r.bits.data.asBits ## io.cpu.r.bits.resp.asBits, dataW + 2, "router_cpu_r_stable"
      )
    }

    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(io.mem.aw.valid & io.mem.aw.ready, "router_mem_aw_fire")
      DitDahE2Formal.coverActive(io.periph.aw.valid & io.periph.aw.ready, "router_periph_aw_fire")
      DitDahE2Formal.coverActive((wState === 2.U(2)) & (wTarget === 2.U(2)) & io.cpu.b.valid & io.cpu.b.ready, "router_w_decerr_fire")
      DitDahE2Formal.coverActive(io.mem.ar.valid & io.mem.ar.ready, "router_mem_ar_fire")
      DitDahE2Formal.coverActive(io.periph.ar.valid & io.periph.ar.ready, "router_periph_ar_fire")
      DitDahE2Formal.coverActive((rState === 2.U(2)) & (rTarget === 2.U(2)) & io.cpu.r.valid & io.cpu.r.ready, "router_r_decerr_fire")
    }

case class DitDahE2AxiLiteIrqPeriphParameter(
  addressBits: Int = 32,
  dataBits: Int = 32,
  baseAddress: Long = 0x30000000L
) extends Parameter derives ReadWriter:
  require(addressBits >= 12 && addressBits <= 64, s"addressBits must be in [12, 64], got $addressBits")
  require(dataBits == 32, s"DitDahE2AxiLiteIrqPeriph supports 32-bit AXI4-Lite data bus, got $dataBits")
  private val addrLimit = BigInt(1) << addressBits
  require(
    baseAddress >= 0L && (baseAddress & 0xfffL) == 0L && BigInt(baseAddress) + BigInt(0x1000L) <= addrLimit,
    f"DitDahE2AxiLiteIrqPeriph baseAddress 0x$baseAddress%x must be 4 KiB aligned and fit $addressBits-bit address space"
  )

class DitDahE2AxiLiteIrqPeriphLayers(p: DitDahE2AxiLiteIrqPeriphParameter) extends LayerInterface(p):
  def layers = Seq.empty
class DitDahE2AxiLiteIrqPeriphProbe(p: DitDahE2AxiLiteIrqPeriphParameter)
    extends DVBundle[DitDahE2AxiLiteIrqPeriphParameter, DitDahE2AxiLiteIrqPeriphLayers](p)

class DitDahE2AxiLiteIrqPeriphIO(p: DitDahE2AxiLiteIrqPeriphParameter) extends HWBundle(p):
  val clock = Flipped(new ClockBundle)
  val reset = Flipped(new ResetBundle)
  val axi = Flipped(new Axi4LiteBundle(p.addressBits, p.dataBits))
  val irq = Aligned(new IrqLinesBundle(1))

@hwGenerator
object DitDahE2AxiLiteIrqPeriph
    extends Generator[DitDahE2AxiLiteIrqPeriphParameter, DitDahE2AxiLiteIrqPeriphLayers, DitDahE2AxiLiteIrqPeriphIO, DitDahE2AxiLiteIrqPeriphProbe]:
  override def moduleName(p: DitDahE2AxiLiteIrqPeriphParameter): String = "DitDahE2AxiLiteIrqPeriph"
  def architecture(p: DitDahE2AxiLiteIrqPeriphParameter) =
    val io = summon[Interface[DitDahE2AxiLiteIrqPeriphIO]]
    given ClockScope = ClockScope.posedge(io.clock.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset.reset)

    val addrW = p.addressBits
    val dataW = p.dataBits
    val irqPending = RegInit(false.B)
    val scratch = RegInit(0x45324951L.U(32))

    // Write path: capture AW and W independently, respond with B.
    val awHeld = RegInit(false.B)
    val wHeld = RegInit(false.B)
    val awAddr = Reg(UInt(addrW))
    val wData = Reg(UInt(dataW))
    val wStrb = Reg(UInt(dataW / 8))
    val bValid = RegInit(false.B)
    val bResp = RegInit(0.U(2))

    io.axi.aw.ready := !awHeld & !bValid
    io.axi.w.ready := !wHeld & !bValid
    val awFire = io.axi.aw.valid & io.axi.aw.ready
    val wFire = io.axi.w.valid & io.axi.w.ready
    when(awFire) {
      awHeld := true.B
      awAddr := io.axi.aw.bits.addr
    }
    when(wFire) {
      wHeld := true.B
      wData := io.axi.w.bits.data
      wStrb := io.axi.w.bits.strb
    }

    val haveAw = awHeld | awFire
    val haveW = wHeld | wFire
    val curAwAddr = awFire.?(io.axi.aw.bits.addr, awAddr)
    val curWData = wFire.?(io.axi.w.bits.data, wData)
    val curWStrb = wFire.?(io.axi.w.bits.strb, wStrb)

    when(!bValid & haveAw & haveW) {
      val wordOff = curAwAddr.asBits.bits(11, 2).asUInt
      val isIrqReg = wordOff === 0.U(10)
      val isScratch = wordOff === 1.U(10)
      when(isIrqReg & curWStrb.asBits.bit(0)) {
        irqPending := curWData.asBits.bit(0)
      }
      when(isScratch) {
        val b0 = curWStrb.asBits.bit(0).?(curWData.asBits.bits(7, 0), scratch.asBits.bits(7, 0))
        val b1 = curWStrb.asBits.bit(1).?(curWData.asBits.bits(15, 8), scratch.asBits.bits(15, 8))
        val b2 = curWStrb.asBits.bit(2).?(curWData.asBits.bits(23, 16), scratch.asBits.bits(23, 16))
        val b3 = curWStrb.asBits.bit(3).?(curWData.asBits.bits(31, 24), scratch.asBits.bits(31, 24))
        scratch := (b3 ## b2 ## b1 ## b0).asUInt
      }
      bResp := (isIrqReg | isScratch).?(0.U(2), 2.U(2))
      bValid := true.B
      awHeld := false.B
      wHeld := false.B
    }
    io.axi.b.valid := bValid
    io.axi.b.bits.resp := bResp
    when(bValid & io.axi.b.ready) { bValid := false.B }

    // Read path
    val rValid = RegInit(false.B)
    val rData = RegInit(0.U(dataW))
    val rResp = RegInit(0.U(2))
    io.axi.ar.ready := !rValid
    when(io.axi.ar.valid & io.axi.ar.ready) {
      val wordOff = io.axi.ar.bits.addr.asBits.bits(11, 2).asUInt
      val isIrqReg = wordOff === 0.U(10)
      val isScratch = wordOff === 1.U(10)
      rData := isIrqReg.?(irqPending.asBits.asUInt, isScratch.?(scratch, 0.U(32)))
      rResp := (isIrqReg | isScratch).?(0.U(2), 2.U(2))
      rValid := true.B
    }
    io.axi.r.valid := rValid
    io.axi.r.bits.data := rData
    io.axi.r.bits.resp := rResp
    when(rValid & io.axi.r.ready) { rValid := false.B }

    io.irq.lines := irqPending.asBits.asUInt

private object E2TraceProtocols:
  type ClockRef = DomainRef[ClockDomain.type]
  final case class ClockFacts(clock: ClockRef) derives Writer

  private def checkClock(down: Endpoint[Unit, ClockFacts], up: Endpoint[Unit, ClockFacts], check: Protocol.Check): Unit =
    for d <- down.facts; u <- up.facts do
      check(
        for _ <- d.clock.properties; _ <- u.clock.properties yield d.clock == u.clock,
        s"trace clock domain mismatch: ${d.clock} vs ${u.clock}"
      )

  private def mapClock(down: Endpoint[Unit, ClockFacts], up: Endpoint[Unit, ClockFacts])(f: DomainMap) =
    (down.map(identity, x => ClockFacts(f(x.clock))), up.map(identity, x => ClockFacts(f(x.clock))), ())

  private def csrStateType(width: Int): ProtocolInterface.Bundle =
    import ProtocolInterface.*
    Bundle(Vector(Field("before", UInt(width)), Field("after", UInt(width)), Field("writeMask", UInt(width))))

  private def csrAccessType: ProtocolInterface.Bundle =
    import ProtocolInterface.*
    Bundle(
      Vector(
        Field("valid", Bool),
        Field("address", UInt(12)),
        Field("readMask", UInt(32)),
        Field("writeMask", UInt(32)),
        Field("readData", UInt(32)),
        Field("writeData", UInt(32))
      )
    )

  object RetirementProtocol extends Protocol:
    type Down = Endpoint[Unit, ClockFacts]
    type Up   = Endpoint[Unit, ClockFacts]
    type Edge = Unit
    def negotiate(down: Down, up: Up, check: Protocol.Check): Edge = checkClock(down, up, check)
    override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap) = mapClock(down, up)(f)
    def portType(edge: Edge): ProtocolInterface.Bundle =
      import ProtocolInterface.*
      Bundle(
        Vector(
          Field("order", UInt(64)),
          Field("length", UInt(3)),
          Field("insn", UInt(32)),
          Field("intr", Bool),
          Field("rs1", UInt(5)),
          Field("rs1Data", UInt(32)),
          Field("rs2", UInt(5)),
          Field("rs2Data", UInt(32)),
          Field("memoryAddress", UInt(32)),
          Field("memoryReadMask", UInt(4)),
          Field("memoryWriteMask", UInt(4)),
          Field("memoryReadData", UInt(32)),
          Field("memoryWriteData", UInt(32)),
          Field("memoryOperation", UInt(4)),
          Field("memoryResponse", UInt(32)),
          Field("memoryOperand", UInt(32)),
          Field("memoryFault", Bool),
          Field("faultReadMask", UInt(4)),
          Field("faultWriteMask", UInt(4)),
          Field("misa", UInt(32)),
          Field("csr", csrAccessType),
          Field("csrMstatus", csrStateType(32)),
          Field("csrMepc", csrStateType(32)),
          Field("csrMcause", csrStateType(32)),
          Field("csrMtval", csrStateType(32)),
          Field("csrCycle", csrStateType(64)),
          Field("csrInstret", csrStateType(64)),
          Field("csrTime", UInt(64)),
          Field("valid", Bool),
          Field("userMode", Bool),
          Field("pc", UInt(32)),
          Field("word", UInt(32)),
          Field("nextPc", UInt(32)),
          Field("rd", UInt(5)),
          Field("writes", Bool),
          Field("value", UInt(32)),
          Field("trap", Bool),
          Field("cause", UInt(32)),
          Field("tval", UInt(32))
        )
      )

  object InterruptEventProtocol extends Protocol:
    type Down = Endpoint[Unit, ClockFacts]
    type Up   = Endpoint[Unit, ClockFacts]
    type Edge = Unit
    def negotiate(down: Down, up: Up, check: Protocol.Check): Edge = checkClock(down, up, check)
    override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap) = mapClock(down, up)(f)
    def portType(edge: Edge): ProtocolInterface.Bundle =
      import ProtocolInterface.*
      Bundle(
        Vector(
          Field("valid", Bool),
          Field("userMode", Bool),
          Field("csrMstatus", csrStateType(32)),
          Field("csrMepc", csrStateType(32)),
          Field("csrMcause", csrStateType(32)),
          Field("csrMtval", csrStateType(32)),
          Field("pc", UInt(32)),
          Field("target", UInt(32)),
          Field("cause", UInt(32))
        )
      )

  object MulDivTraceProtocol extends Protocol:
    type Down = Endpoint[Unit, ClockFacts]
    type Up   = Endpoint[Unit, ClockFacts]
    type Edge = Unit
    def negotiate(down: Down, up: Up, check: Protocol.Check): Edge = checkClock(down, up, check)
    override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap) = mapClock(down, up)(f)
    def portType(edge: Edge): ProtocolInterface.Bundle =
      import ProtocolInterface.*
      Bundle(
        Vector(
          Field("start", Bool),
          Field("resultValid", Bool),
          Field("finish", Bool),
          Field("cancel", Bool),
          Field("pc", UInt(32)),
          Field("value", UInt(32))
        )
      )

  object CoreStatusProtocol extends Protocol:
    type Down = Endpoint[Unit, ClockFacts]
    type Up   = Endpoint[Unit, ClockFacts]
    type Edge = Unit
    def negotiate(down: Down, up: Up, check: Protocol.Check): Edge = checkClock(down, up, check)
    override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap) = mapClock(down, up)(f)
    def portType(edge: Edge): ProtocolInterface.Bundle =
      import ProtocolInterface.*
      Bundle(
        Vector(
          Field("sleeping", Bool),
          Field("loadUse", Bool),
          Field("forward", Bool),
          Field("redirect", Bool),
          Field("memoryWait", Bool)
        )
      )

  object TimerStatusProtocol extends Protocol:
    type Down = Endpoint[Unit, ClockFacts]
    type Up   = Endpoint[Unit, ClockFacts]
    type Edge = Unit
    def negotiate(down: Down, up: Up, check: Protocol.Check): Edge = checkClock(down, up, check)
    override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap) = mapClock(down, up)(f)
    def portType(edge: Edge): ProtocolInterface.Bundle =
      import ProtocolInterface.*
      Bundle(
        Vector(
          Field("timeValue", UInt(64)),
          Field("timerInterrupt", Bool),
          Field("softwareInterrupt", Bool)
        )
      )

  object DmiProtocol extends Protocol:
    type Down = Endpoint[Unit, ClockFacts]
    type Up   = Endpoint[Unit, ClockFacts]
    type Edge = Unit
    def negotiate(down: Down, up: Up, check: Protocol.Check): Edge = checkClock(down, up, check)
    override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap) = mapClock(down, up)(f)
    private def decoupled(bits: ProtocolInterface.BaseType): ProtocolInterface.Bundle =
      ProtocolInterface.Bundle(
        Vector(
          ProtocolInterface.Field("ready", ProtocolInterface.Bool, flipped = true),
          ProtocolInterface.Field("valid", ProtocolInterface.Bool),
          ProtocolInterface.Field("bits", bits)
        )
      )
    def portType(edge: Edge): ProtocolInterface.Bundle =
      import ProtocolInterface.*
      val req = Bundle(Vector(Field("address", UInt(7)), Field("data", UInt(32)), Field("op", UInt(2))))
      val resp = Bundle(Vector(Field("data", UInt(32)), Field("status", UInt(2))))
      Bundle(Vector(Field("request", decoupled(req)), Field("response", decoupled(resp), flipped = true)))

final case class DitDahE2SynthekePlatformConfig(
  moduleName: String = "DitDahE2SynthekePlatform",
  platform: PlatformParameters = PlatformParameters(
    core = Parameters(),
    romBase = 0x00000000L, romSize = 0x00010000L,
    ramBase = 0x20000000L, ramSize = 0x00010000L,
    consoleBase = 0x10000000L, consoleSize = 0x00001000L,
    timerBase = 0x10001000L, timerSize = 0x00001000L
  ),
  clockHz: Long = 50000000L,
  tickRateHz: Long = 1000000L,
  jtagTckHz: Long = 5000000L,
  jtagMaxTckHz: Long = 10000000L,
  periphRegion: Option[AddressRange] = None,
  memBoundaryDataBits: Option[Int] = None,
  periphSeparateClockHz: Option[Long] = None,
  periphIrqTrigger: IrqTrigger = IrqTrigger.LevelHigh
):
  def resolvedPeriphRegion: AddressRange =
    periphRegion.getOrElse {
      require(platform.ramSize >= 0x2000L, s"RAM window too small to carve IRQ peripheral: ${platform.ramSize}")
      AddressRange("irq_periph", BigInt(platform.ramBase + platform.ramSize - 0x1000L), BigInt(0x1000L))
    }
  def resolvedMemRegions: Vector[AddressRange] =
    val sramSize =
      if periphRegion.isEmpty then platform.ramSize - 0x1000L
      else platform.ramSize
    val axiBanks = Vector(
      platform.itcm.filterNot(_.useSram).map(b => AddressRange("itcm", BigInt(b.baseAddress), BigInt(b.sizeBytes))),
      platform.dtcm.filterNot(_.useSram).map(b => AddressRange("dtcm", BigInt(b.baseAddress), BigInt(b.sizeBytes)))
    ).flatten
    Vector(
      AddressRange("rom", BigInt(platform.romBase), BigInt(platform.romSize)),
      AddressRange("sram", BigInt(platform.ramBase), BigInt(sramSize))
    ) ++ axiBanks
  def resolvedInternalRegions: Vector[AddressRange] =
    val sramBanks = Vector(
      platform.itcm.filter(_.useSram).map(b => AddressRange("itcm", BigInt(b.baseAddress), BigInt(b.sizeBytes))),
      platform.dtcm.filter(_.useSram).map(b => AddressRange("dtcm", BigInt(b.baseAddress), BigInt(b.sizeBytes)))
    ).flatten
    Vector(
      AddressRange("console", BigInt(platform.consoleBase), BigInt(platform.consoleSize)),
      AddressRange("timer", BigInt(platform.timerBase), BigInt(platform.timerSize))
    ) ++ sramBanks

final case class DitDahE2SynthekePlatformPorts(
  clock: InwardBoundary[ClockProtocol.type],
  reset: InwardBoundary[ResetProtocol.type],
  tick: InwardBoundary[PulseProtocol.type],
  jtag: Vector[InwardBoundary[JtagProtocol.type]],
  dmi: Vector[InwardBoundary[E2TraceProtocols.DmiProtocol.type]],
  mem: OutwardBoundary[Axi4LiteProtocol.type],
  transmit: OutwardBoundary[StreamProtocol.type],
  retire: OutwardBoundary[E2TraceProtocols.RetirementProtocol.type],
  interrupt: OutwardBoundary[E2TraceProtocols.InterruptEventProtocol.type],
  mulDiv: OutwardBoundary[E2TraceProtocols.MulDivTraceProtocol.type],
  status: OutwardBoundary[E2TraceProtocols.CoreStatusProtocol.type],
  timer: OutwardBoundary[E2TraceProtocols.TimerStatusProtocol.type]
)

object DitDahE2SynthekePlatform:
  private val clkDistDef: GeneratorDefinition[DitDahE2ClkDistParameter]          = zaozi(DitDahE2ClkDist)
  private val rstDistDef: GeneratorDefinition[DitDahE2RstDistParameter]          = zaozi(DitDahE2RstDist)
  private val platformDef: GeneratorDefinition[PlatformParameters]               = zaozi(DitDahE2Platform)
  private val routerDef: GeneratorDefinition[DitDahE2AxiLiteRouterParameter]     = zaozi(DitDahE2AxiLiteRouter)
  private val periphDef: GeneratorDefinition[DitDahE2AxiLiteIrqPeriphParameter]  = zaozi(DitDahE2AxiLiteIrqPeriph)

  def build(cfg: DitDahE2SynthekePlatformConfig): Wrapper[DitDahE2SynthekePlatformPorts] =
    require(!cfg.platform.core.enableA, "Syntheke platform uses the ordinary platform without enableA")
    wrapper(cfg.moduleName) {
      val sysClk = ClockDomain.Properties(frequencyHz = cfg.clockHz).declare
      val sysRst = ResetDomain.Properties(activeHigh = true, synchronous = true, clock = sysClk).declare
      val periphClkOpt = cfg.periphSeparateClockHz.map(hz => ClockDomain.Properties(frequencyHz = hz).declare)
      val periphRstOpt = periphClkOpt.map(c => ResetDomain.Properties(activeHigh = true, synchronous = true, clock = c).declare)
      val periphClk: DomainRef[ClockDomain.type] = periphClkOpt.getOrElse(sysClk)
      val periphRst: DomainRef[ResetDomain.type] = periphRstOpt.getOrElse(sysRst)
      val jtagClkOpt = Option.when(cfg.platform.core.enableJtag)(ClockDomain.Properties(frequencyHz = cfg.jtagTckHz).declare)

      val rstShape = ResetProtocol.Shape(activeHigh = true, synchronous = true)
      val axiShape = Axi4LiteProtocol.Shape(addressBits = 32, dataBits = 32)
      val memAxiShape = axiShape.copy(dataBits = cfg.memBoundaryDataBits.getOrElse(axiShape.dataBits))
      val memRegions = cfg.resolvedMemRegions
      val periphRegion = cfg.resolvedPeriphRegion
      val internalRegions = cfg.resolvedInternalRegions

      val clkDist = generator(clkDistDef) {
        val in = inward(ClockProtocol).fixed(Endpoint((), sysClk))
        val platform = outward(ClockProtocol).derive(in)(Right(_))
        val router = outward(ClockProtocol).derive(in)(Right(_))
        val periph = outward(ClockProtocol).derive(in)(_ => Right(Endpoint((), periphClk)))
        parameters { edge =>
          edge(in).frequencyHz.toRight("clock distributor requires bound clock frequency")
            .map(DitDahE2ClkDistParameter(_))
        }
        (in = in, platform = platform, router = router, periph = periph)
      }

      val rstDist = generator(rstDistDef) {
        val in = inward(ResetProtocol).fixed(Endpoint(rstShape, sysRst))
        val platform = outward(ResetProtocol).derive(in)(Right(_))
        val router = outward(ResetProtocol).derive(in)(Right(_))
        val periph = outward(ResetProtocol).derive(in)(_ => Right(Endpoint(rstShape, periphRst)))
        parameters { edge =>
          val r = edge(in)
          Right(DitDahE2RstDistParameter(r.activeHigh, r.synchronous))
        }
        (in = in, platform = platform, router = router, periph = periph)
      }

      val platform = generator(platformDef) {
        val clock = inward(ClockProtocol).fixed(Endpoint((), sysClk))
        val reset = inward(ResetProtocol).fixed(Endpoint(rstShape, sysRst))
        val dmi = Option.when(cfg.platform.core.enableDebug && !cfg.platform.core.enableJtag)(
          inward(E2TraceProtocols.DmiProtocol).fixed(Endpoint((), E2TraceProtocols.ClockFacts(sysClk)))
        )
        val jtag = jtagClkOpt.map { tck =>
          inward(JtagProtocol).fixed(
            Endpoint(
              (),
              JtagProtocol.TargetFacts(tck, cfg.jtagMaxTckHz, cfg.platform.core.jtagIdcode)
            )
          )
        }
        val tick = inward(PulseProtocol).fixed(
          Endpoint((), PulseProtocol.Facts(sysClk, sysRst, Some(cfg.tickRateHz)))
        )
        val meip = inward(InterruptProtocol).fixed(
          Endpoint(1, InterruptProtocol.SinkFacts(sysClk, sysRst, Set(IrqTrigger.LevelHigh)))
        )
        val transmit = outward(StreamProtocol).derive((clock, reset)) { case (c, r) =>
          (c.facts, r.facts) match
            case (Some(cf), Some(rf)) => Right(Endpoint(8, StreamProtocol.Facts(cf, rf)))
            case _ => Left("platform transmit requires bound clock and reset domain facts")
        }
        val axi = outward(Axi4LiteProtocol).derive((clock, reset)) { case (c, r) =>
          (c.facts, r.facts) match
            case (Some(cf), Some(rf)) => Right(Endpoint(axiShape, Axi4LiteProtocol.MasterFacts(cf, rf)))
            case _ => Left("platform AXI4-Lite master requires bound clock and reset domain facts")
        }
        val retire = outward(E2TraceProtocols.RetirementProtocol).derive(clock) { c =>
          c.facts.toRight("platform retire requires bound clock domain")
            .map(cf => Endpoint((), E2TraceProtocols.ClockFacts(cf)))
        }
        val interrupt = outward(E2TraceProtocols.InterruptEventProtocol).derive(clock) { c =>
          c.facts.toRight("platform interrupt trace requires bound clock domain")
            .map(cf => Endpoint((), E2TraceProtocols.ClockFacts(cf)))
        }
        val mulDiv = outward(E2TraceProtocols.MulDivTraceProtocol).derive(clock) { c =>
          c.facts.toRight("platform mulDiv trace requires bound clock domain")
            .map(cf => Endpoint((), E2TraceProtocols.ClockFacts(cf)))
        }
        val status = outward(E2TraceProtocols.CoreStatusProtocol).derive(clock) { c =>
          c.facts.toRight("platform status requires bound clock domain")
            .map(cf => Endpoint((), E2TraceProtocols.ClockFacts(cf)))
        }
        val timer = outward(E2TraceProtocols.TimerStatusProtocol).derive(clock) { c =>
          c.facts.toRight("platform timer status requires bound clock domain")
            .map(cf => Endpoint((), E2TraceProtocols.ClockFacts(cf)))
        }
        parameters { edge =>
          val a = edge(axi)
          for
            _ <- Either.cond(a.addressBits == 32 && a.dataBits == 32, (), s"DitDahE2Platform requires 32-bit AXI4-Lite, got ${a.addressBits}/${a.dataBits}")
          yield cfg.platform
        }
        (
          clock = clock,
          reset = reset,
          dmi = dmi,
          jtag = jtag,
          tick = tick,
          meip = meip,
          transmit = transmit,
          axi = axi,
          retire = retire,
          interrupt = interrupt,
          mulDiv = mulDiv,
          status = status,
          timer = timer
        )
      }

      val router = generator(routerDef) {
        val clock = inward(ClockProtocol).fixed(Endpoint((), sysClk))
        val reset = inward(ResetProtocol).fixed(Endpoint(rstShape, sysRst))
        val cpu = inward(Axi4LiteProtocol)
        val mem = outward(Axi4LiteProtocol)
        val periph = outward(Axi4LiteProtocol)

        val memPort = mem.derive(cpu)(Axi4LiteProtocol.forwardMaster)
        val periphPort = periph.derive(cpu)(Axi4LiteProtocol.forwardMaster)
        val cpuPort = cpu.derive((memPort, periphPort)) { case (m, p) =>
          Axi4LiteProtocol.mergeSlaveFacts(axiShape, sysClk, sysRst, Seq(m, p), internalRegions)
        }
        parameters { edge =>
          val c = edge(cpuPort)
          val pRegs = edge(periphPort).regions
          val mRegs = edge(memPort).regions
          for
            _ <- Either.cond(pRegs.size == 1, (), s"router expects exactly 1 peripheral region, got ${pRegs.size}")
            _ <- Either.cond(mRegs.nonEmpty, (), "router expects at least 1 memory region")
          yield DitDahE2AxiLiteRouterParameter(
            addressBits = c.addressBits,
            dataBits = c.dataBits,
            periphRegion = pRegs.head,
            memRegions = mRegs,
            enableFormalLayers = cfg.platform.core.enableFormalLayers
          )
        }
        (clock = clock, reset = reset, cpu = cpuPort, mem = memPort, periph = periphPort)
      }

      val periph = generator(periphDef) {
        val clock = inward(ClockProtocol).fixed(Endpoint((), periphClk))
        val reset = inward(ResetProtocol).fixed(Endpoint(rstShape, periphRst))
        val axi = inward(Axi4LiteProtocol).fixed(
          Endpoint(axiShape, Axi4LiteProtocol.SlaveFacts(periphClk, periphRst, Vector(periphRegion)))
        )
        val irq = outward(InterruptProtocol).derive((clock, reset)) { case (c, r) =>
          (c.facts, r.facts) match
            case (Some(cf), Some(rf)) =>
              Right(Endpoint(1, InterruptProtocol.SourceFacts(cf, rf, trigger = cfg.periphIrqTrigger)))
            case _ => Left("peripheral IRQ requires bound clock and reset domain facts")
        }
        parameters { edge =>
          val a = edge(axi)
          for
            _ <- Either.cond(a.regions.size == 1, (), s"peripheral expects exactly 1 address region, got ${a.regions.size}")
          yield DitDahE2AxiLiteIrqPeriphParameter(
            addressBits = a.addressBits,
            dataBits = a.dataBits,
            baseAddress = a.regions.head.base.toLong
          )
        }
        (clock = clock, reset = reset, axi = axi, irq = irq)
      }

      // Clock and reset distribution
      platform.clock <-- clkDist.platform
      router.clock <-- clkDist.router
      periph.clock <-- clkDist.periph

      platform.reset <-- rstDist.platform
      router.reset <-- rstDist.router
      periph.reset <-- rstDist.periph

      // AXI4-Lite interconnect
      router.cpu <-- platform.axi
      periph.axi <-- router.periph

      // Interrupt wiring
      platform.meip <-- periph.irq

      // Top-level boundaries
      val clockBoundary = clkDist.in.boundary(Endpoint((), sysClk))(using name = "clock")
      val resetBoundary = rstDist.in.boundary(Endpoint(rstShape, sysRst))(using name = "reset")
      val tickBoundary = platform.tick.boundary(
        Endpoint((), PulseProtocol.Facts(sysClk, sysRst, Some(cfg.tickRateHz)))
      )(using name = "tick")
      val jtagBoundary = (for j <- platform.jtag; tck <- jtagClkOpt yield
        j.boundary(
          Endpoint((), JtagProtocol.HostFacts(tck, cfg.platform.core.jtagIdcode))
        )(using name = "jtag")).toVector
      val dmiBoundary = platform.dmi.map { d =>
        d.boundary(Endpoint((), E2TraceProtocols.ClockFacts(sysClk)))(using name = "dmi")
      }.toVector
      val memBoundary = router.mem.boundary(
        Endpoint(memAxiShape, Axi4LiteProtocol.SlaveFacts(sysClk, sysRst, memRegions))
      )(using name = "mem")
      val transmitBoundary = platform.transmit.boundary(
        Endpoint(8, StreamProtocol.Facts(sysClk, sysRst))
      )(using name = "transmit")
      val retireBoundary = platform.retire.boundary(
        Endpoint((), E2TraceProtocols.ClockFacts(sysClk))
      )(using name = "retire")
      val interruptBoundary = platform.interrupt.boundary(
        Endpoint((), E2TraceProtocols.ClockFacts(sysClk))
      )(using name = "interrupt")
      val mulDivBoundary = platform.mulDiv.boundary(
        Endpoint((), E2TraceProtocols.ClockFacts(sysClk))
      )(using name = "mulDiv")
      val statusBoundary = platform.status.boundary(
        Endpoint((), E2TraceProtocols.ClockFacts(sysClk))
      )(using name = "status")
      val timerBoundary = platform.timer.boundary(
        Endpoint((), E2TraceProtocols.ClockFacts(sysClk))
      )(using name = "timer")

      DitDahE2SynthekePlatformPorts(
        clockBoundary,
        resetBoundary,
        tickBoundary,
        jtagBoundary,
        dmiBoundary,
        memBoundary,
        transmitBoundary,
        retireBoundary,
        interruptBoundary,
        mulDivBoundary,
        statusBoundary,
        timerBoundary
      )
    }

  def exportSpec(
    cfg: DitDahE2SynthekePlatformConfig,
    resolved: ResolvedDesign[DitDahE2SynthekePlatformPorts]
  ): ujson.Obj =
    val memEdge = resolved.edge(_.mem).value
    ujson.Obj(
      "topModule" -> ujson.Str(cfg.moduleName),
      "clockHz" -> ujson.Num(cfg.clockHz.toDouble),
      "tickRateHz" -> ujson.Num(cfg.tickRateHz.toDouble),
      "axi4Lite" -> ujson.Obj(
        "addressBits" -> ujson.Num(memEdge.addressBits),
        "dataBits" -> ujson.Num(memEdge.dataBits)
      ),
      "hasJtag" -> ujson.Bool(resolved.ports.jtag.nonEmpty),
      "hasDmi" -> ujson.Bool(resolved.ports.dmi.nonEmpty),
      "memoryMap" -> writeJs(
        memEdge.regions ++ Vector(cfg.resolvedPeriphRegion) ++ cfg.resolvedInternalRegions
      ),
      "topology" -> writeJs(resolved.spec),
      "domains" -> Export.domains(resolved),
      "edges" -> ujson.Arr.from(resolved.edges.map(writeJs(_))),
      "plan" -> Export.plan(resolved),
      "generators" -> ujson.Arr.from(resolved.generatorModules.map(writeJs(_))),
      "platformParameter" -> writeJs(cfg.platform)
    )

object DitDahE2SynthekePlatformMain:
  private def usage(): Nothing =
    throw IllegalArgumentException(
      "Usage: syntheke-ditdah-e2 [--parameters platform.json] [--clock-hz HZ] [--tick-hz HZ] " +
        "[--enable-jtag] [--jtag-idcode N] [--mode negotiate|elaborate] " +
        "[--negative-test axi-width-mismatch|address-overlap|clock-domain-mismatch|irq-trigger-mismatch|jtag-tck-mismatch] " +
        "[--output dir]"
    )

  def main(args: Array[String]): Unit =
    var paramPath = Option.empty[Path]
    var clockHz = 50000000L
    var tickRateHz = 1000000L
    var enableJtag = false
    var jtagIdcodeOpt = Option.empty[Long]
    var mode = "elaborate"
    var negativeTest = Option.empty[String]
    var outputDir = Path.of("result", "syntheke-platform")

    var i = 0
    while i < args.length do
      args(i) match
        case "--parameters" if i + 1 < args.length =>
          paramPath = Some(Path.of(args(i + 1))); i += 2
        case "--clock-hz" if i + 1 < args.length =>
          clockHz = args(i + 1).toLong; i += 2
        case "--tick-hz" if i + 1 < args.length =>
          tickRateHz = args(i + 1).toLong; i += 2
        case "--enable-jtag" =>
          enableJtag = true; i += 1
        case "--jtag-idcode" if i + 1 < args.length =>
          val raw = args(i + 1)
          jtagIdcodeOpt = Some(if raw.startsWith("0x") || raw.startsWith("0X") then java.lang.Long.parseUnsignedLong(raw.drop(2), 16) else raw.toLong)
          i += 2
        case "--mode" if i + 1 < args.length =>
          mode = args(i + 1); i += 2
        case "--negative-test" if i + 1 < args.length =>
          negativeTest = Some(args(i + 1)); i += 2
        case "--output" if i + 1 < args.length =>
          outputDir = Path.of(args(i + 1)); i += 2
        case _ => usage()

    val loadedPlatform = paramPath match
      case Some(path) => upickle.default.read[PlatformParameters](Files.readString(path))
      case None =>
        PlatformParameters(
          core = Parameters(),
          romBase = 0x00000000L, romSize = 0x00010000L,
          ramBase = 0x20000000L, ramSize = 0x00010000L,
          consoleBase = 0x10000000L, consoleSize = 0x00001000L,
          timerBase = 0x10001000L, timerSize = 0x00001000L
        )
    val jtagIdcode = jtagIdcodeOpt.orElse(loadedPlatform.core.jtagIdcode).getOrElse(0xe2000001L)
    val basePlatform =
      if enableJtag then
        loadedPlatform.copy(core = loadedPlatform.core.copy(enableDebug = true, enableJtag = true, jtagIdcode = Some(jtagIdcode)))
      else if jtagIdcodeOpt.isDefined then
        loadedPlatform.copy(core = loadedPlatform.core.copy(jtagIdcode = jtagIdcodeOpt))
      else loadedPlatform

    val baseCfg = DitDahE2SynthekePlatformConfig(
      platform = basePlatform,
      clockHz = clockHz,
      tickRateHz = tickRateHz
    )

    val cfg = negativeTest match
      case None => baseCfg
      case Some("axi-width-mismatch") =>
        baseCfg.copy(memBoundaryDataBits = Some(64))
      case Some("address-overlap") =>
        baseCfg.copy(periphRegion = Some(AddressRange("irq_periph", BigInt(basePlatform.ramBase), BigInt("1000", 16))))
      case Some("clock-domain-mismatch") =>
        baseCfg.copy(periphSeparateClockHz = Some(25000000L))
      case Some("irq-trigger-mismatch") =>
        baseCfg.copy(periphIrqTrigger = IrqTrigger.EdgeRising)
      case Some("jtag-tck-mismatch") =>
        val jtagCore = basePlatform.core.copy(enableDebug = true, enableJtag = true, jtagIdcode = Some(jtagIdcode))
        baseCfg.copy(platform = basePlatform.copy(core = jtagCore), jtagTckHz = 25000000L, jtagMaxTckHz = 10000000L)
      case Some(other) =>
        throw IllegalArgumentException(s"Unknown negative test: $other")

    val resolved = DitDahE2SynthekePlatform.build(cfg).negotiate
    require(
      resolved.pendingConnections.isEmpty,
      s"Unresolved pending connections: ${resolved.pendingConnections.map(_.checks.mkString("; ")).mkString(", ")}"
    )

    val outPath = outputDir.toAbsolutePath.normalize()
    Files.createDirectories(outPath)
    val specJson = DitDahE2SynthekePlatform.exportSpec(cfg, resolved)
    Files.writeString(outPath.resolve("syntheke_spec.json"), ujson.write(specJson, indent = 2) + "\n")

    if mode == "elaborate" then
      val mlirDir = os.Path(outPath.resolve("mlirbc"))
      os.makeDir.all(mlirDir)
      val units = os.dynamicPwd.withValue(mlirDir)(Elaborator.elaborate(Seq(resolved)))
      println(s"Elaborated ${units.size} Syntheke unit(s) into $outPath")
    else if mode == "negotiate" then
      println(s"Negotiated ${cfg.moduleName} into ${outPath.resolve("syntheke_spec.json")}")
    else
      usage()
