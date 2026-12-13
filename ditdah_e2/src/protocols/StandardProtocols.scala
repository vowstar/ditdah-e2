// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package com.vowstar.ditdah.protocol

import me.jiuyang.stdlib.*
import me.jiuyang.syntheke.*
import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.valuetpe.*
import upickle.default.{ReadWriter, Writer}

class ClockBundle extends Bundle:
  val clock: BundleField[Clock] = Aligned(Clock())

class ResetBundle extends Bundle:
  val reset: BundleField[Reset] = Aligned(Reset())

class Axi4LiteAw(addressBits: Int = 32) extends Bundle:
  val addr: BundleField[UInt] = Aligned(UInt(addressBits))
  val prot: BundleField[UInt] = Aligned(UInt(3))

class Axi4LiteAr(addressBits: Int = 32) extends Bundle:
  val addr: BundleField[UInt] = Aligned(UInt(addressBits))
  val prot: BundleField[UInt] = Aligned(UInt(3))

class Axi4LiteW(dataBits: Int = 32) extends Bundle:
  val data: BundleField[UInt] = Aligned(UInt(dataBits))
  val strb: BundleField[UInt] = Aligned(UInt(dataBits / 8))

class Axi4LiteB extends Bundle:
  val resp: BundleField[UInt] = Aligned(UInt(2))

class Axi4LiteR(dataBits: Int = 32) extends Bundle:
  val data: BundleField[UInt] = Aligned(UInt(dataBits))
  val resp: BundleField[UInt] = Aligned(UInt(2))

class Axi4LiteBundle(addressBits: Int = 32, dataBits: Int = 32) extends Bundle:
  require(addressBits >= 12 && addressBits <= 64, s"AXI4-Lite addressBits must be in [12, 64], got $addressBits")
  require(dataBits == 32 || dataBits == 64, s"AXI4-Lite dataBits must be 32 or 64, got $dataBits")
  val aw: BundleField[DecoupledIO[Axi4LiteAw]] = Aligned(Decoupled(new Axi4LiteAw(addressBits)))
  val w:  BundleField[DecoupledIO[Axi4LiteW]]  = Aligned(Decoupled(new Axi4LiteW(dataBits)))
  val b:  BundleField[DecoupledIO[Axi4LiteB]]  = Flipped(Decoupled(new Axi4LiteB))
  val ar: BundleField[DecoupledIO[Axi4LiteAr]] = Aligned(Decoupled(new Axi4LiteAr(addressBits)))
  val r:  BundleField[DecoupledIO[Axi4LiteR]]  = Flipped(Decoupled(new Axi4LiteR(dataBits)))

class IrqLinesBundle(linesCount: Int) extends Bundle:
  require(linesCount > 0, s"IRQ linesCount must be positive, got $linesCount")
  val lines: BundleField[UInt] = Aligned(UInt(linesCount))

class PulseBundle extends Bundle:
  val tick: BundleField[Bool] = Aligned(Bool())

class JtagBundle extends Bundle:
  val tck:       BundleField[Clock] = Aligned(Clock())
  val trstN:     BundleField[Bool]  = Aligned(Bool())
  val tms:       BundleField[Bool]  = Aligned(Bool())
  val tdi:       BundleField[Bool]  = Aligned(Bool())
  val tdo:       BundleField[Bool]  = Flipped(Bool())
  val tdoEnable: BundleField[Bool]  = Flipped(Bool())

final case class AddressRange(name: String, base: BigInt, size: BigInt):
  def end: BigInt = base + size
  def overlaps(other: AddressRange): Boolean =
    size > 0 && other.size > 0 && base < other.end && other.base < end

object AddressRange:
  given ReadWriter[AddressRange] = upickle.default.readwriter[ujson.Value].bimap[AddressRange](
    r => ujson.Obj(
      "name" -> ujson.Str(r.name),
      "base" -> ujson.Str(f"0x${r.base}%x"),
      "size" -> ujson.Str(f"0x${r.size}%x")
    ),
    v =>
      val o = v.obj
      def parseHexOrDec(x: ujson.Value): BigInt = x match
        case ujson.Str(s) if s.startsWith("0x") || s.startsWith("0X") => BigInt(s.drop(2), 16)
        case ujson.Str(s) => BigInt(s)
        case ujson.Num(n) => BigInt(n.toLong)
        case other => upickle.default.read[BigInt](other)
      AddressRange(o("name").str, parseHexOrDec(o("base")), parseHexOrDec(o("size")))
  )

object ClockDomain extends DomainKind("clock"):
  final case class Properties(frequencyHz: Long) extends DomainProperties derives Writer

object ResetDomain extends DomainKind("reset"):
  final case class Properties(
    activeHigh: Boolean,
    synchronous: Boolean,
    clock: DomainRef[ClockDomain.type]
  ) extends DomainProperties derives Writer

  override def mapDomains(properties: Properties)(f: DomainMap): Properties =
    properties.copy(clock = f(properties.clock))

object ClockProtocol extends Protocol:
  type ClockRef = DomainRef[ClockDomain.type]

  final case class EdgeValue(frequencyHz: Option[Long]) derives Writer

  type Down = Endpoint[Unit, ClockRef]
  type Up   = Endpoint[Unit, ClockRef]
  type Edge = EdgeValue

  def negotiate(down: Down, up: Up, check: Protocol.Check): Edge =
    for d <- down.facts do
      check(d.properties.map(_.frequencyHz > 0L), s"clock frequency must be positive on $d")
    for u <- up.facts do
      check(u.properties.map(_.frequencyHz > 0L), s"clock frequency must be positive on $u")
    for d <- down.facts; u <- up.facts do
      check(
        for _ <- d.properties; _ <- u.properties yield d == u,
        s"clock domain mismatch: source $d vs sink $u"
      )
    val freq = down.facts.flatMap(_.properties).orElse(up.facts.flatMap(_.properties)).map(_.frequencyHz)
    EdgeValue(freq)

  override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap): (Down, Up, Edge) =
    (down.map(identity, f(_)), up.map(identity, f(_)), edge)

  def portType(edge: Edge): ProtocolInterface.Bundle =
    ProtocolInterface.Bundle(Vector(ProtocolInterface.Field("clock", ProtocolInterface.Clock)))

object ResetProtocol extends Protocol:
  type ResetRef = DomainRef[ResetDomain.type]

  final case class Shape(activeHigh: Boolean = true, synchronous: Boolean = true) derives Writer
  final case class EdgeValue(
    activeHigh: Boolean,
    synchronous: Boolean,
    releaseClockHz: Option[Long]
  ) derives Writer

  type Down = Endpoint[Shape, ResetRef]
  type Up   = Endpoint[Shape, ResetRef]
  type Edge = EdgeValue

  def negotiate(down: Down, up: Up, check: Protocol.Check): Edge =
    check(down.params == up.params, s"reset shape mismatch: ${down.params} vs ${up.params}")
    for r <- down.facts ++ up.facts do
      check(
        r.properties.map(p => p.activeHigh == down.params.activeHigh && p.synchronous == down.params.synchronous),
        s"reset polarity/sync mismatch on $r"
      )
      check(
        r.properties.flatMap(_.clock.properties).map(_.frequencyHz > 0L),
        s"reset release clock frequency must be positive on $r"
      )
    for d <- down.facts; u <- up.facts do
      check(
        for _ <- d.properties; _ <- u.properties yield d == u,
        s"reset domain mismatch: source $d vs sink $u"
      )
    val relFreq = down.facts.orElse(up.facts).flatMap(_.properties).flatMap(_.clock.properties).map(_.frequencyHz)
    EdgeValue(down.params.activeHigh, down.params.synchronous, relFreq)

  override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap): (Down, Up, Edge) =
    (down.map(identity, f(_)), up.map(identity, f(_)), edge)

  def portType(edge: Edge): ProtocolInterface.Bundle =
    ProtocolInterface.Bundle(Vector(ProtocolInterface.Field("reset", ProtocolInterface.Reset)))

object Axi4LiteProtocol extends Protocol:
  type ClockRef = DomainRef[ClockDomain.type]
  type ResetRef = DomainRef[ResetDomain.type]

  val validDataBits: Set[Int] = Set(32, 64)

  final case class Shape(
    addressBits: Int = 32,
    dataBits: Int = 32
  ) derives Writer

  final case class MasterFacts(
    clock: ClockRef,
    reset: ResetRef
  ) derives Writer

  final case class SlaveFacts(
    clock: ClockRef,
    reset: ResetRef,
    regions: Vector[AddressRange]
  ) derives Writer

  final case class EdgeValue(
    addressBits: Int,
    dataBits: Int,
    regions: Vector[AddressRange]
  ) derives Writer

  type Down = Endpoint[Shape, MasterFacts]
  type Up   = Endpoint[Shape, SlaveFacts]
  type Edge = EdgeValue

  def mergeAddressRanges(lists: Seq[Vector[AddressRange]]): Vector[AddressRange] =
    lists.iterator.flatten.toVector

  def mergeSlaveFacts(
    shape: Shape,
    clock: ClockRef,
    reset: ResetRef,
    slaves: Seq[Up],
    extraRegions: Vector[AddressRange] = Vector.empty
  ): Either[String, Up] =
    slaves.find(_.params != shape) match
      case Some(bad) =>
        Left(s"AXI4-Lite slave shape mismatch during merge: expected $shape, got ${bad.params}")
      case None =>
        val facts = slaves.flatMap(_.facts)
        facts.find(_.clock != clock) match
          case Some(bad) =>
            Left(s"AXI4-Lite slave clock domain mismatch during merge: expected $clock, got ${bad.clock}")
          case None =>
            facts.find(_.reset != reset) match
              case Some(bad) =>
                Left(s"AXI4-Lite slave reset domain mismatch during merge: expected $reset, got ${bad.reset}")
              case None =>
                if facts.isEmpty && extraRegions.isEmpty then
                  Right(Endpoint.open(shape))
                else
                  val regions = mergeAddressRanges(facts.map(_.regions) :+ extraRegions)
                  Right(Endpoint(shape, SlaveFacts(clock, reset, regions)))

  def forwardMaster(master: Down): Either[String, Down] = Right(master)

  def negotiate(down: Down, up: Up, check: Protocol.Check): Edge =
    val m = down.params
    val s = up.params
    check(m.addressBits >= 12 && m.addressBits <= 64, s"AXI4-Lite address width ${m.addressBits} out of [12, 64]")
    check(m.addressBits == s.addressBits, s"AXI4-Lite address width mismatch: master ${m.addressBits} vs slave ${s.addressBits}")
    check(validDataBits.contains(m.dataBits), s"unsupported AXI4-Lite data width ${m.dataBits}")
    check(m.dataBits == s.dataBits, s"AXI4-Lite data width mismatch: master ${m.dataBits} vs slave ${s.dataBits}")

    for mf <- down.facts do
      check(
        for rp <- mf.reset.properties; _ <- mf.clock.properties yield rp.clock == mf.clock,
        s"AXI4-Lite master reset ${mf.reset} is not synchronized to clock ${mf.clock}"
      )
    for sf <- up.facts do
      check(
        for rp <- sf.reset.properties; _ <- sf.clock.properties yield rp.clock == sf.clock,
        s"AXI4-Lite slave reset ${sf.reset} is not synchronized to clock ${sf.clock}"
      )

    for mf <- down.facts; sf <- up.facts do
      check(
        for _ <- mf.clock.properties; _ <- sf.clock.properties yield mf.clock == sf.clock,
        s"AXI4-Lite clock domain mismatch: master ${mf.clock} vs slave ${sf.clock}"
      )
      check(
        for _ <- mf.reset.properties; _ <- sf.reset.properties yield mf.reset == sf.reset,
        s"AXI4-Lite reset domain mismatch: master ${mf.reset} vs slave ${sf.reset}"
      )

    val addrLimitOpt = Option.when(m.addressBits >= 12 && m.addressBits <= 64)(BigInt(1) << m.addressBits)
    val regions = up.facts.map(_.regions).getOrElse(Vector.empty)
    for r <- regions do
      check(r.size > 0, s"AXI4-Lite region '${r.name}' must have positive size")
      for addrLimit <- addrLimitOpt do
        check(
          r.base >= 0 && r.end <= addrLimit,
          f"AXI4-Lite region '${r.name}' [0x${r.base}%x, 0x${r.end}%x) exceeds ${m.addressBits}-bit address space"
        )
    for i <- regions.indices; j <- (i + 1) until regions.size do
      val a = regions(i)
      val b = regions(j)
      check(
        !a.overlaps(b),
        f"overlapping AXI4-Lite address regions '${a.name}' [0x${a.base}%x, 0x${a.end}%x) and '${b.name}' [0x${b.base}%x, 0x${b.end}%x)"
      )

    EdgeValue(addressBits = m.addressBits, dataBits = m.dataBits, regions = regions)

  override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap): (Down, Up, Edge) =
    (
      down.map(identity, m => m.copy(clock = f(m.clock), reset = f(m.reset))),
      up.map(identity, s => s.copy(clock = f(s.clock), reset = f(s.reset))),
      edge
    )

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
    val axiAddr = Bundle(
      Vector(
        Field("addr", UInt(edge.addressBits)),
        Field("prot", UInt(3))
      )
    )
    val axiWrite = Bundle(
      Vector(
        Field("data", UInt(edge.dataBits)),
        Field("strb", UInt(edge.dataBits / 8))
      )
    )
    val axiResp = Bundle(
      Vector(
        Field("resp", UInt(2))
      )
    )
    val axiRead = Bundle(
      Vector(
        Field("data", UInt(edge.dataBits)),
        Field("resp", UInt(2))
      )
    )
    Bundle(
      Vector(
        Field("aw", decoupled(axiAddr)),
        Field("w", decoupled(axiWrite)),
        Field("b", decoupled(axiResp), flipped = true),
        Field("ar", decoupled(axiAddr)),
        Field("r", decoupled(axiRead), flipped = true)
      )
    )

enum IrqTrigger derives CanEqual:
  case LevelHigh, LevelLow, EdgeRising, EdgeFalling

object IrqTrigger:
  given Writer[IrqTrigger] = upickle.default.writer[String].comap(_.toString)

object InterruptProtocol extends Protocol:
  type ClockRef = DomainRef[ClockDomain.type]
  type ResetRef = DomainRef[ResetDomain.type]

  final case class SourceFacts(
    clock: ClockRef,
    reset: ResetRef,
    trigger: IrqTrigger = IrqTrigger.LevelHigh
  ) derives Writer

  final case class SinkFacts(
    clock: ClockRef,
    reset: ResetRef,
    acceptedTriggers: Set[IrqTrigger] = Set(IrqTrigger.LevelHigh)
  ) derives Writer

  final case class EdgeValue(lines: Int, trigger: IrqTrigger) derives Writer

  type Down = Endpoint[Int, SourceFacts]
  type Up   = Endpoint[Int, SinkFacts]
  type Edge = EdgeValue

  def negotiate(down: Down, up: Up, check: Protocol.Check): Edge =
    check(down.params > 0 && down.params == up.params, s"IRQ width mismatch: source ${down.params} vs sink ${up.params}")
    for sf <- down.facts do
      check(
        for rp <- sf.reset.properties; _ <- sf.clock.properties yield rp.clock == sf.clock,
        s"IRQ source reset ${sf.reset} is not synchronized to clock ${sf.clock}"
      )
    for kf <- up.facts do
      check(kf.acceptedTriggers.nonEmpty, "IRQ sink must accept at least one trigger mode")
      check(
        for rp <- kf.reset.properties; _ <- kf.clock.properties yield rp.clock == kf.clock,
        s"IRQ sink reset ${kf.reset} is not synchronized to clock ${kf.clock}"
      )
    for sf <- down.facts; kf <- up.facts do
      check(
        for _ <- sf.clock.properties; _ <- kf.clock.properties yield sf.clock == kf.clock,
        s"IRQ clock domain mismatch: source ${sf.clock} vs sink ${kf.clock}"
      )
      check(
        for _ <- sf.reset.properties; _ <- kf.reset.properties yield sf.reset == kf.reset,
        s"IRQ reset domain mismatch: source ${sf.reset} vs sink ${kf.reset}"
      )
      check(
        kf.acceptedTriggers.contains(sf.trigger),
        s"IRQ trigger mismatch: source ${sf.trigger} not accepted by sink (${kf.acceptedTriggers.mkString(", ")})"
      )
    val trigger = down.facts.map(_.trigger)
      .orElse(up.facts.flatMap(_.acceptedTriggers.headOption))
      .getOrElse(IrqTrigger.LevelHigh)
    EdgeValue(down.params, trigger)

  override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap): (Down, Up, Edge) =
    (
      down.map(identity, s => s.copy(clock = f(s.clock), reset = f(s.reset))),
      up.map(identity, k => k.copy(clock = f(k.clock), reset = f(k.reset))),
      edge
    )

  def portType(edge: Edge): ProtocolInterface.Bundle =
    ProtocolInterface.Bundle(Vector(ProtocolInterface.Field("lines", ProtocolInterface.UInt(edge.lines))))

object PulseProtocol extends Protocol:
  type ClockRef = DomainRef[ClockDomain.type]
  type ResetRef = DomainRef[ResetDomain.type]

  final case class Facts(
    clock: ClockRef,
    reset: ResetRef,
    rateHz: Option[Long] = None
  ) derives Writer

  final case class EdgeValue(rateHz: Option[Long]) derives Writer

  type Down = Endpoint[Unit, Facts]
  type Up   = Endpoint[Unit, Facts]
  type Edge = EdgeValue

  def negotiate(down: Down, up: Up, check: Protocol.Check): Edge =
    for f <- down.facts ++ up.facts do
      for rate <- f.rateHz do
        check(rate > 0L, s"pulse rate must be positive, got $rate")
        check(
          f.clock.properties.map(_.frequencyHz >= rate),
          s"pulse rate $rate Hz exceeds clock domain frequency on ${f.clock}"
        )
      check(
        for rp <- f.reset.properties; _ <- f.clock.properties yield rp.clock == f.clock,
        s"pulse reset ${f.reset} is not synchronized to clock ${f.clock}"
      )
    for d <- down.facts; u <- up.facts do
      check(
        for _ <- d.clock.properties; _ <- u.clock.properties yield d.clock == u.clock,
        s"pulse clock domain mismatch: source ${d.clock} vs sink ${u.clock}"
      )
      check(
        for _ <- d.reset.properties; _ <- u.reset.properties yield d.reset == u.reset,
        s"pulse reset domain mismatch: source ${d.reset} vs sink ${u.reset}"
      )
      for dr <- d.rateHz; ur <- u.rateHz do
        check(dr == ur, s"pulse rate mismatch: source $dr Hz vs sink $ur Hz")
    val rate = down.facts.flatMap(_.rateHz).orElse(up.facts.flatMap(_.rateHz))
    EdgeValue(rate)

  override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap): (Down, Up, Edge) =
    (
      down.map(identity, d => d.copy(clock = f(d.clock), reset = f(d.reset))),
      up.map(identity, u => u.copy(clock = f(u.clock), reset = f(u.reset))),
      edge
    )

  def portType(edge: Edge): ProtocolInterface.Bundle =
    ProtocolInterface.Bundle(Vector(ProtocolInterface.Field("tick", ProtocolInterface.Bool)))

object JtagProtocol extends Protocol:
  type ClockRef = DomainRef[ClockDomain.type]

  final case class HostFacts(
    tck: ClockRef,
    expectedIdcode: Option[Long] = None
  ) derives Writer

  final case class TargetFacts(
    tck: ClockRef,
    maxTckHz: Long,
    idcode: Option[Long] = None
  ) derives Writer

  final case class EdgeValue(
    tckHz: Option[Long],
    idcode: Option[Long]
  ) derives Writer

  type Down = Endpoint[Unit, HostFacts]
  type Up   = Endpoint[Unit, TargetFacts]
  type Edge = EdgeValue

  def negotiate(down: Down, up: Up, check: Protocol.Check): Edge =
    for hf <- down.facts do
      check(hf.tck.properties.map(_.frequencyHz > 0L), s"JTAG host TCK frequency must be positive on ${hf.tck}")
      for id <- hf.expectedIdcode do
        check(id > 0L && id <= 0xffffffffL && (id & 1L) == 1L, f"invalid JTAG expected IDCODE 0x$id%x")
    for tf <- up.facts do
      check(tf.maxTckHz > 0L, s"JTAG target maxTckHz must be positive, got ${tf.maxTckHz}")
      check(tf.tck.properties.map(_.frequencyHz > 0L), s"JTAG target TCK frequency must be positive on ${tf.tck}")
      check(tf.tck.properties.map(_.frequencyHz <= tf.maxTckHz), s"JTAG TCK exceeds target maxTckHz ${tf.maxTckHz}")
      for id <- tf.idcode do
        check(id > 0L && id <= 0xffffffffL && (id & 1L) == 1L, f"invalid JTAG target IDCODE 0x$id%x")
    for hf <- down.facts; tf <- up.facts do
      check(
        for _ <- hf.tck.properties; _ <- tf.tck.properties yield hf.tck == tf.tck,
        s"JTAG TCK clock domain mismatch: host ${hf.tck} vs target ${tf.tck}"
      )
      for expected <- hf.expectedIdcode; actual <- tf.idcode do
        check(expected == actual, f"JTAG IDCODE mismatch: host expects 0x$expected%x vs target 0x$actual%x")
    val tckHz = down.facts.flatMap(_.tck.properties).orElse(up.facts.flatMap(_.tck.properties)).map(_.frequencyHz)
    val idcode = up.facts.flatMap(_.idcode).orElse(down.facts.flatMap(_.expectedIdcode))
    EdgeValue(tckHz, idcode)

  override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap): (Down, Up, Edge) =
    (
      down.map(identity, h => h.copy(tck = f(h.tck))),
      up.map(identity, t => t.copy(tck = f(t.tck))),
      edge
    )

  def portType(edge: Edge): ProtocolInterface.Bundle =
    ProtocolInterface.Bundle(
      Vector(
        ProtocolInterface.Field("tck", ProtocolInterface.Clock),
        ProtocolInterface.Field("trstN", ProtocolInterface.Bool),
        ProtocolInterface.Field("tms", ProtocolInterface.Bool),
        ProtocolInterface.Field("tdi", ProtocolInterface.Bool),
        ProtocolInterface.Field("tdo", ProtocolInterface.Bool, flipped = true),
        ProtocolInterface.Field("tdoEnable", ProtocolInterface.Bool, flipped = true)
      )
    )

object StreamProtocol extends Protocol:
  type ClockRef = DomainRef[ClockDomain.type]
  type ResetRef = DomainRef[ResetDomain.type]

  final case class Facts(clock: ClockRef, reset: ResetRef) derives Writer
  final case class EdgeValue(dataBits: Int) derives Writer

  type Down = Endpoint[Int, Facts]
  type Up   = Endpoint[Int, Facts]
  type Edge = EdgeValue

  def negotiate(down: Down, up: Up, check: Protocol.Check): Edge =
    check(down.params > 0 && down.params == up.params, s"stream width mismatch: source ${down.params} vs sink ${up.params}")
    for f <- down.facts ++ up.facts do
      check(
        for rp <- f.reset.properties; _ <- f.clock.properties yield rp.clock == f.clock,
        s"stream reset ${f.reset} is not synchronized to clock ${f.clock}"
      )
    for d <- down.facts; u <- up.facts do
      check(
        for _ <- d.clock.properties; _ <- u.clock.properties yield d.clock == u.clock,
        s"stream clock domain mismatch: source ${d.clock} vs sink ${u.clock}"
      )
      check(
        for _ <- d.reset.properties; _ <- u.reset.properties yield d.reset == u.reset,
        s"stream reset domain mismatch: source ${d.reset} vs sink ${u.reset}"
      )
    EdgeValue(down.params)

  override def mapDomains(down: Down, up: Up, edge: Edge)(f: DomainMap): (Down, Up, Edge) =
    (
      down.map(identity, d => d.copy(clock = f(d.clock), reset = f(d.reset))),
      up.map(identity, u => u.copy(clock = f(u.clock), reset = f(u.reset))),
      edge
    )

  def portType(edge: Edge): ProtocolInterface.Bundle =
    ProtocolInterface.Bundle(
      Vector(
        ProtocolInterface.Field("ready", ProtocolInterface.Bool, flipped = true),
        ProtocolInterface.Field("valid", ProtocolInterface.Bool),
        ProtocolInterface.Field("bits", ProtocolInterface.UInt(edge.dataBits))
      )
    )
