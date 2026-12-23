// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

@generator
object Pmp extends Generator[Parameters, UnitLayers, PmpIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2Pmp"
  def architecture(p: Parameters) =
    val io = summon[Interface[PmpIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)
    val configs = Seq.fill(16)(RegInit(0.U(8)))
    val addresses = Seq.fill(16)(RegInit(0.U(30)))
    io.implemented := false.B
    io.readData := 0.U(32)
    io.writeMask := 0.U(32)
    io.writtenData := 0.U(32)
    for group <- 0 until 4 do
      when(io.address === (0x3a0 + group).U(12)) {
        io.implemented := true.B
        io.readData := (configs(group * 4 + 3).asBits ## configs(group * 4 + 2).asBits ##
          configs(group * 4 + 1).asBits ## configs(group * 4).asBits).asUInt
        val written = (0 until 4).map { lane =>
          val index = group * 4 + lane
          val value = io.writeData.asBits.bits(lane * 8 + 7, lane * 8)
          val stored = (value.bit(7).asBits ## 0.B(2) ## value.bits(4, 2) ##
            (value.bit(1) & value.bit(0)).asBits ## value.bit(0).asBits).asUInt
          val enabled = io.commitWrite & !configs(index).asBits.bit(7)
          when(enabled) { configs(index) := stored }
          (enabled.?(0x9f.B(8), 0.B(8)), enabled.?(stored, configs(index)).asBits)
        }
        io.writeMask := written.reverse.map(_._1).reduce(_ ## _).asUInt
        io.writtenData := written.reverse.map(_._2).reduce(_ ## _).asUInt
      }
    for index <- 0 until 16 do
      val nextTorLock = if index == 15 then false.B else
        configs(index + 1).asBits.bit(7) & (configs(index + 1).asBits.bits(4, 3) === 1.B(2))
      when(io.address === (0x3b0 + index).U(12)) {
        io.implemented := true.B
        io.readData := (0.B(2) ## addresses(index).asBits).asUInt
        io.writtenData := io.readData
        when(io.commitWrite & !configs(index).asBits.bit(7) & !nextTorLock) {
          addresses(index) := io.writeData.asBits.bits(29, 0).asUInt
          io.writeMask := 0x3fffffff.U(32)
          io.writtenData := (0.B(2) ## io.writeData.asBits.bits(29, 0)).asUInt
        }
      }

    val ranges = (0 until 16).map { index =>
      val mode = configs(index).asBits.bits(4, 3)
      val address = addresses(index).asBits
      val maskBits = (0 until 30).map { bit =>
        if bit == 0 then true.B else (0 until bit).map(position => address.bit(position)).reduce(_ & _)
      }
      val mask = maskBits.reverse.map[Referable[Bits]](_.asBits).reduce(_ ## _)
      val napotLower = (0.B(1) ## (address & ~mask) ## 0.B(2)).asUInt
      val napotUpper = (0.B(1) ## (address | mask) ## 0.B(2)).asUInt + 4.U(33)
      val word = (0.B(1) ## address ## 0.B(2)).asUInt
      val previous = if index == 0 then 0.U(33) else
        (0.B(1) ## addresses(index - 1).asBits ## 0.B(2)).asUInt
      val lower = (mode === 1.B(2)).?(previous, (mode === 2.B(2)).?(word, napotLower))
      val upper = (mode === 1.B(2)).?(word, (mode === 2.B(2)).?(word + 4.U(33), napotUpper))
      (mode =/= 0.B(2), lower, upper)
    }
    for query <- Seq(io.instruction, io.data) do
      val begin = (0.B(1) ## query.address.asBits).asUInt
      val count = (query.size === 0.U(2)).?(1.U(33), (query.size === 1.U(2)).?(2.U(33), 4.U(33)))
      val end = begin + count
      val valid = (query.size =/= 3.U(2)) & ((query.kind =/= 3.U(2)) | (if p.enableA then true.B else false.B)) & (end <= 0x100000000L.U(33))
      val permitted = Wire(Bool())
      permitted := query.machine
      // A partial match denies even an unlocked M access.
      for index <- (0 until 16).reverse do
        val (active, lower, upper) = ranges(index)
        val overlap = active & (lower < upper) & (begin < upper) & (end > lower)
        val complete = (begin >= lower) & (end <= upper)
        val config = configs(index).asBits
        val permission = (query.kind === 0.U(2)).?(config.bit(0),
          (query.kind === 1.U(2)).?(config.bit(1),
            (query.kind === 2.U(2)).?(config.bit(2), config.bit(0) & config.bit(1))))
        when(overlap) { permitted := complete & ((query.machine & !config.bit(7)) | permission) }
      query.allowed := valid & permitted
    if p.protectedMode && p.iCacheBytes > 0 then
      val lineBegin = (0.B(1) ## io.instruction.address.asBits.bits(31, 4) ## 0.B(4)).asUInt
      val lineEnd = lineBegin + 16.U(33)
      val linePermitted = Wire(Bool())
      linePermitted := io.instruction.machine
      for index <- (0 until 16).reverse do
        val (active, lower, upper) = ranges(index)
        val overlap = active & (lower < upper) & (lineBegin < upper) & (lineEnd > lower)
        val complete = (lineBegin >= lower) & (lineEnd <= upper)
        val config = configs(index).asBits
        when(overlap) { linePermitted := complete & ((io.instruction.machine & !config.bit(7)) | config.bit(2)) }
      io.instructionLineAllowed.get := (lineEnd <= 0x100000000L.U(33)) & linePermitted
    DitDahE2Formal.safety(p.enableFormalLayers) {
      for index <- 0 until 16 do
        val prevCfg = RegInit(0.U(8))
        val prevLocked = prevCfg.asBits.bit(7)
        prevCfg := configs(index)
        DitDahE2Formal.assertActive(!prevLocked | (configs(index) === prevCfg), s"pmp_locked_cfg_immutable_$index")
      val allOff = configs.map(c => c.asBits.bits(4, 3) === 0.B(2)).reduce(_ & _)
      for (query, qname) <- Seq((io.instruction, "instr"), (io.data, "data")) do
        val begin = (0.B(1) ## query.address.asBits).asUInt
        val count = (query.size === 0.U(2)).?(1.U(33), (query.size === 1.U(2)).?(2.U(33), 4.U(33)))
        val end = begin + count
        val valid = (query.size =/= 3.U(2)) & ((query.kind =/= 3.U(2)) | (if p.enableA then true.B else false.B)) & (end <= 0x100000000L.U(33))
        DitDahE2Formal.assertActive(!(allOff & valid) | (query.allowed === query.machine), s"pmp_all_off_default_$qname")
      if p.protectedMode && p.iCacheBytes > 0 then
        val instrCount5 = (io.instruction.size === 0.U(2)).?(1.U(5), (io.instruction.size === 1.U(2)).?(2.U(5), 4.U(5)))
        val instrEndInLine = (0.B(1) ## io.instruction.address.asBits.bits(3, 0)).asUInt + instrCount5
        val instrInLine = (io.instruction.kind === 2.U(2)) & (io.instruction.size =/= 3.U(2)) & (instrEndInLine <= 16.U(5))
        DitDahE2Formal.assertActive(
          !(io.instructionLineAllowed.get & instrInLine) | io.instruction.allowed,
          "pmp_line_allowed_implies_in_line_instr_allowed"
        )
    }
    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(io.instruction.allowed, "pmp_instr_allowed")
      DitDahE2Formal.coverActive(!io.instruction.allowed, "pmp_instr_denied")
      DitDahE2Formal.coverActive(io.data.allowed, "pmp_data_allowed")
      DitDahE2Formal.coverActive(!io.data.allowed, "pmp_data_denied")
      DitDahE2Formal.coverActive(configs(0).asBits.bit(7), "pmp_entry0_locked")
      if p.protectedMode && p.iCacheBytes > 0 then
        DitDahE2Formal.coverActive(
          io.instruction.allowed & !io.instructionLineAllowed.get,
          "pmp_line_partially_allowed"
        )
    }
