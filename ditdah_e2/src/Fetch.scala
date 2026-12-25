// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

@generator
object Fetch extends Generator[Parameters, UnitLayers, FetchIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2Fetch"
  def architecture(p: Parameters) =
    val io = summon[Interface[FetchIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)
    val resetPc = if p.enableBootStraps then
      (if p.enableC then (io.resetVector.get.asBits.bits(31, 1) ## 0.B(1)).asUInt
       else (io.resetVector.get.asBits.bits(31, 2) ## 0.B(2)).asUInt)
    else BigInt(p.resetVector).U(32)
    val resetWord = if p.enableBootStraps then (io.resetVector.get.asBits.bits(31, 2) ## 0.B(2)).asUInt
                    else BigInt(p.resetVector & 0xfffffffcL).U(32)
    val assemblyPc = if p.enableBootStraps then Reg(UInt(32)) else RegInit(BigInt(p.resetVector).U(32))
    val nextWord = if p.enableBootStraps then Reg(UInt(32)) else RegInit(BigInt(p.resetVector & 0xfffffffcL).U(32))
    val outstanding = RegInit(false.B)
    val discarded = RegInit(false.B)
    val held = RegInit(false.B)
    val heldAddress = Reg(UInt(32))
    val heldMachine = Reg(Bool())
    val heldDiscarded = RegInit(false.B)
    val firstValid = RegInit(false.B)
    val secondValid = RegInit(false.B)
    val firstWord = Reg(UInt(32))
    val secondWord = Reg(UInt(32))
    val firstFault = Reg(Bool())
    val secondFault = Reg(Bool())
    val flush = io.redirect | io.pause
    val consume = Wire(Bool())
    io.memory.response.ready := outstanding
    val response = io.memory.response.valid & io.memory.response.ready
    val append = response & !discarded & !flush
    val headValid = firstValid | append
    val tailValid = secondValid | (append & firstValid)
    val headWord = firstValid.?(firstWord, io.memory.response.bits.data)
    val tailWord = secondValid.?(secondWord, io.memory.response.bits.data)
    val headFault = firstValid.?(firstFault, io.memory.response.bits.fault)
    val tailFault = secondValid.?(secondFault, io.memory.response.bits.fault)
    val upper = if p.enableC then assemblyPc.asBits.bit(1) else false.B
    val half = upper.?(headWord.asBits.bits(31, 16), headWord.asBits.bits(15, 0))
    val short = if p.enableC then half.bits(1, 0) =/= 3.B(2) else false.B
    val crossing = upper & !short
    val available = headValid & (headFault | !crossing | tailValid)
    val assemble = available & io.output.ready & !flush
    val releaseFirst = if p.enableC then upper | (!short & !headFault) else true.B
    val release = assemble & releaseFirst
    val failed = headFault | (crossing & tailFault)
    val length = if p.enableC then (headFault | short).?(2.U(3), 4.U(3)) else 4.U(3)
    val raw = if p.enableC then short.?((0.B(16) ## half).asUInt,
      crossing.?((tailWord.asBits.bits(15, 0) ## half).asUInt, headWord)) else headWord
    val candidate = Wire(new Instruction)
    candidate.pc := assemblyPc
    candidate.word := (if p.enableC then failed.?(0.U(32), raw) else raw)
    candidate.length := length
    candidate.fault := failed
    candidate.faultAddress := (crossing & tailFault & !headFault).?(
      (assemblyPc + 2.U(32)).asBits.bits(31, 0).asUInt, assemblyPc)
    io.output.valid := available & !flush
    io.output.bits :<= candidate
    consume := io.output.valid & io.output.ready
    val predicted = if p.branchPrediction then consume & io.predict else false.B
    val discardWords = flush | predicted
    // Raw words retain ownership until X accepts the assembled instruction.
    when(assemble) {
      assemblyPc := (assemblyPc + length).asBits.bits(31, 0).asUInt
    }
    when(append | assemble) {
      firstValid := release.?(tailValid, headValid)
      firstWord := release.?(tailWord, headWord)
      firstFault := release.?(tailFault, headFault)
      secondValid := tailValid & !release
      secondWord := tailWord
      secondFault := tailFault
    }
    val space = !tailValid | release
    val nextTarget = io.redirect.?(io.target, io.predictedTarget)
    val ioTargetWord = (io.target.asBits.bits(31, 2) ## 0.B(2)).asUInt
    val predTargetWord = (io.predictedTarget.asBits.bits(31, 2) ## 0.B(2)).asUInt
    val ioTargetNext = ((io.target.asBits.bits(31, 2).asUInt + 1.U(30)).asBits.bits(29, 0) ## 0.B(2)).asUInt
    val predTargetNext = ((io.predictedTarget.asBits.bits(31, 2).asUInt + 1.U(30)).asBits.bits(29, 0) ## 0.B(2)).asUInt
    val targetWord = io.redirect.?(ioTargetWord, predTargetWord)
    val targetWordNext = io.redirect.?(ioTargetNext, predTargetNext)
    val canOffer = !held & (!outstanding | response)
    val branchOffer = io.redirect & io.redirectRequest & !io.pause & canOffer
    val predOffer = predicted & canOffer
    val redirectOffer = branchOffer | predOffer
    val offer = (!discardWords & canOffer & space) | redirectOffer
    // Flat 3-way select removes io.redirect from the offerAddress select cascade.
    val offerAddress = branchOffer.?(ioTargetWord, predOffer.?(predTargetWord, nextWord))
    io.memory.request.valid := held | offer
    io.memory.request.bits.address := held.?(heldAddress, offerAddress)
    io.memory.request.bits.machine := held.?(heldMachine, io.machine)
    io.memory.request.bits.write := false.B
    io.memory.request.bits.data := 0.U(32)
    io.memory.request.bits.mask := 0.U(4)
    io.memory.request.bits.size := 2.U(2)
    io.memory.request.bits.operation := 0.U(4)
    val request = io.memory.request.valid & io.memory.request.ready
    io.idle := !held & !outstanding & !firstValid & !secondValid
    when(response) { outstanding := false.B }
    when(offer) {
      nextWord := (nextWord + 4.U(32)).asBits.bits(31, 0).asUInt
      when(!io.memory.request.ready) {
        held := true.B
        heldAddress := offerAddress
        heldMachine := io.machine
        heldDiscarded := false.B
      }
    }
    when(discardWords) {
      firstValid := false.B
      secondValid := false.B
      when(outstanding) { discarded := true.B }
      when(held) { heldDiscarded := true.B }
    }
    // New acceptance takes ownership after the previous response completes.
    when(request) {
      outstanding := true.B
      discarded := !redirectOffer & (discardWords | (held & heldDiscarded))
      held := false.B
    }
    when(io.redirect | predicted) {
      assemblyPc := nextTarget
      nextWord := redirectOffer.?(targetWordNext, targetWord)
    }
    if p.enableBootStraps then
      when(io.reset.asBool) {
        assemblyPc := resetPc
        nextWord := resetWord
      }

    DitDahE2Formal.safety(p.enableFormalLayers) {
      val memReqPayload = io.memory.request.bits.address.asBits ##
        io.memory.request.bits.machine.asBits ##
        io.memory.request.bits.write.asBits ##
        io.memory.request.bits.data.asBits ##
        io.memory.request.bits.mask.asBits ##
        io.memory.request.bits.size.asBits ##
        io.memory.request.bits.operation.asBits
      DitDahE2Formal.assertDecoupledStable(
        io.memory.request.valid, io.memory.request.ready, memReqPayload, 76, "fetch_mem_req_stable"
      )
      DitDahE2Formal.assertActive(
        (nextWord.asBits.bits(1, 0) === 0.B(2)) & (!held | (heldAddress.asBits.bits(1, 0) === 0.B(2))),
        "fetch_word_regs_aligned"
      )
      DitDahE2Formal.assertActive(
        !io.memory.request.valid |
          (!io.memory.request.bits.write &
            (io.memory.request.bits.mask === 0.U(4)) &
            (io.memory.request.bits.size === 2.U(2)) &
            (io.memory.request.bits.operation === 0.U(4)) &
            (io.memory.request.bits.address.asBits.bits(1, 0) === 0.B(2))),
        "fetch_mem_req_protocol"
      )
      DitDahE2Formal.assertActive(io.memory.response.ready === outstanding, "fetch_mem_resp_ready_eq_outstanding")
      DitDahE2Formal.assertActive(!flush | !io.output.valid, "fetch_output_suppressed_on_flush")
      DitDahE2Formal.assertActive(
        !(io.output.valid & headFault) |
          (io.output.bits.fault &
            (io.output.bits.faultAddress === io.output.bits.pc) &
            (io.output.bits.length === (if p.enableC then 2.U(3) else 4.U(3)))),
        "fetch_head_fault_tval_pc"
      )
      if p.enableC then
        DitDahE2Formal.assertActive(
          !(io.output.valid & !headFault & crossing & tailFault) |
            (io.output.bits.fault &
              (io.output.bits.faultAddress === (io.output.bits.pc + 2.U(32)).asBits.bits(31, 0).asUInt) &
              (io.output.bits.length === 4.U(3))),
          "fetch_straddle_second_half_fault_tval"
        )
        DitDahE2Formal.assertActive(
          !(io.output.valid & (io.output.bits.faultAddress.asBits.bit(1) =/= io.output.bits.pc.asBits.bit(1))) |
            (io.output.bits.pc.asBits.bit(1) & (io.output.bits.length === 4.U(3)) & io.output.bits.fault),
          "fetch_second_half_fault_implies_crossing"
        )
      DitDahE2Formal.assertActive(
        !(io.output.valid & !headFault & !(crossing & tailFault)) | !io.output.bits.fault,
        "fetch_clean_words_no_fault"
      )
      DitDahE2Formal.assertActive(
        io.idle === (!held & !outstanding & !firstValid & !secondValid),
        "fetch_idle_consistent"
      )
    }

    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(consume, "fetch_cover_output_transfer")
      DitDahE2Formal.coverActive(io.output.valid & headFault, "fetch_cover_head_fault")
      if p.enableC then
        DitDahE2Formal.coverActive(
          io.output.valid & !headFault & crossing & tailFault,
          "fetch_cover_rvc_second_half_fault"
        )
        DitDahE2Formal.coverActive(
          io.output.valid & !headFault & crossing & tailFault & (io.output.bits.pc === 0xfffffffeL.U(32)),
          "fetch_cover_rvc_wraparound_fault"
        )
    }
