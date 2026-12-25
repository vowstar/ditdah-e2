// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class InstructionCacheIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val invalidate = Flipped(Bool())
  val lineFillAllowed = Flipped(Bool())
  val core = Flipped(new MemoryPort)
  val memory = Aligned(new MemoryPort)

@generator
object InstructionCache extends Generator[Parameters, UnitLayers, InstructionCacheIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2InstructionCache"
  def architecture(p: Parameters) =
    val io = summon[Interface[InstructionCacheIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)

    val numWords = p.iCacheBytes / 4
    val numSets = p.iCacheBytes / 16
    val indexBits = Integer.numberOfTrailingZeros(numSets) // 8 for 4KiB, 9 for 8KiB
    val tagBits = 32 - indexBits - 4 // 20 for 4KiB, 19 for 8KiB

    val dataSram = Sram.instantiate(SramParameters(depth = numWords, width = 32, maskGranularity = 32, readLatency = 1))
    val tagSram = Sram.instantiate(SramParameters(depth = numSets, width = 24, maskGranularity = 24, readLatency = 1))
    dataSram.io.clock := io.clock
    tagSram.io.clock := io.clock

    val validBits = Seq.fill(numSets)(RegInit(false.B))

    val stIdle = 0.U(3)
    val stLookup = 1.U(3)
    val stFillReq = 2.U(3)
    val stFillResp = 3.U(3)
    val stResp = 4.U(3)
    val state = RegInit(stIdle)

    val reqAddr = RegInit(0.U(32))
    val reqMachine = RegInit(true.B)
    val reqValidBit = RegInit(false.B)
    val reqInvalidated = RegInit(false.B)
    val reqLineAllowed = RegInit(true.B)

    val fillWord = RegInit(0.U(2))
    val fillSingle = RegInit(false.B)
    val fillFault = RegInit(false.B)
    val fillInvalidated = RegInit(false.B)
    val holdData = RegInit(0.U(32))
    val holdFault = RegInit(false.B)

    val reqTag = reqAddr.asBits.bits(31, indexBits + 4).asUInt
    val reqIdx = reqAddr.asBits.bits(indexBits + 3, 4).asUInt
    val reqWordOff = reqAddr.asBits.bits(3, 2).asUInt

    val inIdx = io.core.request.bits.address.asBits.bits(indexBits + 3, 4).asUInt
    val inWordAddr = io.core.request.bits.address.asBits.bits(indexBits + 3, 2).asUInt
    val inValidMux = Wire(Bool())
    inValidMux := false.B
    for i <- 0 until numSets do
      when(inIdx === i.U(indexBits)) { inValidMux := validBits(i) }

    val tagMatch = tagSram.io.readData.asBits.bits(tagBits - 1, 0).asUInt === reqTag
    val lookupHit = (state === stLookup) & reqValidBit & !reqInvalidated & !io.invalidate & tagMatch

    io.core.response.valid := lookupHit | (state === stResp)
    io.core.response.bits.data := lookupHit.?(dataSram.io.readData, holdData)
    io.core.response.bits.fault := lookupHit.?(false.B, holdFault)

    val canAcceptNew = ((state === stIdle) | ((lookupHit | (state === stResp)) & io.core.response.ready)) & !io.invalidate
    io.core.request.ready := canAcceptNew
    val acceptNew = io.core.request.valid & canAcceptNew

    val memRespFire = (state === stFillResp) & io.memory.response.valid
    val writeDataEn = memRespFire & !fillSingle & !io.memory.response.bits.fault
    val fillAnyFault = fillFault | io.memory.response.bits.fault
    val fillLastBeat = fillSingle | (fillWord === 3.U(2))
    val writeTagEn = memRespFire & !fillSingle & (fillWord === 3.U(2)) & !fillAnyFault & !fillInvalidated & !io.invalidate

    dataSram.io.address := writeDataEn.?((reqIdx.asBits ## fillWord.asBits).asUInt, inWordAddr)
    dataSram.io.readEnable := acceptNew
    dataSram.io.writeMask := writeDataEn.?(1.U(1), 0.U(1))
    dataSram.io.writeData := io.memory.response.bits.data

    tagSram.io.address := writeTagEn.?(reqIdx, inIdx)
    tagSram.io.readEnable := acceptNew
    tagSram.io.writeMask := writeTagEn.?(1.U(1), 0.U(1))
    tagSram.io.writeData := (0.B(24 - tagBits) ## reqTag.asBits).asUInt

    io.memory.request.valid := state === stFillReq
    io.memory.request.bits.address := (reqTag.asBits ## reqIdx.asBits ## fillWord.asBits ## 0.B(2)).asUInt
    io.memory.request.bits.machine := reqMachine
    io.memory.request.bits.write := false.B
    io.memory.request.bits.data := 0.U(32)
    io.memory.request.bits.mask := 0.U(4)
    io.memory.request.bits.size := 2.U(2)
    io.memory.request.bits.operation := 0.U(4)
    io.memory.response.ready := state === stFillResp

    when(state === stIdle) {
      when(acceptNew) {
        reqAddr := io.core.request.bits.address
        reqMachine := io.core.request.bits.machine
        reqValidBit := inValidMux
        reqInvalidated := false.B
        reqLineAllowed := io.lineFillAllowed
        state := stLookup
      }
    }.otherwise {
      when(state === stLookup) {
        when(lookupHit) {
          when(io.core.response.ready) {
            when(acceptNew) {
              reqAddr := io.core.request.bits.address
              reqMachine := io.core.request.bits.machine
              reqValidBit := inValidMux
              reqInvalidated := false.B
              reqLineAllowed := io.lineFillAllowed
              state := stLookup
            }.otherwise {
              state := stIdle
            }
          }.otherwise {
            holdData := dataSram.io.readData
            holdFault := false.B
            state := stResp
          }
        }.otherwise {
          // Invalidate any victim entry before overwriting dataSram beats on an allocating fill.
          when(reqLineAllowed) {
            for i <- 0 until numSets do
              when(reqIdx === i.U(indexBits)) { validBits(i) := false.B }
          }
          // Bypass multi-word fill if the aligned 16-byte block crosses a PMP boundary.
          fillSingle := !reqLineAllowed
          fillWord := reqLineAllowed.?(0.U(2), reqWordOff)
          fillFault := false.B
          fillInvalidated := io.invalidate
          holdData := 0.U(32)
          holdFault := false.B
          state := stFillReq
        }
      }.otherwise {
        when(state === stFillReq) {
          when(io.invalidate) { fillInvalidated := true.B }
          when(io.memory.request.ready) {
            state := stFillResp
          }
        }.otherwise {
          when(state === stFillResp) {
            when(io.invalidate) { fillInvalidated := true.B }
            when(io.memory.response.valid) {
              when(fillSingle | (fillWord === reqWordOff)) {
                holdData := io.memory.response.bits.data
                holdFault := io.memory.response.bits.fault
              }
              fillFault := fillAnyFault
              when(fillLastBeat) {
                when(writeTagEn) {
                  for i <- 0 until numSets do
                    when(reqIdx === i.U(indexBits)) { validBits(i) := true.B }
                }
                state := stResp
              }.otherwise {
                fillWord := (fillWord + 1.U(2)).asBits.bits(1, 0).asUInt
                state := stFillReq
              }
            }
          }.otherwise {
            // stResp
            when(io.core.response.ready) {
              when(acceptNew) {
                reqAddr := io.core.request.bits.address
                reqMachine := io.core.request.bits.machine
                reqValidBit := inValidMux
                reqInvalidated := false.B
                reqLineAllowed := io.lineFillAllowed
                state := stLookup
              }.otherwise {
                state := stIdle
              }
            }
          }
        }
      }
    }

    when(io.invalidate) {
      for i <- 0 until numSets do
        validBits(i) := false.B
      reqInvalidated := true.B
      fillInvalidated := true.B
    }

    DitDahE2Formal.assume(p.enableFormalLayers) {
      val coreReqPayload = io.core.request.bits.address.asBits ##
        io.core.request.bits.machine.asBits ##
        io.core.request.bits.write.asBits ##
        io.core.request.bits.data.asBits ##
        io.core.request.bits.mask.asBits ##
        io.core.request.bits.size.asBits ##
        io.core.request.bits.operation.asBits
      DitDahE2Formal.assumeDecoupledStable(
        io.core.request.valid, io.core.request.ready, coreReqPayload, 76, "icache_core_req_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.memory.response.valid, io.memory.response.ready,
        io.memory.response.bits.data.asBits ## io.memory.response.bits.fault.asBits,
        33, "icache_mem_resp_stable"
      )
    }

    DitDahE2Formal.safety(p.enableFormalLayers) {
      DitDahE2Formal.assertActive(state <= stResp, "icache_state_legal")
      DitDahE2Formal.assertAfterReset(
        (state === stIdle) & !io.memory.request.valid & !io.core.response.valid,
        "icache_reset_idle"
      )
      // Downstream memory and core response handshake stability.
      val memReqPayload = io.memory.request.bits.address.asBits ##
        io.memory.request.bits.machine.asBits ##
        io.memory.request.bits.write.asBits ##
        io.memory.request.bits.data.asBits ##
        io.memory.request.bits.mask.asBits ##
        io.memory.request.bits.size.asBits ##
        io.memory.request.bits.operation.asBits
      DitDahE2Formal.assertDecoupledStable(
        io.memory.request.valid, io.memory.request.ready, memReqPayload, 76, "icache_mem_req_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.core.response.valid, io.core.response.ready,
        io.core.response.bits.data.asBits ## io.core.response.bits.fault.asBits,
        33, "icache_core_resp_stable"
      )
      DitDahE2Formal.assertActive(
        !io.memory.request.valid | (!io.memory.request.bits.write &
          (io.memory.request.bits.size === 2.U(2)) &
          (io.memory.request.bits.operation === 0.U(4)) &
          (io.memory.request.bits.address.asBits.bits(1, 0) === 0.B(2))),
        "icache_mem_req_protocol"
      )
      // Never read and write SRAM arrays on the same cycle.
      DitDahE2Formal.assertActive(!(dataSram.io.readEnable & (dataSram.io.writeMask =/= 0.U(1))), "icache_data_sram_no_rw_clash")
      DitDahE2Formal.assertActive(!(tagSram.io.readEnable & (tagSram.io.writeMask =/= 0.U(1))), "icache_tag_sram_no_rw_clash")

      // 16B uniform PMP fill guard: !lineFillAllowed forces single-word non-allocating fetch.
      val prevMiss = RegInit(false.B)
      val prevMissLineAllowed = RegInit(true.B)
      val prevMissWordOff = RegInit(0.U(2))
      val prevMissIdx = RegInit(0.U(indexBits))
      prevMiss := (state === stLookup) & !lookupHit
      prevMissLineAllowed := reqLineAllowed
      prevMissWordOff := reqWordOff
      prevMissIdx := reqIdx
      DitDahE2Formal.assertActive(
        !(prevMiss & !prevMissLineAllowed) |
          ((state === stFillReq) & fillSingle & (fillWord === prevMissWordOff)),
        "icache_pmp_nonuniform_single_word_bypass"
      )
      DitDahE2Formal.assertActive(
        !(((state === stFillReq) | (state === stFillResp)) & fillSingle) |
          (!reqLineAllowed & (fillWord === reqWordOff)),
        "icache_fill_single_matches_req_word"
      )
      DitDahE2Formal.assertActive(
        !((state === stFillReq) | (state === stFillResp)) | (fillSingle === !reqLineAllowed),
        "icache_fill_single_eq_not_line_allowed"
      )
      DitDahE2Formal.assertActive(!fillSingle | (!writeDataEn & !writeTagEn), "icache_single_word_non_allocating")
      val prevSingleResp = RegInit(false.B)
      prevSingleResp := memRespFire & fillSingle
      DitDahE2Formal.assertActive(!prevSingleResp | (state === stResp), "icache_single_word_one_beat_only")

      // Valid-clear on allocating miss before fill begins and throughout in-flight fill.
      val victimValid = Wire(Bool())
      victimValid := false.B
      for i <- 0 until numSets do
        when(prevMissIdx === i.U(indexBits)) { victimValid := validBits(i) }
      DitDahE2Formal.assertActive(!(prevMiss & prevMissLineAllowed) | !victimValid, "icache_alloc_miss_clears_victim_valid")
      val fillSetValid = Wire(Bool())
      fillSetValid := false.B
      for i <- 0 until numSets do
        when(reqIdx === i.U(indexBits)) { fillSetValid := validBits(i) }
      DitDahE2Formal.assertActive(
        !(((state === stFillReq) | (state === stFillResp)) & !fillSingle) | !fillSetValid,
        "icache_inflight_fill_set_invalid"
      )

      // fence.i invalidation clears every valid bit and blocks allocation/hits.
      val prevInvalidate = RegInit(false.B)
      prevInvalidate := io.invalidate
      val anyValid = validBits.foldLeft[Referable[Bool]](false.B)(_ | _)
      DitDahE2Formal.assertActive(!prevInvalidate | !anyValid, "icache_invalidate_clears_all_valid")
      DitDahE2Formal.assertActive(!io.invalidate | (!lookupHit & !writeTagEn & !io.core.request.ready), "icache_invalidate_blocks_hit_alloc")
      DitDahE2Formal.assertActive(!fillInvalidated | !writeTagEn, "icache_invalidated_fill_never_allocates")
    }

    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(lookupHit, "icache_lookup_hit")
      DitDahE2Formal.coverActive(writeTagEn, "icache_alloc_fill_complete")
      DitDahE2Formal.coverActive(memRespFire & fillSingle, "icache_single_word_bypass")
      DitDahE2Formal.coverActive(((state === stFillReq) | (state === stFillResp)) & io.invalidate, "icache_invalidate_during_fill")
      DitDahE2Formal.coverActive(memRespFire & io.memory.response.bits.fault, "icache_fill_fault")
    }
