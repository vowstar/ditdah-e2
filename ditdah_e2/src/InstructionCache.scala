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
