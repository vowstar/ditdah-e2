// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*
import me.jiuyang.stdlib.*
import me.jiuyang.stdlib.default.{*, given}

@generator
object AxiLite extends Generator[Parameters, UnitLayers, AxiLiteIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2AxiLite"
  def architecture(p: Parameters) =
    val io = summon[Interface[AxiLiteIO]]
    given ClockScope = ClockScope.posedge(io.clock.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset.reset)
    if p.axiConcurrent then
      val ports = Seq(io.instruction, io.data)
      val active = Seq.fill(2)(RegInit(false.B))
      val done = Seq.fill(2)(RegInit(false.B))
      val arSent = Seq.fill(2)(RegInit(false.B))
      val requests = Seq.fill(2)(Reg(new MemoryRequest))
      val results = Seq.fill(2)(Reg(new MemoryResponse))
      val firstReadData = Reg(Bool())
      val readLocked = RegInit(false.B)
      val readOwner = Reg(Bool())
      val preferReadData = RegInit(false.B)
      val writeBusy = RegInit(false.B)
      val writeOwner = Reg(Bool())
      val preferWriteData = RegInit(false.B)
      val awSent = RegInit(false.B)
      val wSent = RegInit(false.B)

      val readOutstanding = active.indices.map(i => active(i) & !done(i) & !requests(i).write & arSent(i))
      val readPending = active.indices.map(i => active(i) & !done(i) & !requests(i).write & !arSent(i))
      val selectedRead = readLocked.?(readOwner, readPending(1) & (!readPending(0) | preferReadData))
      val readRequest = Wire(new MemoryRequest)
      readRequest :<= requests(0)
      when(selectedRead) { readRequest :<= requests(1) }
      io.axi.ar.valid := readPending(0) | readPending(1)
      io.axi.ar.bits.addr := (readRequest.address.asBits.bits(31, 2) ## 0.B(2)).asUInt
      io.axi.ar.bits.prot := ((!selectedRead).asBits ## 0.B(1) ## readRequest.machine.asBits).asUInt
      val returningRead = readOutstanding(1) & (!readOutstanding(0) | firstReadData)
      io.axi.r.ready := readOutstanding(0) | readOutstanding(1)
      when(io.axi.ar.valid & !io.axi.ar.ready) {
        readLocked := true.B
        readOwner := selectedRead
      }
      when(io.axi.ar.fire) {
        readLocked := false.B
        preferReadData := !selectedRead
        // Each port owns at most one read; only their issue order needs storage.
        firstReadData := ((readOutstanding(0) | readOutstanding(1)) & !io.axi.r.fire).?(
          readOutstanding(1), selectedRead)
      }

      val writePending = active.indices.map(i => active(i) & !done(i) & requests(i).write)
      val selectedWrite = writeBusy.?(writeOwner, writePending(1) & (!writePending(0) | preferWriteData))
      val writeRequest = Wire(new MemoryRequest)
      writeRequest :<= requests(0)
      when(selectedWrite) { writeRequest :<= requests(1) }
      val writeValid = writeBusy | writePending(0) | writePending(1)
      io.axi.aw.valid := writeValid & !awSent
      io.axi.aw.bits.addr := (writeRequest.address.asBits.bits(31, 2) ## 0.B(2)).asUInt
      io.axi.aw.bits.prot := ((!selectedWrite).asBits ## 0.B(1) ## writeRequest.machine.asBits).asUInt
      io.axi.w.valid := writeValid & !wSent
      io.axi.w.bits.data := writeRequest.data
      io.axi.w.bits.strb := writeRequest.mask
      io.axi.b.ready := writeBusy & awSent & wSent
      when(writeValid & !writeBusy) {
        writeBusy := true.B
        writeOwner := selectedWrite
      }
      when(io.axi.aw.fire) { awSent := true.B }
      when(io.axi.w.fire) { wSent := true.B }
      when(io.axi.b.fire) {
        writeBusy := false.B
        awSent := false.B
        wSent := false.B
        preferWriteData := !writeOwner
      }

      for i <- active.indices do
        val owner = (i == 1).B
        val readResult = io.axi.r.fire & (returningRead === owner)
        val writeResult = io.axi.b.fire & (writeOwner === owner)
        val busResult = readResult | writeResult
        val response = Wire(new MemoryResponse)
        response.data := done(i).?(results(i).data, requests(i).write.?(0.U(32), io.axi.r.bits.data))
        response.fault := done(i).?(results(i).fault,
          requests(i).write.?(io.axi.b.bits.resp =/= 0.U(2), io.axi.r.bits.resp =/= 0.U(2)))
        ports(i).response.valid := active(i) & (done(i) | busResult)
        ports(i).response.bits :<= response
        ports(i).request.ready := !active(i) | (ports(i).response.valid & ports(i).response.ready)
        when(io.axi.ar.fire & (selectedRead === owner)) { arSent(i) := true.B }
        when(busResult) {
          results(i).data := requests(i).write.?(0.U(32), io.axi.r.bits.data)
          results(i).fault := requests(i).write.?(io.axi.b.bits.resp =/= 0.U(2), io.axi.r.bits.resp =/= 0.U(2))
          done(i) := true.B
        }
        when((ports(i).response.valid & ports(i).response.ready)) {
          active(i) := false.B
          done(i) := false.B
        }
        // The completed request owns this cycle's response; replacement state starts at the edge.
        when((ports(i).request.valid & ports(i).request.ready)) {
          val unsupported = ports(i).request.bits.operation =/= 0.U(4)
          active(i) := true.B
          done(i) := unsupported
          arSent(i) := false.B
          requests(i) :<= ports(i).request.bits
          when(unsupported) {
            results(i).data := 0.U(32)
            results(i).fault := true.B
          }
        }
      DitDahE2Formal.safety(p.enableFormalLayers) {
        val sAwOut = RegInit(false.B)
        val sWOut = RegInit(false.B)
        val qCount = RegInit(0.U(2))
        val qHead = RegInit(false.B)
        val qSecond = RegInit(false.B)
        when(io.axi.aw.fire) { sAwOut := true.B }
        when(io.axi.w.fire) { sWOut := true.B }
        when(io.axi.b.fire) { sAwOut := false.B; sWOut := false.B }
        val arOwner = !io.axi.ar.bits.prot.asBits.bit(2)
        when(io.axi.ar.fire & !io.axi.r.fire) {
          when(qCount === 0.U(2)) { qHead := arOwner }
          when(qCount === 1.U(2)) { qSecond := arOwner }
          qCount := (qCount + 1.U(2)).asBits.bits(1, 0).asUInt
        }
        when(!io.axi.ar.fire & io.axi.r.fire) {
          qHead := qSecond
          qCount := (qCount - 1.U(2)).asBits.bits(1, 0).asUInt
        }
        when(io.axi.ar.fire & io.axi.r.fire) {
          when(qCount === 1.U(2)) { qHead := arOwner }
          when(qCount === 2.U(2)) { qHead := qSecond; qSecond := arOwner }
        }
        val rtlReadCount = (readOutstanding(0).?(1.U(2), 0.U(2)) + readOutstanding(1).?(1.U(2), 0.U(2))).asBits.bits(1, 0).asUInt
        DitDahE2Formal.assertActive(!readLocked | readOwner.?(readPending(1), readPending(0)), "axi_concurrent_read_lock_valid")
        DitDahE2Formal.assertActive(!writeBusy | writeOwner.?(writePending(1), writePending(0)), "axi_concurrent_write_owner_valid")
        DitDahE2Formal.assertActive(writeBusy | (!awSent & !wSent), "axi_concurrent_idle_clears_aw_w_sent")
        DitDahE2Formal.assertActive(sAwOut === (writeBusy & awSent), "axi_concurrent_aw_state_sync")
        DitDahE2Formal.assertActive(sWOut === (writeBusy & wSent), "axi_concurrent_w_state_sync")
        DitDahE2Formal.assertActive(qCount === rtlReadCount, "axi_concurrent_read_count_sync")
        DitDahE2Formal.assertActive(!(qCount === 1.U(2)) | (qHead === readOutstanding(1)), "axi_concurrent_read_head_sync")
        DitDahE2Formal.assertActive(
          !(qCount === 2.U(2)) | ((qHead === firstReadData) & (qSecond === !firstReadData)),
          "axi_concurrent_read_pair_sync"
        )
        DitDahE2Formal.assertActive(!(sAwOut & io.axi.aw.valid), "axi_single_outstanding_aw")
        DitDahE2Formal.assertActive(!(sWOut & io.axi.w.valid), "axi_single_outstanding_w")
        DitDahE2Formal.assertActive(!io.axi.b.ready | (sAwOut & sWOut), "axi_b_ready_requires_aw_w")
        DitDahE2Formal.assertActive(qCount <= 2.U(2), "axi_concurrent_read_count_bound")
        DitDahE2Formal.assertActive(!((qCount === 2.U(2)) & io.axi.ar.valid), "axi_concurrent_max_two_reads")
        DitDahE2Formal.assertActive(!io.axi.r.ready | (qCount =/= 0.U(2)), "axi_concurrent_r_ready_requires_ar")
        DitDahE2Formal.assertActive(
          !io.axi.r.fire | qHead.?(io.data.response.valid, io.instruction.response.valid),
          "axi_concurrent_read_resp_fifo_order"
        )
      }
    else
      val active = RegInit(false.B)
      val done = RegInit(false.B)
      val dataOwner = RegInit(false.B)
      val preferData = RegInit(false.B)
      val request = Reg(new MemoryRequest)
      val result = Reg(new MemoryResponse)
      val awSent = RegInit(false.B)
      val wSent = RegInit(false.B)
      val arSent = RegInit(false.B)
      val selectData = io.data.request.valid & (!io.instruction.request.valid | preferData)
      val busResponse = io.axi.b.fire | io.axi.r.fire
      val responseValid = active & (done | busResponse)
      val responseReady = dataOwner.?(io.data.response.ready, io.instruction.response.ready)
      val completed = responseValid & responseReady
      val capacity = !active | completed
      io.instruction.request.ready := capacity & !selectData
      io.data.request.ready := capacity & selectData
      val accepted = (io.instruction.request.valid & io.instruction.request.ready) |
        (io.data.request.valid & io.data.request.ready)
      val address = (request.address.asBits.bits(31, 2) ## 0.B(2)).asUInt
      val protection = ((!dataOwner).asBits ## 0.B(1) ## request.machine.asBits).asUInt
      io.axi.aw.valid := active & request.write & !awSent & !done
      io.axi.aw.bits.addr := address
      io.axi.aw.bits.prot := protection
      io.axi.w.valid := active & request.write & !wSent & !done
      io.axi.w.bits.data := request.data
      io.axi.w.bits.strb := request.mask
      io.axi.ar.valid := active & !request.write & !arSent & !done
      io.axi.ar.bits.addr := address
      io.axi.ar.bits.prot := protection
      io.axi.b.ready := active & request.write & awSent & wSent & !done
      io.axi.r.ready := active & !request.write & arSent & !done
      when(io.axi.aw.fire) { awSent := true.B }
      when(io.axi.w.fire) { wSent := true.B }
      when(io.axi.ar.fire) { arSent := true.B }
      when(io.axi.b.fire) {
        result.data := 0.U(32)
        result.fault := io.axi.b.bits.resp =/= 0.U(2)
        done := true.B
      }
      when(io.axi.r.fire) {
        result.data := io.axi.r.bits.data
        result.fault := io.axi.r.bits.resp =/= 0.U(2)
        done := true.B
      }

      val response = Wire(new MemoryResponse)
      response.data := done.?(result.data, request.write.?(0.U(32), io.axi.r.bits.data))
      response.fault := done.?(result.fault, request.write.?(io.axi.b.bits.resp =/= 0.U(2), io.axi.r.bits.resp =/= 0.U(2)))
      io.instruction.response.valid := responseValid & !dataOwner
      io.data.response.valid := responseValid & dataOwner
      io.instruction.response.bits :<= response
      io.data.response.bits :<= response
      when(completed) {
        active := false.B
        done := false.B
      }
      // The old owner selects the response until this edge; the replacement wins state updates.
      when(accepted) {
        active := true.B
        val unsupported = selectData.?(io.data.request.bits.operation, io.instruction.request.bits.operation) =/= 0.U(4)
        done := unsupported
        when(unsupported) { result.data := 0.U(32); result.fault := true.B }
        dataOwner := selectData
        preferData := !selectData
        awSent := false.B
        wSent := false.B
        arSent := false.B
        request :<= io.instruction.request.bits
        when(selectData) { request :<= io.data.request.bits }
      }
      DitDahE2Formal.safety(p.enableFormalLayers) {
        val sAwOut = RegInit(false.B)
        val sWOut = RegInit(false.B)
        val sReadOut = RegInit(false.B)
        when(io.axi.aw.fire) { sAwOut := true.B }
        when(io.axi.w.fire) { sWOut := true.B }
        when(io.axi.b.fire) { sAwOut := false.B; sWOut := false.B }
        when(io.axi.ar.fire) { sReadOut := true.B }
        when(io.axi.r.fire) { sReadOut := false.B }
        DitDahE2Formal.assertActive(sAwOut === (active & request.write & !done & awSent), "axi_serial_aw_state_sync")
        DitDahE2Formal.assertActive(sWOut === (active & request.write & !done & wSent), "axi_serial_w_state_sync")
        DitDahE2Formal.assertActive(sReadOut === (active & !request.write & !done & arSent), "axi_serial_ar_state_sync")
        DitDahE2Formal.assertActive(!(sAwOut & io.axi.aw.valid), "axi_single_outstanding_aw")
        DitDahE2Formal.assertActive(!(sWOut & io.axi.w.valid), "axi_single_outstanding_w")
        DitDahE2Formal.assertActive(!io.axi.b.ready | (sAwOut & sWOut), "axi_b_ready_requires_aw_w")
        DitDahE2Formal.assertActive(
          !(sReadOut & (io.axi.ar.valid | io.axi.aw.valid | io.axi.w.valid)),
          "axi_serial_single_outstanding_read"
        )
        DitDahE2Formal.assertActive(!((sAwOut | sWOut) & io.axi.ar.valid), "axi_serial_no_concurrent_read_write")
        DitDahE2Formal.assertActive(!io.axi.r.ready | sReadOut, "axi_serial_r_ready_requires_ar")
        DitDahE2Formal.assertActive(
          !(io.instruction.response.valid & io.data.response.valid),
          "axi_serial_resp_exclusive"
        )
      }
    DitDahE2Formal.assume(p.enableFormalLayers) {
      DitDahE2Formal.assumeDecoupledStable(
        io.axi.b.valid, io.axi.b.ready, io.axi.b.bits.resp.asBits, 2, "axi_b_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.axi.r.valid, io.axi.r.ready,
        io.axi.r.bits.data.asBits ## io.axi.r.bits.resp.asBits, 34, "axi_r_stable"
      )
      val fAwDone = RegInit(false.B)
      val fWDone = RegInit(false.B)
      val fReadCount = RegInit(0.U(2))
      when(io.axi.aw.fire) { fAwDone := true.B }
      when(io.axi.w.fire) { fWDone := true.B }
      when(io.axi.b.fire) { fAwDone := false.B; fWDone := false.B }
      when(io.axi.ar.fire & !io.axi.r.fire) { fReadCount := (fReadCount + 1.U(2)).asBits.bits(1, 0).asUInt }
      when(!io.axi.ar.fire & io.axi.r.fire) { fReadCount := (fReadCount - 1.U(2)).asBits.bits(1, 0).asUInt }
      DitDahE2Formal.assumeActive(!io.axi.b.valid | (fAwDone & fWDone), "axi_b_no_unsolicited")
      DitDahE2Formal.assumeActive(!io.axi.r.valid | (fReadCount =/= 0.U(2)), "axi_r_no_unsolicited")
    }
    DitDahE2Formal.safety(p.enableFormalLayers) {
      DitDahE2Formal.assertAfterReset(
        !io.axi.aw.valid & !io.axi.w.valid & !io.axi.ar.valid &
          !io.axi.b.ready & !io.axi.r.ready &
          !io.instruction.response.valid & !io.data.response.valid,
        "axi_reset_valids_low"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.axi.aw.valid, io.axi.aw.ready,
        io.axi.aw.bits.addr.asBits ## io.axi.aw.bits.prot.asBits, 35, "axi_aw_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.axi.w.valid, io.axi.w.ready,
        io.axi.w.bits.data.asBits ## io.axi.w.bits.strb.asBits, 36, "axi_w_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.axi.ar.valid, io.axi.ar.ready,
        io.axi.ar.bits.addr.asBits ## io.axi.ar.bits.prot.asBits, 35, "axi_ar_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.instruction.response.valid, io.instruction.response.ready,
        io.instruction.response.bits.data.asBits ## io.instruction.response.bits.fault.asBits,
        33, "axi_inst_resp_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.data.response.valid, io.data.response.ready,
        io.data.response.bits.data.asBits ## io.data.response.bits.fault.asBits,
        33, "axi_data_resp_stable"
      )
      DitDahE2Formal.assertActive(!io.axi.aw.valid | (io.axi.aw.bits.addr.asBits.bits(1, 0) === 0.B(2)), "axi_aw_word_aligned")
      DitDahE2Formal.assertActive(!io.axi.ar.valid | (io.axi.ar.bits.addr.asBits.bits(1, 0) === 0.B(2)), "axi_ar_word_aligned")
    }
    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(io.axi.aw.fire, "axi_aw_fire")
      DitDahE2Formal.coverActive(io.axi.w.fire, "axi_w_fire")
      DitDahE2Formal.coverActive(io.axi.b.fire, "axi_b_fire")
      DitDahE2Formal.coverActive(io.axi.ar.fire, "axi_ar_fire")
      DitDahE2Formal.coverActive(io.axi.r.fire, "axi_r_fire")
    }
    DitDahE2Formal.liveness(p.enableFormalLayers) {
      DitDahE2Formal.assertEventually(io.axi.aw.valid, io.axi.aw.fire, "axi_aw_eventually_fires")
      DitDahE2Formal.assertEventually(io.axi.ar.valid, io.axi.ar.fire, "axi_ar_eventually_fires")
    }
