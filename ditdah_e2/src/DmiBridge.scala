// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

@generator
object DitDahE2DmiBridge extends Generator[Parameters, UnitLayers, DitDahE2DmiBridgeIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2DmiBridge"
  def architecture(p: Parameters) =
    val io = summon[Interface[DitDahE2DmiBridgeIO]]
    val tckEff =
      if p.enableDft then
        val clkMux = ClockMux.instantiate(p)
        clkMux.io.select := io.testMode.get
        clkMux.io.clk0 := io.tck
        clkMux.io.clk1 := io.clock
        val clkWire = Wire(new DebugReset.ClockSignal)
        clkWire.value := clkMux.io.out
        clkWire.value
      else io.tck
    val tapReset = DebugReset.release(tckEff, io.reset, io.testMode)
    val systemReset = DebugReset.release(io.clock, io.reset, io.testMode)
    val acknowledged = Wire(Bool())
    val responsePayload = Wire(Bits(34))
    val obsReqMeta = Wire(Bool())
    val obsReqSync = Wire(Bool())
    val obsWaiting = Wire(Bool())
    val (requestToggle, requestPayload, obsBusy, obsAckMeta, obsAckSync) = ClockScope.posedge(tckEff) {
      ResetScope.asyncActiveHigh(tapReset) {
        val toggle = RegInit(false.B)
        val payload = RegInit(0.B(41))
        val busy = RegInit(false.B)
        val ackMeta = RegInit(false.B)
        val ackSync = RegInit(false.B)
        ackMeta := acknowledged
        ackSync := ackMeta
        io.upstream.request.ready := !busy & !tapReset.asBool
        io.upstream.response.valid := busy & (ackSync === toggle)
        io.upstream.response.bits.data := responsePayload.bits(33, 2).asUInt
        io.upstream.response.bits.status := responsePayload.bits(1, 0).asUInt
        when(io.upstream.request.valid & io.upstream.request.ready) {
          payload := io.upstream.request.bits.address.asBits ## io.upstream.request.bits.data.asBits ## io.upstream.request.bits.op.asBits
          toggle := !toggle
          busy := true.B
        }
        when(io.upstream.response.valid & io.upstream.response.ready) { busy := false.B }
        DitDahE2Formal.safety(p.enableFormalLayers) {
          val cdcAligned = (acknowledged === toggle) & (obsReqMeta === toggle) & (obsReqSync === toggle) & !obsWaiting
          DitDahE2Formal.assertAfterReset(!busy & !io.upstream.response.valid, "dmi_bridge_tap_reset_clean")
          DitDahE2Formal.assertActive(busy | (cdcAligned & (ackMeta === toggle) & (ackSync === toggle)), "dmi_bridge_cdc_idle_sync")
          DitDahE2Formal.assertActive(!(busy & (ackSync === toggle)) | (cdcAligned & (ackMeta === toggle)), "dmi_bridge_cdc_acksync_sync")
          DitDahE2Formal.assertActive(!(busy & (ackMeta === toggle)) | cdcAligned, "dmi_bridge_cdc_ackmeta_sync")
          DitDahE2Formal.assertActive(!(io.upstream.request.ready & io.upstream.response.valid), "dmi_bridge_up_req_resp_exclusive")
          DitDahE2Formal.assertActive(!(io.upstream.request.ready & busy), "dmi_bridge_up_ready_requires_idle")
          DitDahE2Formal.assertActive(!io.upstream.response.valid | (busy & (ackSync === toggle)), "dmi_bridge_up_resp_requires_ack")
          DitDahE2Formal.assertDecoupledStable(
            io.upstream.response.valid, io.upstream.response.ready,
            io.upstream.response.bits.data.asBits ## io.upstream.response.bits.status.asBits,
            34, "dmi_bridge_up_resp_stable"
          )
        }
        DitDahE2Formal.cover(p.enableFormalLayers) {
          DitDahE2Formal.coverActive(io.upstream.request.valid & io.upstream.request.ready, "dmi_bridge_up_req_fire")
          DitDahE2Formal.coverActive(io.upstream.response.valid & io.upstream.response.ready, "dmi_bridge_up_resp_fire")
        }
        (toggle, payload, busy, ackMeta, ackSync)
      }
    }
    ClockScope.posedge(io.clock) {
      ResetScope.asyncActiveHigh(systemReset) {
        val requestMeta = RegInit(false.B)
        val requestSync = RegInit(false.B)
        val ack = RegInit(false.B)
        val response = RegInit(0.B(34))
        val waiting = RegInit(false.B)
        requestMeta := requestToggle
        requestSync := requestMeta
        acknowledged := ack
        responsePayload := response
        obsReqMeta := requestMeta
        obsReqSync := requestSync
        obsWaiting := waiting
        io.downstream.request.valid := (requestSync =/= ack) & !waiting
        io.downstream.request.bits.address := requestPayload.bits(40, 34).asUInt
        io.downstream.request.bits.data := requestPayload.bits(33, 2).asUInt
        io.downstream.request.bits.op := requestPayload.bits(1, 0).asUInt
        val accepted = io.downstream.request.valid & io.downstream.request.ready
        io.downstream.response.ready := waiting | accepted
        when(accepted) { waiting := true.B }
        when(io.downstream.response.valid & io.downstream.response.ready) {
          response := io.downstream.response.bits.data.asBits ## io.downstream.response.bits.status.asBits
          ack := requestSync
          waiting := false.B
        }
        DitDahE2Formal.safety(p.enableFormalLayers) {
          DitDahE2Formal.assertAfterReset(
            !waiting & !io.downstream.request.valid & !io.downstream.response.ready,
            "dmi_bridge_sys_reset_clean"
          )
          DitDahE2Formal.assertActive(
            obsBusy | ((ack === requestToggle) & (requestMeta === requestToggle) & (requestSync === requestToggle) &
              !waiting & (obsAckMeta === requestToggle) & (obsAckSync === requestToggle)),
            "dmi_bridge_sys_cdc_idle_sync"
          )
          DitDahE2Formal.assertActive(!(obsBusy & (ack === requestToggle)) | ((requestMeta === requestToggle) & (requestSync === requestToggle) & !waiting), "dmi_bridge_cdc_ack_sync")
          DitDahE2Formal.assertActive(!(obsBusy & (requestSync === requestToggle)) | (requestMeta === requestToggle), "dmi_bridge_cdc_reqsync_sync")
          DitDahE2Formal.assertActive(!waiting | (obsBusy & (requestSync =/= ack) & (requestSync === requestToggle) & (requestMeta === requestToggle) & (obsAckMeta === ack) & (obsAckSync === ack)), "dmi_bridge_cdc_waiting_sync")
          DitDahE2Formal.assertActive(!(io.downstream.request.valid & waiting), "dmi_bridge_down_single_outstanding")
          DitDahE2Formal.assertActive(
            io.downstream.response.ready === (waiting | accepted),
            "dmi_bridge_down_resp_ready_discipline"
          )
          DitDahE2Formal.assertDecoupledStable(
            io.downstream.request.valid, io.downstream.request.ready,
            io.downstream.request.bits.address.asBits ## io.downstream.request.bits.data.asBits ## io.downstream.request.bits.op.asBits,
            41, "dmi_bridge_down_req_stable"
          )
        }
        DitDahE2Formal.cover(p.enableFormalLayers) {
          DitDahE2Formal.coverActive(accepted, "dmi_bridge_down_req_fire")
          DitDahE2Formal.coverActive(io.downstream.response.valid & io.downstream.response.ready, "dmi_bridge_down_resp_fire")
        }
      }
    }
