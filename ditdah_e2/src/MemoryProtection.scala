// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
package ditdah_e2

import me.jiuyang.zaozi.*
import me.jiuyang.zaozi.default.{*, given}
import me.jiuyang.zaozi.reftpe.*
import me.jiuyang.zaozi.valuetpe.*

class MemoryProtectionIO(p: Parameters) extends HWBundle(p):
  val clock = Flipped(Clock())
  val reset = Flipped(Reset())
  val allowed = Flipped(Bool())
  val lineAllowed = Option.when(p.iCacheBytes > 0)(Flipped(Bool()))
  val outputLineAllowed = Option.when(p.iCacheBytes > 0)(Aligned(Bool()))
  val input = Flipped(new MemoryPort)
  val output = Aligned(new MemoryPort)

@generator
object MemoryProtection extends Generator[Parameters, UnitLayers, MemoryProtectionIO, UnitProbe]:
  override def moduleName(p: Parameters): String = "DitDahE2MemoryProtection"
  def architecture(p: Parameters) =
    val io = summon[Interface[MemoryProtectionIO]]
    given ClockScope = ClockScope.posedge(io.clock)
    given ResetScope = ResetScope.syncActiveHigh(io.reset)
    val active = RegInit(false.B)
    val denied = RegInit(false.B)
    val held = RegInit(false.B)
    val heldPermission = Reg(Bool())
    val heldLineAllowed = Option.when(p.iCacheBytes > 0)(Reg(Bool()))
    val permitted = held.?(heldPermission, io.allowed)
    if p.iCacheBytes > 0 then
      io.outputLineAllowed.get := held.?(heldLineAllowed.get, io.lineAllowed.get)
    io.input.response.valid := active & (denied | io.output.response.valid)
    io.input.response.bits.data := denied.?(0.U(32), io.output.response.bits.data)
    io.input.response.bits.fault := denied | io.output.response.bits.fault
    io.output.response.ready := active & !denied & io.input.response.ready
    val complete = io.input.response.valid & io.input.response.ready
    val available = !active | complete
    io.output.request.valid := available & io.input.request.valid & permitted
    io.output.request.bits :<= io.input.request.bits
    io.input.request.ready := available & (!permitted | io.output.request.ready)
    val accepted = io.input.request.valid & io.input.request.ready
    // Preserve the decision for every offer that crosses a clock edge.
    when(io.input.request.valid & !io.input.request.ready & !held) {
      held := true.B
      heldPermission := io.allowed
      if p.iCacheBytes > 0 then heldLineAllowed.get := io.lineAllowed.get
    }
    when(complete) { active := false.B }
    when(accepted) {
      active := true.B
      denied := !permitted
      held := false.B
    }

    DitDahE2Formal.assume(p.enableFormalLayers) {
      val inReqPayload = io.input.request.bits.address.asBits ##
        io.input.request.bits.machine.asBits ##
        io.input.request.bits.write.asBits ##
        io.input.request.bits.data.asBits ##
        io.input.request.bits.mask.asBits ##
        io.input.request.bits.size.asBits ##
        io.input.request.bits.operation.asBits
      DitDahE2Formal.assumeDecoupledStable(
        io.input.request.valid, io.input.request.ready, inReqPayload, 76, "prot_input_req_stable"
      )
      DitDahE2Formal.assumeDecoupledStable(
        io.output.response.valid, io.output.response.ready,
        io.output.response.bits.data.asBits ## io.output.response.bits.fault.asBits,
        33, "prot_output_resp_stable"
      )
    }

    DitDahE2Formal.safety(p.enableFormalLayers) {
      val outReqPayload = io.output.request.bits.address.asBits ##
        io.output.request.bits.machine.asBits ##
        io.output.request.bits.write.asBits ##
        io.output.request.bits.data.asBits ##
        io.output.request.bits.mask.asBits ##
        io.output.request.bits.size.asBits ##
        io.output.request.bits.operation.asBits
      DitDahE2Formal.assertDecoupledStable(
        io.output.request.valid, io.output.request.ready, outReqPayload, 76, "prot_output_req_stable"
      )
      DitDahE2Formal.assertDecoupledStable(
        io.input.response.valid, io.input.response.ready,
        io.input.response.bits.data.asBits ## io.input.response.bits.fault.asBits,
        33, "prot_input_resp_stable"
      )
      DitDahE2Formal.assertActive(!io.input.response.valid | active, "prot_no_spurious_resp")
      DitDahE2Formal.assertActive(
        !io.output.response.ready | (active & !denied & io.input.response.ready),
        "prot_output_resp_ready_guard"
      )
      DitDahE2Formal.assertActive(
        !(active & denied) |
          (io.input.response.valid & io.input.response.bits.fault &
            (io.input.response.bits.data === 0.U(32)) & !io.output.response.ready),
        "prot_denied_synthesizes_fault"
      )
      DitDahE2Formal.assertActive(
        !(active & !denied) |
          ((io.input.response.valid === io.output.response.valid) &
            (!io.input.response.valid |
              ((io.input.response.bits.data === io.output.response.bits.data) &
                (io.input.response.bits.fault === io.output.response.bits.fault)))),
        "prot_admitted_forwards_resp"
      )
      DitDahE2Formal.assertActive(
        !io.output.request.valid | (io.input.request.valid & permitted & available),
        "prot_output_req_implies_permitted"
      )
      DitDahE2Formal.assertActive(
        !(io.input.request.valid & !permitted & available) | io.input.request.ready,
        "prot_denied_accept_when_available"
      )
      if p.iCacheBytes > 0 then
        DitDahE2Formal.assertActive(
          !io.output.request.valid |
            (io.outputLineAllowed.get === held.?(heldLineAllowed.get, io.lineAllowed.get)),
          "prot_output_line_allowed_matches"
        )
    }

    DitDahE2Formal.cover(p.enableFormalLayers) {
      DitDahE2Formal.coverActive(complete & denied, "prot_cover_denied_fault")
      DitDahE2Formal.coverActive(complete & !denied & !io.output.response.bits.fault, "prot_cover_admitted_ok")
      DitDahE2Formal.coverActive(complete & !denied & io.output.response.bits.fault, "prot_cover_admitted_fault")
      DitDahE2Formal.coverActive(accepted & held & (heldPermission =/= io.allowed), "prot_cover_held_perm_preserved")
      if p.iCacheBytes > 0 then
        DitDahE2Formal.coverActive(io.output.request.valid & !io.outputLineAllowed.get, "prot_cover_partial_line_allowed")
    }
