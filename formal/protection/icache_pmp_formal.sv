// SPDX-FileCopyrightText: 2026 Huang Rui <vowstar@gmail.com>
// SPDX-License-Identifier: MIT
module icache_pmp_formal(
  input wire clock,
  input wire [11:0] pmp_address,
  input wire pmp_commitWrite,
  input wire [31:0] pmp_writeData,
  input wire icache_invalidate,
  input wire fetch_req_valid,
  input wire [31:0] fetch_req_bits_address,
  input wire fetch_req_bits_machine,
  input wire fetch_resp_ready,
  input wire mem_req_ready,
  input wire mem_resp_valid,
  input wire [31:0] mem_resp_bits_data,
  input wire mem_resp_bits_fault
);
  reg reset = 1'b1;
  always @(posedge clock) reset <= 1'b0;

  reg fetch_outstanding = 1'b0;
  reg fetch_held = 1'b0;
  reg fetch_denied = 1'b0;
  reg [31:0] held_fetch_addr = 32'd0;
  reg held_fetch_machine = 1'b1;
  reg mem_outstanding = 1'b0;

  wire [31:0] pmp_readData, pmp_writeMask, pmp_writtenData;
  wire pmp_implemented;
  wire pmp_inst_allowed, pmp_inst_line_allowed, pmp_data_allowed;

  wire fetch_req_ready, fetch_resp_valid, fetch_resp_bits_fault;
  wire [31:0] fetch_resp_bits_data;

  wire prot_line_allowed;
  wire prot_req_valid, prot_req_ready, prot_req_bits_write, prot_req_bits_machine;
  wire [31:0] prot_req_bits_address, prot_req_bits_data;
  wire [3:0] prot_req_bits_mask, prot_req_bits_operation;
  wire [1:0] prot_req_bits_size;
  wire prot_resp_valid, prot_resp_ready, prot_resp_bits_fault;
  wire [31:0] prot_resp_bits_data;

  wire mem_req_valid, mem_req_bits_write, mem_req_bits_machine, mem_resp_ready;
  wire [31:0] mem_req_bits_address, mem_req_bits_data;
  wire [3:0] mem_req_bits_mask, mem_req_bits_operation;
  wire [1:0] mem_req_bits_size;

  wire formal_active, formal_denied, formal_held, formal_heldPermission;
  wire [2:0] formal_state;
  wire [31:0] formal_reqAddr;
  wire formal_reqMachine, formal_reqLineAllowed, formal_fillSingle;
  wire [1:0] formal_fillWord;

  DitDahE2Pmp u_pmp (
    .clock(clock),
    .reset(reset),
    .address(pmp_address),
    .readData(pmp_readData),
    .writeMask(pmp_writeMask),
    .writtenData(pmp_writtenData),
    .implemented(pmp_implemented),
    .commitWrite(pmp_commitWrite),
    .writeData(pmp_writeData),
    .instruction_address(fetch_req_valid ? fetch_req_bits_address : formal_reqAddr),
    .instruction_size(2'd2),
    .instruction_machine(fetch_req_valid ? fetch_req_bits_machine : formal_reqMachine),
    .instruction_kind(2'd2),
    .instruction_allowed(pmp_inst_allowed),
    .instructionLineAllowed(pmp_inst_line_allowed),
    .data_address(mem_req_valid ? mem_req_bits_address : formal_reqAddr),
    .data_size(2'd2),
    .data_machine(mem_req_valid ? mem_req_bits_machine : formal_reqMachine),
    .data_kind(2'd2),
    .data_allowed(pmp_data_allowed)
  );

  DitDahE2MemoryProtection u_prot (
    .clock(clock),
    .reset(reset),
    .allowed(pmp_inst_allowed),
    .lineAllowed(pmp_inst_line_allowed),
    .outputLineAllowed(prot_line_allowed),
    .input_request_ready(fetch_req_ready),
    .input_request_valid(fetch_req_valid),
    .input_request_bits_address(fetch_req_bits_address),
    .input_request_bits_machine(fetch_req_bits_machine),
    .input_request_bits_write(1'b0),
    .input_request_bits_data(32'd0),
    .input_request_bits_mask(4'd0),
    .input_request_bits_size(2'd2),
    .input_request_bits_operation(4'd0),
    .input_response_ready(fetch_resp_ready),
    .input_response_valid(fetch_resp_valid),
    .input_response_bits_data(fetch_resp_bits_data),
    .input_response_bits_fault(fetch_resp_bits_fault),
    .output_request_ready(prot_req_ready),
    .output_request_valid(prot_req_valid),
    .output_request_bits_address(prot_req_bits_address),
    .output_request_bits_machine(prot_req_bits_machine),
    .output_request_bits_write(prot_req_bits_write),
    .output_request_bits_data(prot_req_bits_data),
    .output_request_bits_mask(prot_req_bits_mask),
    .output_request_bits_size(prot_req_bits_size),
    .output_request_bits_operation(prot_req_bits_operation),
    .output_response_ready(prot_resp_ready),
    .output_response_valid(prot_resp_valid),
    .output_response_bits_data(prot_resp_bits_data),
    .output_response_bits_fault(prot_resp_bits_fault),
    .formal_active(formal_active),
    .formal_denied(formal_denied),
    .formal_held(formal_held),
    .formal_heldPermission(formal_heldPermission)
  );

  DitDahE2InstructionCache u_icache (
    .clock(clock),
    .reset(reset),
    .invalidate(icache_invalidate),
    .lineFillAllowed(prot_line_allowed),
    .core_request_ready(prot_req_ready),
    .core_request_valid(prot_req_valid),
    .core_request_bits_address(prot_req_bits_address),
    .core_request_bits_machine(prot_req_bits_machine),
    .core_request_bits_write(prot_req_bits_write),
    .core_request_bits_data(prot_req_bits_data),
    .core_request_bits_mask(prot_req_bits_mask),
    .core_request_bits_size(prot_req_bits_size),
    .core_request_bits_operation(prot_req_bits_operation),
    .core_response_ready(prot_resp_ready),
    .core_response_valid(prot_resp_valid),
    .core_response_bits_data(prot_resp_bits_data),
    .core_response_bits_fault(prot_resp_bits_fault),
    .memory_request_ready(mem_req_ready),
    .memory_request_valid(mem_req_valid),
    .memory_request_bits_address(mem_req_bits_address),
    .memory_request_bits_machine(mem_req_bits_machine),
    .memory_request_bits_write(mem_req_bits_write),
    .memory_request_bits_data(mem_req_bits_data),
    .memory_request_bits_mask(mem_req_bits_mask),
    .memory_request_bits_size(mem_req_bits_size),
    .memory_request_bits_operation(mem_req_bits_operation),
    .memory_response_ready(mem_resp_ready),
    .memory_response_valid(mem_resp_valid),
    .memory_response_bits_data(mem_resp_bits_data),
    .memory_response_bits_fault(mem_resp_bits_fault),
    .formal_state(formal_state),
    .formal_reqAddr(formal_reqAddr),
    .formal_reqMachine(formal_reqMachine),
    .formal_reqLineAllowed(formal_reqLineAllowed),
    .formal_fillSingle(formal_fillSingle),
    .formal_fillWord(formal_fillWord)
  );

  wire fetch_req_fire = fetch_req_valid && fetch_req_ready;
  wire fetch_resp_fire = fetch_resp_valid && fetch_resp_ready;
  wire mem_req_fire = mem_req_valid && mem_req_ready;
  wire mem_resp_fire = mem_resp_valid && mem_resp_ready;

  always @(posedge clock) begin
    if (reset) begin
      fetch_outstanding <= 1'b0;
      fetch_held <= 1'b0;
      fetch_denied <= 1'b0;
      held_fetch_addr <= 32'd0;
      held_fetch_machine <= 1'b1;
      mem_outstanding <= 1'b0;
    end else begin
      assume(fetch_req_bits_address[1:0] == 2'b00);
      assume(fetch_resp_ready == fetch_outstanding);
      if (fetch_held) begin
        assume(fetch_req_valid);
        assume(fetch_req_bits_address == held_fetch_addr);
        assume(fetch_req_bits_machine == held_fetch_machine);
      end
      assume(!fetch_req_valid || fetch_held || !fetch_outstanding || fetch_resp_fire);
      assume(!pmp_commitWrite || (!fetch_outstanding && !fetch_held && !fetch_req_valid));
      assume(!mem_resp_valid || mem_outstanding);

      // Every external ICache fill or single-word read must be PMP-execute-permitted.
      core_icache_pmp_boundary_no_cross_fill:
        assert(!mem_req_valid || pmp_data_allowed);
      icache_pmp_same_line:
        assert(!mem_req_valid || (mem_req_bits_address[31:4] == formal_reqAddr[31:4]));

`ifdef REFINEMENT
      // Inductive state relations proved alongside the boundary property.
      icache_pmp_partial_single_word:
        assert(!mem_req_valid || formal_reqLineAllowed ||
               (mem_req_bits_address == {formal_reqAddr[31:2], 2'b00}));
      assert(!(fetch_held && fetch_outstanding));
      assert(formal_state <= 3'd4);
      assert(formal_active == fetch_outstanding);
      assert(formal_held == fetch_held);
      assert(!formal_active || (formal_denied == fetch_denied));
      assert((formal_state != 3'd0) == (formal_active && !formal_denied));
      assert(mem_outstanding == (formal_state == 3'd3));
      if (formal_held) begin
        assert(fetch_req_valid);
        assert(formal_heldPermission == pmp_inst_allowed);
        assert(prot_line_allowed == pmp_inst_line_allowed);
      end
      if (formal_state == 3'd1 || formal_state == 3'd2 || formal_state == 3'd3) begin
        assert(formal_reqAddr[1:0] == 2'b00);
        assert(pmp_data_allowed);
        if (!fetch_req_valid) begin
          assert(pmp_inst_allowed);
          assert(!formal_reqLineAllowed || pmp_inst_line_allowed);
        end
      end
      if (formal_state == 3'd2 || formal_state == 3'd3) begin
        assert(!fetch_req_valid);
        assert(formal_fillSingle == !formal_reqLineAllowed);
        assert(!formal_fillSingle || (formal_fillWord == formal_reqAddr[3:2]));
      end
`endif

      if (fetch_resp_fire) begin
        fetch_outstanding <= 1'b0;
      end
      if (fetch_req_valid && !fetch_req_ready && !fetch_held) begin
        fetch_held <= 1'b1;
        held_fetch_addr <= fetch_req_bits_address;
        held_fetch_machine <= fetch_req_bits_machine;
      end
      if (fetch_req_fire) begin
        fetch_outstanding <= 1'b1;
        fetch_denied <= !pmp_inst_allowed;
        fetch_held <= 1'b0;
      end
      if (mem_resp_fire) mem_outstanding <= 1'b0;
      if (mem_req_fire) mem_outstanding <= 1'b1;

      cover_partial_line_single_word_bypass:
        cover(mem_req_valid && !formal_reqLineAllowed && pmp_data_allowed &&
              (mem_req_bits_address == 32'h0000_0ffc));
      cover_page_boundary_0ffc_allowed_fill:
        cover(mem_req_valid && formal_reqLineAllowed && pmp_data_allowed &&
              (formal_reqAddr == 32'h0000_0ffc) && (mem_req_bits_address == 32'h0000_0ff0));
      cover_page_boundary_1000_denied:
        cover(fetch_req_valid && fetch_req_ready &&
              (fetch_req_bits_address == 32'h0000_1000) && !pmp_inst_allowed && !prot_req_valid);
      cover_wraparound_fffffffc_partial:
        cover(mem_req_valid && !formal_reqLineAllowed && pmp_data_allowed &&
              (mem_req_bits_address == 32'hffff_fffc));
      cover_wraparound_00000000_denied:
        cover(fetch_req_valid && fetch_req_ready &&
              (fetch_req_bits_address == 32'h0000_0000) && !pmp_inst_allowed && !prot_req_valid);
    end
  end
endmodule
