/*
 * Tiny Tapeout wrapper for the AES-128 encryption core.
 * SPDX-License-Identifier: Apache-2.0
 */

`default_nettype none

module tt_um_mayankish_aes128 (
    input  wire [7:0] ui_in,    // data byte
    output wire [7:0] uo_out,   // ciphertext byte
    input  wire [7:0] uio_in,   // [0] WR, [1] KEY_SEL, [2] START, [3] RD_NEXT
    output wire [7:0] uio_out,  // [4] BUSY, [5] DONE
    output wire [7:0] uio_oe,
    input  wire       ena,
    input  wire       clk,
    input  wire       rst_n
);

  // 2-flop synchronisers plus rising-edge detect for the strobes {RD, START, WR}
  reg [2:0] sync0, sync1, prev;
  always @(posedge clk) begin
    if (!rst_n) begin
      sync0 <= 3'b0;
      sync1 <= 3'b0;
      prev  <= 3'b0;
    end else begin
      sync0 <= {uio_in[3], uio_in[2], uio_in[0]};
      sync1 <= sync0;
      prev  <= sync1;
    end
  end
  wire [2:0] pulse = sync1 & ~prev;

  wire busy, done;

  // ui_in and KEY_SEL must stay stable while WR is high (at least 3 clocks)
  aes_core u_core (
      .clk      (clk),
      .rst_n    (rst_n),
      .load_data(pulse[0] & ~uio_in[1]),
      .load_key (pulse[0] &  uio_in[1]),
      .start    (pulse[1]),
      .read_next(pulse[2]),
      .din      (ui_in),
      .dout     (uo_out),
      .busy     (busy),
      .done     (done)
  );

  assign uio_out = {2'b00, done, busy, 4'b0000};
  assign uio_oe  = 8'b0011_0000;

  wire _unused = &{ena, uio_in[7:4], 1'b0};

endmodule
