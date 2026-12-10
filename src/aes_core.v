/*
 * Compact AES-128 encryption core: one shared S-box, on-the-fly key schedule.
 * 261 clock cycles per block. Byte 0 (first byte loaded) sits in bits [127:120].
 * The key register is consumed by encryption: reload the key before every block.
 * SPDX-License-Identifier: Apache-2.0
 */

`default_nettype none

module aes_core (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       load_data,  // shift din into the plaintext register
    input  wire       load_key,   // shift din into the key register
    input  wire       start,
    input  wire       read_next,  // rotate to the next ciphertext byte
    input  wire [7:0] din,
    output wire [7:0] dout,
    output reg        busy,
    output reg        done
);

  localparam [2:0] P_KEY   = 3'd0,  // 4 cycles : w0 ^= SubWord(RotWord(w3)) ^ rcon
                   P_CHAIN = 3'd1,  // 1 cycle  : w1..w3 chaining
                   P_SUB   = 3'd2,  // 16 cycles: SubBytes
                   P_SHIFT = 3'd3,  // 1 cycle  : ShiftRows
                   P_MIX   = 3'd4;  // 4 cycles : MixColumns + AddRoundKey

  reg [127:0] s;      // AES state
  reg [127:0] k;      // round key
  reg [7:0]   rcon;
  reg [3:0]   cnt;
  reg [2:0]   phase;

  function [7:0] xtime(input [7:0] b);
    xtime = {b[6:0], 1'b0} ^ (b[7] ? 8'h1b : 8'h00);
  endfunction

  function [31:0] mixcol(input [31:0] c);
    reg [7:0] a0, a1, a2, a3, t;
    begin
      {a0, a1, a2, a3} = c;
      t = a0 ^ a1 ^ a2 ^ a3;
      mixcol = {a0 ^ t ^ xtime(a0 ^ a1), a1 ^ t ^ xtime(a1 ^ a2),
                a2 ^ t ^ xtime(a2 ^ a3), a3 ^ t ^ xtime(a3 ^ a0)};
    end
  endfunction

  // Byte n of the state (n = 0 is the most significant byte)
  `define B(n) s[127-8*(n) -: 8]
  wire [127:0] shifted = {`B(0),  `B(5),  `B(10), `B(15),
                          `B(4),  `B(9),  `B(14), `B(3),
                          `B(8),  `B(13), `B(2),  `B(7),
                          `B(12), `B(1),  `B(6),  `B(11)};
  `undef B

  // RotWord(w3), one byte per cycle
  reg [7:0] rot_byte;
  always @(*) begin
    case (cnt[1:0])
      2'd0:    rot_byte = k[23:16];
      2'd1:    rot_byte = k[15:8];
      2'd2:    rot_byte = k[7:0];
      default: rot_byte = k[31:24];
    endcase
  end

  // The single S-box is shared between the key schedule and SubBytes
  wire [7:0] sbox_in = (phase == P_KEY) ? rot_byte : s[127:120];
  wire [7:0] sbox_out;
  aes_sbox u_sbox (.a(sbox_in), .y(sbox_out));

  wire        last_round = (rcon == 8'h36);
  wire [31:0] new_col    = (last_round ? s[127:96] : mixcol(s[127:96])) ^ k[127:96];

  wire [31:0] w1n = k[95:64] ^ k[127:96];
  wire [31:0] w2n = k[63:32] ^ w1n;
  wire [31:0] w3n = k[31:0]  ^ w2n;

  // Control (reset)
  always @(posedge clk) begin
    if (!rst_n) begin
      busy  <= 1'b0;
      done  <= 1'b0;
      phase <= P_KEY;
      cnt   <= 4'd0;
      rcon  <= 8'h01;
    end else if (!busy) begin
      if (start) begin
        busy  <= 1'b1;
        done  <= 1'b0;
        phase <= P_KEY;
        cnt   <= 4'd0;
        rcon  <= 8'h01;
      end else if (load_data || load_key) begin
        done  <= 1'b0;
      end
    end else begin
      cnt <= cnt + 4'd1;
      case (phase)
        P_KEY:   if (cnt == 4'd3)  begin phase <= P_CHAIN; cnt <= 4'd0; end
        P_CHAIN: begin phase <= P_SUB; cnt <= 4'd0; end
        P_SUB:   if (cnt == 4'd15) begin phase <= P_SHIFT; cnt <= 4'd0; end
        P_SHIFT: begin phase <= P_MIX; cnt <= 4'd0; end
        default: if (cnt == 4'd3) begin
          cnt   <= 4'd0;
          phase <= P_KEY;
          if (last_round) begin
            busy <= 1'b0;
            done <= 1'b1;
          end else begin
            rcon <= xtime(rcon);
          end
        end
      endcase
    end
  end

  // Datapath (no reset: always loaded before use, saves area)
  always @(posedge clk) begin
    if (!busy) begin
      if (start)                  s <= s ^ k;                  // initial AddRoundKey
      else if (load_data)         s <= {s[119:0], din};
      else if (read_next && done) s <= {s[119:0], s[127:120]};
      if (load_key && !start)     k <= {k[119:0], din};
    end else begin
      case (phase)
        P_KEY:   k[127:96] <= {k[119:96],
                               k[127:120] ^ sbox_out ^ (cnt == 4'd0 ? rcon : 8'h00)};
        P_CHAIN: k[95:0]   <= {w1n, w2n, w3n};
        P_SUB:   s         <= {s[119:0], sbox_out};
        P_SHIFT: s         <= shifted;
        default: begin
          s <= {s[95:0], new_col};
          k <= {k[95:0], k[127:96]};  // back in place after 4 cycles
        end
      endcase
    end
  end

  // Never expose plaintext or intermediate round values on the pins
  assign dout = done ? s[127:120] : 8'h00;

endmodule
