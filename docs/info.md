<!---

This file is used to generate your project datasheet. Please fill in the information below and delete any unused
sections.
-->

## How it works

AES-128 encryption (FIPS-197), encrypt only. One S-box is shared between SubBytes and the key schedule, and
round keys are generated on the fly. One block takes 261 clock cycles (about 10.4 us at 25 MHz).

## How to test

Strobes (WR, START, RD_NEXT) act on their rising edge. Hold each high for at least 3 clocks and low for at least 3.

1. Pulse reset.
2. Set KEY_SEL=1. For each of the 16 key bytes (first byte first), put it on DATA_IN and pulse WR.
3. Set KEY_SEL=0 and load the 16 plaintext bytes the same way.
4. Pulse START and wait for DONE.
5. Read DATA_OUT, pulse RD_NEXT, and repeat for 16 bytes.

Reload the key before every block, because the key register is consumed during encryption.

Test vector: key `000102030405060708090a0b0c0d0e0f`, plaintext `00112233445566778899aabbccddeeff`,
ciphertext `69c4e0d86a7b0430d8cdb78070b4c55a`.

This is an educational core with no side-channel countermeasures. Do not use it to protect real secrets.

## External hardware

None. The demo board microcontroller can drive all pins.
