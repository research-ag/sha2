import Prim "mo:prim";
import K "../constants";
import { type Buffer } "../../../types";
import _Buffer "../../../buffer"; // buf.load_chunk

module {
  let nat32To16 = Prim.nat32ToNat16;
  let nat16To32 = Prim.nat16ToNat32;
  let nat8To16 = Prim.nat8ToNat16;

  // The compression runs on `Nat64` values that hold a 32-bit word twice, in
  // the low and in the high half. Rotating such a value rotates the word and
  // keeps it doubled, so a rotation is a single instruction, where a `Nat32`
  // rotation costs several on the 64-bit heap. A right shift by n is taken
  // from the upper copy, as `>> (32 + n)`. XOR, AND and addition work on the
  // low half; a sum is correct only there, and is doubled again with
  // `(x & low) *% twice` wherever a rotation or shift follows.
  let low : Nat64 = 0xffff_ffff;
  let twice : Nat64 = 0x1_0000_0001;
  let to64 = Prim.nat32ToNat64;
  let to32 = Prim.nat64ToNat32;

  func rot(x : Nat64, y : Nat64) : Nat64 = x <>> y;

  /// Consume bytes from the iterator `data` in 64-byte chunks, running the SHA256 compression on each full block and updating the 16 half-word state `self` in place. Stops when `data` returns `null`; any trailing partial block is left in `buf` for the digest finalizer to flush.
  public func process(self : [var Nat16], data : () -> ?Nat8, buf : Buffer) {
    var blocks : Nat64 = 0;
    // load state registers
    var a = to64(nat16To32(self[0]) << 16 | nat16To32(self[1])) *% twice;
    var b = to64(nat16To32(self[2]) << 16 | nat16To32(self[3]));
    var c = to64(nat16To32(self[4]) << 16 | nat16To32(self[5]));
    var d = to64(nat16To32(self[6]) << 16 | nat16To32(self[7]));
    var e = to64(nat16To32(self[8]) << 16 | nat16To32(self[9])) *% twice;
    var f = to64(nat16To32(self[10]) << 16 | nat16To32(self[11]));
    var g = to64(nat16To32(self[12]) << 16 | nat16To32(self[13]));
    var h = to64(nat16To32(self[14]) << 16 | nat16To32(self[15]));
    var t = 0 : Nat64;

    let backup : [var Nat8] = [var 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var pos = 0;
    ignore do ? {
      // prettier-ignore
      loop {
        let b00 = data()!; backup[0] := b00; pos := 1;
        let b01 = data()!; backup[1] := b01; pos := 2;
        let b02 = data()!; backup[2] := b02; pos := 3;
        let b03 = data()!; backup[3] := b03; pos := 4;
        let b04 = data()!; backup[4] := b04; pos := 5;
        let b05 = data()!; backup[5] := b05; pos := 6;
        let b06 = data()!; backup[6] := b06; pos := 7;
        let b07 = data()!; backup[7] := b07; pos := 8;
        let b08 = data()!; backup[8] := b08; pos := 9;
        let b09 = data()!; backup[9] := b09; pos := 10;
        let b10 = data()!; backup[10] := b10; pos := 11;
        let b11 = data()!; backup[11] := b11; pos := 12;
        let b12 = data()!; backup[12] := b12; pos := 13;
        let b13 = data()!; backup[13] := b13; pos := 14;
        let b14 = data()!; backup[14] := b14; pos := 15;
        let b15 = data()!; backup[15] := b15; pos := 16;
        let b16 = data()!; backup[16] := b16; pos := 17;
        let b17 = data()!; backup[17] := b17; pos := 18;
        let b18 = data()!; backup[18] := b18; pos := 19;
        let b19 = data()!; backup[19] := b19; pos := 20;
        let b20 = data()!; backup[20] := b20; pos := 21;
        let b21 = data()!; backup[21] := b21; pos := 22;
        let b22 = data()!; backup[22] := b22; pos := 23;
        let b23 = data()!; backup[23] := b23; pos := 24;
        let b24 = data()!; backup[24] := b24; pos := 25;
        let b25 = data()!; backup[25] := b25; pos := 26;
        let b26 = data()!; backup[26] := b26; pos := 27;
        let b27 = data()!; backup[27] := b27; pos := 28;
        let b28 = data()!; backup[28] := b28; pos := 29;
        let b29 = data()!; backup[29] := b29; pos := 30;
        let b30 = data()!; backup[30] := b30; pos := 31;
        let b31 = data()!; backup[31] := b31; pos := 32;
        let b32 = data()!; backup[32] := b32; pos := 33;
        let b33 = data()!; backup[33] := b33; pos := 34;
        let b34 = data()!; backup[34] := b34; pos := 35;
        let b35 = data()!; backup[35] := b35; pos := 36;
        let b36 = data()!; backup[36] := b36; pos := 37;
        let b37 = data()!; backup[37] := b37; pos := 38;
        let b38 = data()!; backup[38] := b38; pos := 39;
        let b39 = data()!; backup[39] := b39; pos := 40;
        let b40 = data()!; backup[40] := b40; pos := 41;
        let b41 = data()!; backup[41] := b41; pos := 42;
        let b42 = data()!; backup[42] := b42; pos := 43;
        let b43 = data()!; backup[43] := b43; pos := 44;
        let b44 = data()!; backup[44] := b44; pos := 45;
        let b45 = data()!; backup[45] := b45; pos := 46;
        let b46 = data()!; backup[46] := b46; pos := 47;
        let b47 = data()!; backup[47] := b47; pos := 48;
        let b48 = data()!; backup[48] := b48; pos := 49;
        let b49 = data()!; backup[49] := b49; pos := 50;
        let b50 = data()!; backup[50] := b50; pos := 51;
        let b51 = data()!; backup[51] := b51; pos := 52;
        let b52 = data()!; backup[52] := b52; pos := 53;
        let b53 = data()!; backup[53] := b53; pos := 54;
        let b54 = data()!; backup[54] := b54; pos := 55;
        let b55 = data()!; backup[55] := b55; pos := 56;
        let b56 = data()!; backup[56] := b56; pos := 57;
        let b57 = data()!; backup[57] := b57; pos := 58;
        let b58 = data()!; backup[58] := b58; pos := 59;
        let b59 = data()!; backup[59] := b59; pos := 60;
        let b60 = data()!; backup[60] := b60; pos := 61;
        let b61 = data()!; backup[61] := b61; pos := 62;
        let b62 = data()!; backup[62] := b62; pos := 63;
        let b63 = data()!; backup[63] := b63; pos := 0;

        blocks +%= 1;

        let a_0 = a;
        let b_0 = b;
        let c_0 = c;
        let d_0 = d;
        let e_0 = e;
        let f_0 = f;
        let g_0 = g;
        let h_0 = h;
        let w00 = to64(nat16To32(nat8To16(b00)) << 24 | nat16To32(nat8To16(b01)) << 16 | nat16To32(nat8To16(b02)) << 8 | nat16To32(nat8To16(b03))) *% twice;
        let w01 = to64(nat16To32(nat8To16(b04)) << 24 | nat16To32(nat8To16(b05)) << 16 | nat16To32(nat8To16(b06)) << 8 | nat16To32(nat8To16(b07))) *% twice;
        let w02 = to64(nat16To32(nat8To16(b08)) << 24 | nat16To32(nat8To16(b09)) << 16 | nat16To32(nat8To16(b10)) << 8 | nat16To32(nat8To16(b11))) *% twice;
        let w03 = to64(nat16To32(nat8To16(b12)) << 24 | nat16To32(nat8To16(b13)) << 16 | nat16To32(nat8To16(b14)) << 8 | nat16To32(nat8To16(b15))) *% twice;
        let w04 = to64(nat16To32(nat8To16(b16)) << 24 | nat16To32(nat8To16(b17)) << 16 | nat16To32(nat8To16(b18)) << 8 | nat16To32(nat8To16(b19))) *% twice;
        let w05 = to64(nat16To32(nat8To16(b20)) << 24 | nat16To32(nat8To16(b21)) << 16 | nat16To32(nat8To16(b22)) << 8 | nat16To32(nat8To16(b23))) *% twice;
        let w06 = to64(nat16To32(nat8To16(b24)) << 24 | nat16To32(nat8To16(b25)) << 16 | nat16To32(nat8To16(b26)) << 8 | nat16To32(nat8To16(b27))) *% twice;
        let w07 = to64(nat16To32(nat8To16(b28)) << 24 | nat16To32(nat8To16(b29)) << 16 | nat16To32(nat8To16(b30)) << 8 | nat16To32(nat8To16(b31))) *% twice;
        let w08 = to64(nat16To32(nat8To16(b32)) << 24 | nat16To32(nat8To16(b33)) << 16 | nat16To32(nat8To16(b34)) << 8 | nat16To32(nat8To16(b35))) *% twice;
        let w09 = to64(nat16To32(nat8To16(b36)) << 24 | nat16To32(nat8To16(b37)) << 16 | nat16To32(nat8To16(b38)) << 8 | nat16To32(nat8To16(b39))) *% twice;
        let w10 = to64(nat16To32(nat8To16(b40)) << 24 | nat16To32(nat8To16(b41)) << 16 | nat16To32(nat8To16(b42)) << 8 | nat16To32(nat8To16(b43))) *% twice;
        let w11 = to64(nat16To32(nat8To16(b44)) << 24 | nat16To32(nat8To16(b45)) << 16 | nat16To32(nat8To16(b46)) << 8 | nat16To32(nat8To16(b47))) *% twice;
        let w12 = to64(nat16To32(nat8To16(b48)) << 24 | nat16To32(nat8To16(b49)) << 16 | nat16To32(nat8To16(b50)) << 8 | nat16To32(nat8To16(b51))) *% twice;
        let w13 = to64(nat16To32(nat8To16(b52)) << 24 | nat16To32(nat8To16(b53)) << 16 | nat16To32(nat8To16(b54)) << 8 | nat16To32(nat8To16(b55))) *% twice;
        let w14 = to64(nat16To32(nat8To16(b56)) << 24 | nat16To32(nat8To16(b57)) << 16 | nat16To32(nat8To16(b58)) << 8 | nat16To32(nat8To16(b59))) *% twice;
        let w15 = to64(nat16To32(nat8To16(b60)) << 24 | nat16To32(nat8To16(b61)) << 16 | nat16To32(nat8To16(b62)) << 8 | nat16To32(nat8To16(b63))) *% twice;
        let w16 = ((w00 +% rot(w01, 07) ^ rot(w01, 18) ^ (w01 >> 35) +% w09 +% rot(w14, 17) ^ rot(w14, 19) ^ (w14 >> 42)) & low) *% twice;
        let w17 = ((w01 +% rot(w02, 07) ^ rot(w02, 18) ^ (w02 >> 35) +% w10 +% rot(w15, 17) ^ rot(w15, 19) ^ (w15 >> 42)) & low) *% twice;
        let w18 = ((w02 +% rot(w03, 07) ^ rot(w03, 18) ^ (w03 >> 35) +% w11 +% rot(w16, 17) ^ rot(w16, 19) ^ (w16 >> 42)) & low) *% twice;
        let w19 = ((w03 +% rot(w04, 07) ^ rot(w04, 18) ^ (w04 >> 35) +% w12 +% rot(w17, 17) ^ rot(w17, 19) ^ (w17 >> 42)) & low) *% twice;
        let w20 = ((w04 +% rot(w05, 07) ^ rot(w05, 18) ^ (w05 >> 35) +% w13 +% rot(w18, 17) ^ rot(w18, 19) ^ (w18 >> 42)) & low) *% twice;
        let w21 = ((w05 +% rot(w06, 07) ^ rot(w06, 18) ^ (w06 >> 35) +% w14 +% rot(w19, 17) ^ rot(w19, 19) ^ (w19 >> 42)) & low) *% twice;
        let w22 = ((w06 +% rot(w07, 07) ^ rot(w07, 18) ^ (w07 >> 35) +% w15 +% rot(w20, 17) ^ rot(w20, 19) ^ (w20 >> 42)) & low) *% twice;
        let w23 = ((w07 +% rot(w08, 07) ^ rot(w08, 18) ^ (w08 >> 35) +% w16 +% rot(w21, 17) ^ rot(w21, 19) ^ (w21 >> 42)) & low) *% twice;
        let w24 = ((w08 +% rot(w09, 07) ^ rot(w09, 18) ^ (w09 >> 35) +% w17 +% rot(w22, 17) ^ rot(w22, 19) ^ (w22 >> 42)) & low) *% twice;
        let w25 = ((w09 +% rot(w10, 07) ^ rot(w10, 18) ^ (w10 >> 35) +% w18 +% rot(w23, 17) ^ rot(w23, 19) ^ (w23 >> 42)) & low) *% twice;
        let w26 = ((w10 +% rot(w11, 07) ^ rot(w11, 18) ^ (w11 >> 35) +% w19 +% rot(w24, 17) ^ rot(w24, 19) ^ (w24 >> 42)) & low) *% twice;
        let w27 = ((w11 +% rot(w12, 07) ^ rot(w12, 18) ^ (w12 >> 35) +% w20 +% rot(w25, 17) ^ rot(w25, 19) ^ (w25 >> 42)) & low) *% twice;
        let w28 = ((w12 +% rot(w13, 07) ^ rot(w13, 18) ^ (w13 >> 35) +% w21 +% rot(w26, 17) ^ rot(w26, 19) ^ (w26 >> 42)) & low) *% twice;
        let w29 = ((w13 +% rot(w14, 07) ^ rot(w14, 18) ^ (w14 >> 35) +% w22 +% rot(w27, 17) ^ rot(w27, 19) ^ (w27 >> 42)) & low) *% twice;
        let w30 = ((w14 +% rot(w15, 07) ^ rot(w15, 18) ^ (w15 >> 35) +% w23 +% rot(w28, 17) ^ rot(w28, 19) ^ (w28 >> 42)) & low) *% twice;
        let w31 = ((w15 +% rot(w16, 07) ^ rot(w16, 18) ^ (w16 >> 35) +% w24 +% rot(w29, 17) ^ rot(w29, 19) ^ (w29 >> 42)) & low) *% twice;
        let w32 = ((w16 +% rot(w17, 07) ^ rot(w17, 18) ^ (w17 >> 35) +% w25 +% rot(w30, 17) ^ rot(w30, 19) ^ (w30 >> 42)) & low) *% twice;
        let w33 = ((w17 +% rot(w18, 07) ^ rot(w18, 18) ^ (w18 >> 35) +% w26 +% rot(w31, 17) ^ rot(w31, 19) ^ (w31 >> 42)) & low) *% twice;
        let w34 = ((w18 +% rot(w19, 07) ^ rot(w19, 18) ^ (w19 >> 35) +% w27 +% rot(w32, 17) ^ rot(w32, 19) ^ (w32 >> 42)) & low) *% twice;
        let w35 = ((w19 +% rot(w20, 07) ^ rot(w20, 18) ^ (w20 >> 35) +% w28 +% rot(w33, 17) ^ rot(w33, 19) ^ (w33 >> 42)) & low) *% twice;
        let w36 = ((w20 +% rot(w21, 07) ^ rot(w21, 18) ^ (w21 >> 35) +% w29 +% rot(w34, 17) ^ rot(w34, 19) ^ (w34 >> 42)) & low) *% twice;
        let w37 = ((w21 +% rot(w22, 07) ^ rot(w22, 18) ^ (w22 >> 35) +% w30 +% rot(w35, 17) ^ rot(w35, 19) ^ (w35 >> 42)) & low) *% twice;
        let w38 = ((w22 +% rot(w23, 07) ^ rot(w23, 18) ^ (w23 >> 35) +% w31 +% rot(w36, 17) ^ rot(w36, 19) ^ (w36 >> 42)) & low) *% twice;
        let w39 = ((w23 +% rot(w24, 07) ^ rot(w24, 18) ^ (w24 >> 35) +% w32 +% rot(w37, 17) ^ rot(w37, 19) ^ (w37 >> 42)) & low) *% twice;
        let w40 = ((w24 +% rot(w25, 07) ^ rot(w25, 18) ^ (w25 >> 35) +% w33 +% rot(w38, 17) ^ rot(w38, 19) ^ (w38 >> 42)) & low) *% twice;
        let w41 = ((w25 +% rot(w26, 07) ^ rot(w26, 18) ^ (w26 >> 35) +% w34 +% rot(w39, 17) ^ rot(w39, 19) ^ (w39 >> 42)) & low) *% twice;
        let w42 = ((w26 +% rot(w27, 07) ^ rot(w27, 18) ^ (w27 >> 35) +% w35 +% rot(w40, 17) ^ rot(w40, 19) ^ (w40 >> 42)) & low) *% twice;
        let w43 = ((w27 +% rot(w28, 07) ^ rot(w28, 18) ^ (w28 >> 35) +% w36 +% rot(w41, 17) ^ rot(w41, 19) ^ (w41 >> 42)) & low) *% twice;
        let w44 = ((w28 +% rot(w29, 07) ^ rot(w29, 18) ^ (w29 >> 35) +% w37 +% rot(w42, 17) ^ rot(w42, 19) ^ (w42 >> 42)) & low) *% twice;
        let w45 = ((w29 +% rot(w30, 07) ^ rot(w30, 18) ^ (w30 >> 35) +% w38 +% rot(w43, 17) ^ rot(w43, 19) ^ (w43 >> 42)) & low) *% twice;
        let w46 = ((w30 +% rot(w31, 07) ^ rot(w31, 18) ^ (w31 >> 35) +% w39 +% rot(w44, 17) ^ rot(w44, 19) ^ (w44 >> 42)) & low) *% twice;
        let w47 = ((w31 +% rot(w32, 07) ^ rot(w32, 18) ^ (w32 >> 35) +% w40 +% rot(w45, 17) ^ rot(w45, 19) ^ (w45 >> 42)) & low) *% twice;
        let w48 = ((w32 +% rot(w33, 07) ^ rot(w33, 18) ^ (w33 >> 35) +% w41 +% rot(w46, 17) ^ rot(w46, 19) ^ (w46 >> 42)) & low) *% twice;
        let w49 = ((w33 +% rot(w34, 07) ^ rot(w34, 18) ^ (w34 >> 35) +% w42 +% rot(w47, 17) ^ rot(w47, 19) ^ (w47 >> 42)) & low) *% twice;
        let w50 = ((w34 +% rot(w35, 07) ^ rot(w35, 18) ^ (w35 >> 35) +% w43 +% rot(w48, 17) ^ rot(w48, 19) ^ (w48 >> 42)) & low) *% twice;
        let w51 = ((w35 +% rot(w36, 07) ^ rot(w36, 18) ^ (w36 >> 35) +% w44 +% rot(w49, 17) ^ rot(w49, 19) ^ (w49 >> 42)) & low) *% twice;
        let w52 = ((w36 +% rot(w37, 07) ^ rot(w37, 18) ^ (w37 >> 35) +% w45 +% rot(w50, 17) ^ rot(w50, 19) ^ (w50 >> 42)) & low) *% twice;
        let w53 = ((w37 +% rot(w38, 07) ^ rot(w38, 18) ^ (w38 >> 35) +% w46 +% rot(w51, 17) ^ rot(w51, 19) ^ (w51 >> 42)) & low) *% twice;
        let w54 = ((w38 +% rot(w39, 07) ^ rot(w39, 18) ^ (w39 >> 35) +% w47 +% rot(w52, 17) ^ rot(w52, 19) ^ (w52 >> 42)) & low) *% twice;
        let w55 = ((w39 +% rot(w40, 07) ^ rot(w40, 18) ^ (w40 >> 35) +% w48 +% rot(w53, 17) ^ rot(w53, 19) ^ (w53 >> 42)) & low) *% twice;
        let w56 = ((w40 +% rot(w41, 07) ^ rot(w41, 18) ^ (w41 >> 35) +% w49 +% rot(w54, 17) ^ rot(w54, 19) ^ (w54 >> 42)) & low) *% twice;
        let w57 = ((w41 +% rot(w42, 07) ^ rot(w42, 18) ^ (w42 >> 35) +% w50 +% rot(w55, 17) ^ rot(w55, 19) ^ (w55 >> 42)) & low) *% twice;
        let w58 = ((w42 +% rot(w43, 07) ^ rot(w43, 18) ^ (w43 >> 35) +% w51 +% rot(w56, 17) ^ rot(w56, 19) ^ (w56 >> 42)) & low) *% twice;
        let w59 = ((w43 +% rot(w44, 07) ^ rot(w44, 18) ^ (w44 >> 35) +% w52 +% rot(w57, 17) ^ rot(w57, 19) ^ (w57 >> 42)) & low) *% twice;
        let w60 = ((w44 +% rot(w45, 07) ^ rot(w45, 18) ^ (w45 >> 35) +% w53 +% rot(w58, 17) ^ rot(w58, 19) ^ (w58 >> 42)) & low) *% twice;
        let w61 = ((w45 +% rot(w46, 07) ^ rot(w46, 18) ^ (w46 >> 35) +% w54 +% rot(w59, 17) ^ rot(w59, 19) ^ (w59 >> 42)) & low) *% twice;
        let w62 = ((w46 +% rot(w47, 07) ^ rot(w47, 18) ^ (w47 >> 35) +% w55 +% rot(w60, 17) ^ rot(w60, 19) ^ (w60 >> 42)) & low) *% twice;
        let w63 = ((w47 +% rot(w48, 07) ^ rot(w48, 18) ^ (w48 >> 35) +% w56 +% rot(w61, 17) ^ rot(w61, 19) ^ (w61 >> 42)) & low) *% twice;

        // Ch(e,f,g) = g ^ (e & (f ^ g)) and Maj(a,b,c) = b ^ ((a ^ b) & (b ^ c)), three
        // operations each. A round's a ^ b is the next round's b ^ c, so mj0 and mj1
        // hold it in turn. Maj is taken after the registers have moved: c ^ (mj0 & mj1).
        var mj0 = 0 : Nat64; var mj1 = b ^ c;
        t := h +% K.K00+% w00 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K01+% w01 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K02+% w02 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K03+% w03 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K04+% w04 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K05+% w05 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K06+% w06 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K07+% w07 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K08+% w08 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K09+% w09 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K10+% w10 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K11+% w11 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K12+% w12 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K13+% w13 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K14+% w14 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K15+% w15 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K16+% w16 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K17+% w17 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K18+% w18 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K19+% w19 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K20+% w20 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K21+% w21 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K22+% w22 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K23+% w23 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K24+% w24 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K25+% w25 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K26+% w26 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K27+% w27 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K28+% w28 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K29+% w29 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K30+% w30 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K31+% w31 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K32+% w32 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K33+% w33 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K34+% w34 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K35+% w35 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K36+% w36 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K37+% w37 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K38+% w38 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K39+% w39 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K40+% w40 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K41+% w41 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K42+% w42 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K43+% w43 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K44+% w44 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K45+% w45 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K46+% w46 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K47+% w47 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K48+% w48 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K49+% w49 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K50+% w50 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K51+% w51 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K52+% w52 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K53+% w53 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K54+% w54 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K55+% w55 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K56+% w56 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K57+% w57 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K58+% w58 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K59+% w59 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K60+% w60 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K61+% w61 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K62+% w62 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
        t := h +% K.K63+% w63 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;

        // final addition
        a := ((a +% a_0) & low) *% twice;
        b +%= b_0;
        c +%= c_0;
        d +%= d_0;
        e := ((e +% e_0) & low) *% twice;
        f +%= f_0;
        g +%= g_0;
        h +%= h_0;

      };
    };
    // write state back to registers
    let a32 = to32(a & low);
    self[0] := nat32To16(a32 >> 16);
    self[1] := nat32To16(a32 & 0xffff);
    let b32 = to32(b & low);
    self[2] := nat32To16(b32 >> 16);
    self[3] := nat32To16(b32 & 0xffff);
    let c32 = to32(c & low);
    self[4] := nat32To16(c32 >> 16);
    self[5] := nat32To16(c32 & 0xffff);
    let d32 = to32(d & low);
    self[6] := nat32To16(d32 >> 16);
    self[7] := nat32To16(d32 & 0xffff);
    let e32 = to32(e & low);
    self[8] := nat32To16(e32 >> 16);
    self[9] := nat32To16(e32 & 0xffff);
    let f32 = to32(f & low);
    self[10] := nat32To16(f32 >> 16);
    self[11] := nat32To16(f32 & 0xffff);
    let g32 = to32(g & low);
    self[12] := nat32To16(g32 >> 16);
    self[13] := nat32To16(g32 & 0xffff);
    let h32 = to32(h & low);
    self[14] := nat32To16(h32 >> 16);
    self[15] := nat32To16(h32 & 0xffff);

    buf.i_block +%= blocks;

    // write remaining bytes from backup to buffer
    ignore buf.load_chunk(func(i) = backup[i], pos, 0);
  };

};
