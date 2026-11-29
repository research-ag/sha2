import Prim "mo:prim";

module {
  let nat32To16 = Prim.nat32ToNat16;
  let nat16To32 = Prim.nat16ToNat32;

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

  /// Run the SHA256 compression on the padding block of a 64-byte message
  /// (bit length 512): the second block of every `Hasher` combine. The 16
  /// message words of this block are fixed (`w00 = 0x80000000`, `w01..w14 = 0`,
  /// `w15 = 512`), so the whole message schedule `w16..w63` is fixed too, and
  /// each round's `K[i] +% w[i]` is one constant. These 64 constants are
  /// precomputed and inlined below, so only the 64 rounds remain, with no
  /// schedule computation and no dependence on compiler constant folding.
  /// `test/hasher.test.mo` checks every combine against the `Digest` path,
  /// which validates the constants. Updates the 16 half-word state `self` in
  /// place.
  public func process(self : [var Nat16]) : () {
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

    let a_0 = a;
    let b_0 = b;
    let c_0 = c;
    let d_0 = d;
    let e_0 = e;
    let f_0 = f;
    let g_0 = g;
    let h_0 = h;

    // Each round adds the constant K[i] +% w[i] of the fixed padding block.
    // prettier-ignore
    do {
      // Ch(e,f,g) = g ^ (e & (f ^ g)) and Maj(a,b,c) = b ^ ((a ^ b) & (b ^ c)), three
      // operations each. A round's a ^ b is the next round's b ^ c, so mj0 and mj1
      // hold it in turn. Maj is taken after the registers have moved: c ^ (mj0 & mj1).
      var mj0 = 0 : Nat64; var mj1 = b ^ c;
      t := h +% 0xc28a2f98 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x71374491 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xb5c0fbcf +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xe9b5dba5 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x3956c25b +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x59f111f1 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x923f82a4 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xab1c5ed5 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xd807aa98 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x12835b01 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x243185be +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x550c7dc3 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x72be5d74 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x80deb1fe +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x9bdc06a7 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xc19bf374 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x649b69c1 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xf0fe4786 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x0fe1edc6 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x240cf254 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x4fe9346f +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x6cc984be +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x61b9411e +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x16f988fa +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xf2c65152 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xa88e5a6d +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xb019fc65 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xb9d99ec7 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x9a1231c3 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xe70eeaa0 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xfdb1232b +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xc7353eb0 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x3069bad5 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xcb976d5f +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x5a0f118f +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xdc1eeefd +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x0a35b689 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xde0b7a04 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x58f4ca9d +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xe15d5b16 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x007f3e86 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x37088980 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xa507ea32 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x6fab9537 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x17406110 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x0d8cd6f1 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xcdaa3b6d +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xc0bbbe37 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x83613bda +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xdb48a363 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x0b02e931 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x6fd15ca7 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x521afaca +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x31338431 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x6ed41a95 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x6d437890 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xc39c91f2 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x9eccabbd +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xb5c9a0e6 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x532fb63c +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xd2c741c6 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x07237ea3 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0xa4954b68 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj0 := b ^ c; a := ((t +% c ^ (mj0 & mj1) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
      t := h +% 0x4c191d76 +% g ^ (e & (f ^ g)) +% rot(e, 06) ^ rot(e, 11) ^ rot(e, 25); h := g; g := f; f := e; e := ((d +% t) & low) *% twice; d := c; c := b; b := a; mj1 := b ^ c; a := ((t +% c ^ (mj1 & mj0) +% rot(a, 02) ^ rot(a, 13) ^ rot(a, 22)) & low) *% twice;
    };

    a +%= a_0;
    b +%= b_0;
    c +%= c_0;
    d +%= d_0;
    e +%= e_0;
    f +%= f_0;
    g +%= g_0;
    h +%= h_0;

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
  };
};
