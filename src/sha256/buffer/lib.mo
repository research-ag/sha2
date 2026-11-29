/// SHA256 message buffer operations.

import VarArray "mo:core/VarArray";
import Prim "mo:prim";
import { type Buffer } "../types";

module {

  /// Create a new empty buffer.
  public func new() : Buffer = {
    msg : [var Nat32] = [var 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var i_msg : Nat8 = 0;
    var i_block : Nat64 = 0;
    var i_byte : Nat8 = 0;
    var word : Nat32 = 0;
  };

  /// Reset the buffer state.
  public func reset(self : Buffer) {
    self.i_msg := 0;
    self.i_block := 0;
    self.i_byte := 0;
  };

  /// Create an independent copy of the buffer.
  public func clone(self : Buffer) : Buffer = {
    msg = self.msg.clone();
    var i_msg = self.i_msg;
    var i_block = self.i_block;
    var i_byte = self.i_byte;
    var word = self.word;
  };

  let nat8ToNat = Prim.nat8ToNat;

  func w8(b : Nat8) : Nat32 = Prim.nat16ToNat32(Prim.nat8ToNat16(b));

  /// Load bytes obtained via `at(i)` for `i` in `[start, sz)` into the SHA256 message buffer, stopping when the buffer fills (16 words) or when `i` reaches `sz`.
  /// Returns the index just past the last byte consumed.
  public func load_chunk(self : Buffer, at : Nat -> Nat8, sz : Nat, start : Nat) : (end : Nat) {
    if (start >= sz) return start;
    var i = start;
    let msg = self.msg;
    var i_msg = self.i_msg;
    if (self.i_byte != 0) {
      // Complete the word that was started by an earlier call.
      var n = self.i_byte;
      var w = self.word;
      while (i < sz and n < 4) {
        w := w << 8 | w8(at(i));
        n +%= 1;
        i += 1;
      };
      if (n < 4) {
        self.word := w;
        self.i_byte := n;
        return i;
      };
      msg[nat8ToNat(i_msg)] := w;
      i_msg +%= 1;
      self.i_byte := 0;
      if (i_msg == 16) {
        self.i_msg := i_msg;
        return i;
      };
    };
    // Read whole words (four bytes) up to i_max; up to three trailing bytes
    // are handled by the loop below.
    let i_max : Nat = i + ((sz - i) / 4) * 4;
    while (i < i_max) {
      msg[nat8ToNat(i_msg)] := w8(at(i)) << 24 | w8(at(i + 1)) << 16 | w8(at(i + 2)) << 8 | w8(at(i + 3));
      i_msg +%= 1;
      i += 4;
      if (i_msg == 16) {
        self.i_msg := i_msg;
        return i;
      };
    };
    if (i < sz) {
      var n : Nat8 = 0;
      var w : Nat32 = 0;
      while (i < sz) {
        w := w << 8 | w8(at(i));
        n +%= 1;
        i += 1;
      };
      self.word := w;
      self.i_byte := n;
    };
    self.i_msg := i_msg;
    return i;
  };

  /// Like `load_chunk`, but reads directly from a `Blob` instead of through an
  /// accessor function — avoids allocating a closure on every call.
  public func load_chunk_blob(self : Buffer, data : Blob, sz : Nat, start : Nat) : (end : Nat) {
    if (start >= sz) return start;
    var i = start;
    let msg = self.msg;
    var i_msg = self.i_msg;
    if (self.i_byte != 0) {
      var n = self.i_byte;
      var w = self.word;
      while (i < sz and n < 4) {
        w := w << 8 | w8(data[i]);
        n +%= 1;
        i += 1;
      };
      if (n < 4) {
        self.word := w;
        self.i_byte := n;
        return i;
      };
      msg[nat8ToNat(i_msg)] := w;
      i_msg +%= 1;
      self.i_byte := 0;
      if (i_msg == 16) {
        self.i_msg := i_msg;
        return i;
      };
    };
    let i_max : Nat = i + ((sz - i) / 4) * 4;
    while (i < i_max) {
      msg[nat8ToNat(i_msg)] := w8(data[i]) << 24 | w8(data[i + 1]) << 16 | w8(data[i + 2]) << 8 | w8(data[i + 3]);
      i_msg +%= 1;
      i += 4;
      if (i_msg == 16) {
        self.i_msg := i_msg;
        return i;
      };
    };
    if (i < sz) {
      var n : Nat8 = 0;
      var w : Nat32 = 0;
      while (i < sz) {
        w := w << 8 | w8(data[i]);
        n +%= 1;
        i += 1;
      };
      self.word := w;
      self.i_byte := n;
    };
    self.i_msg := i_msg;
    return i;
  };

  /// Load bytes pulled from the iterator `next` into the SHA256 message buffer, stopping when the buffer fills (16 words) or when `next` returns `null`.
  public func load_iter(self : Buffer, next : () -> ?Nat8) {
    let msg = self.msg;
    var i_msg = self.i_msg;
    if (self.i_byte != 0) {
      // Complete the word that was started by an earlier call.
      var n = self.i_byte;
      var w = self.word;
      while (n < 4) {
        let ?val = next() else {
          self.word := w;
          self.i_byte := n;
          return;
        };
        w := w << 8 | w8(val);
        n +%= 1;
      };
      msg[nat8ToNat(i_msg)] := w;
      i_msg +%= 1;
      self.i_byte := 0;
    };

    while (i_msg < 16) {
      let ?val0 = next() else {
        self.i_msg := i_msg;
        return;
      };
      let ?val1 = next() else {
        self.word := w8(val0);
        self.i_byte := 1;
        self.i_msg := i_msg;
        return;
      };
      let ?val2 = next() else {
        self.word := w8(val0) << 8 | w8(val1);
        self.i_byte := 2;
        self.i_msg := i_msg;
        return;
      };
      let ?val3 = next() else {
        self.word := w8(val0) << 16 | w8(val1) << 8 | w8(val2);
        self.i_byte := 3;
        self.i_msg := i_msg;
        return;
      };
      msg[nat8ToNat(i_msg)] := w8(val0) << 24 | w8(val1) << 16 | w8(val2) << 8 | w8(val3);
      i_msg +%= 1;
    };
    self.i_msg := i_msg;
  };
};
