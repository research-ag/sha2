/// SHA-256 digest module
///
/// Handles writing data to the digest and closing it with padding.
/// The functions in this module orchestrate:
/// * writing data to the digest's internal buffer
/// * processing the internal buffer to update the digest state
/// * processing full blocks of data directly from the input when possible
///
/// Methods:
///   writeBlob, writeArray, writeVarArray, writeAccessor, writeReader, writeIter,
///   writePadding, close

import Prim "mo:prim";

import _Buffer "../buffer";
import _State "../state";
import _ProcessMsg "../state/process/blocks/iter"; // state.process

import { type Digest } "../types";

module {
  let natToNat64 = Prim.natToNat64;
  let nat64To32 = Prim.nat64ToNat32;
  let nat8ToNat = Prim.nat8ToNat;
  let intToNat64Wrap = Prim.intToNat64Wrap;

  func writeData(x : Digest, data : Nat -> Nat8, sz : Nat, start : Nat, process_blocks : Nat -> Nat) {
    if (x.closed) Prim.trap("Sha256: write to closed digest");
    if (sz == start) return;
    let (buf, state) = (x.buffer, x.state);
    var pos = start;
    if (buf.i_msg > 0 or buf.i_byte != 0) {
      pos := buf.load_chunk(data, sz, start);
      if (buf.i_msg == 16) {
        state.process_block_from_msg(buf.msg);
        buf.i_msg := 0;
        buf.i_block +%= 1;
      };
    };
    let end = process_blocks(pos);
    buf.i_block +%= natToNat64(end - pos) / 64;
    ignore buf.load_chunk(data, sz, end);
    if (buf.i_msg == 16) {
      state.process_block_from_msg(buf.msg);
      buf.i_msg := 0;
      buf.i_block +%= 1;
    };
  };

  /// Write a `Blob` to the digest.
  /// Traps if `self` is closed.
  ///
  /// Specialized for `Blob` and inlined — it reads the blob directly via
  /// `load_chunk_blob` / `process_blocks_from_blob` rather than through the
  /// generic `writeData`'s accessor/processor closures, so it allocates
  /// nothing. Handles any alignment and length: fills the partial block, runs
  /// whole blocks directly from the blob, then packs the tail (fast for short
  /// and long inputs alike).
  public func writeBlob(self : Digest, data : Blob) {
    if (self.closed) Prim.trap("Sha256: write to closed digest");
    let sz = data.size();
    if (sz == 0) return;
    let (buf, state) = (self.buffer, self.state);
    var pos = 0;
    if (buf.i_msg > 0 or buf.i_byte != 0) {
      pos := buf.load_chunk_blob(data, sz, 0);
      if (buf.i_msg == 16) {
        state.process_block_from_msg(buf.msg);
        buf.i_msg := 0;
        buf.i_block +%= 1;
      };
    };
    // Run whole blocks directly from the blob — but only when block-aligned and
    // at least one full block remains, so sub-block inputs skip the call.
    if (buf.i_msg == 0 and pos + 64 <= sz) {
      let end = state.process_blocks_from_blob(data, pos);
      buf.i_block +%= natToNat64(end - pos) / 64;
      pos := end;
    };
    ignore buf.load_chunk_blob(data, sz, pos);
  };
  /// Write a `[Nat8]` array to the digest.
  /// Traps if `self` is closed.
  public func writeArray(self : Digest, data : [Nat8]) {
    func process_blocks(pos : Nat) : Nat = self.state.process_blocks_from_array(data, pos);
    writeData(self, func(i) = data[i], data.size(), 0, process_blocks);
  };
  /// Write a `[var Nat8]` array to the digest.
  /// Traps if `self` is closed.
  public func writeVarArray(self : Digest, data : [var Nat8]) {
    func process_blocks(pos : Nat) : Nat = self.state.process_blocks_from_vararray(data, pos);
    writeData(self, func(i) = data[i], data.size(), 0, process_blocks);
  };
  /// Write data from a positional accessor function.
  /// Traps if `self` is closed.
  public func writeAccessor(self : Digest, data : Nat -> Nat8, start : Nat, len : Nat) {
    let sz = start + len;
    func process_blocks(pos : Nat) : Nat = self.state.process_blocks_from_accessor(data, sz, pos);
    writeData(self, data, sz, start, process_blocks);
  };
  /// Write data from a reader function.
  /// Traps if `self` is closed.
  public func writeReader(self : Digest, data : () -> Nat8, len : Nat) {
    func process_blocks(pos : Nat) : Nat = self.state.process_blocks_from_reader(data, len, pos);
    writeData(self, func(_) = data(), len, 0, process_blocks);
  };

  /// Write data from an iterator to the digest.
  /// Traps if `self` is closed.
  public func writeIter(self : Digest, data : () -> ?Nat8) {
    if (self.closed) Prim.trap("Sha256: write to closed digest");
    let (buf, state) = (self.buffer, self.state);

    if (buf.i_msg > 0 or buf.i_byte != 0) {
      buf.load_iter(data);
      if (buf.i_msg == 16) {
        state.process_block_from_msg(buf.msg);
        buf.i_msg := 0;
        buf.i_block +%= 1;
      };
    };

    if (buf.i_msg > 0 or buf.i_byte != 0) return;

    // At a block boundary here (buf.i_msg == 0 and buf.i_byte == 0):
    // continue by reading entire blocks at once from the iterator.

    state.process(data, buf); // _ProcessMsg.process (state/process/blocks/iter.mo)
  };

  /// Write SHA256 padding to the digest.
  public func writePadding(x : Digest) : () {
    let (buf, state) = (x.buffer, x.state);
    // Fast path: at a block boundary (empty buffer) the entire padding is a
    // single block whose 16 message words are constant except the length, so
    // skip the 16-word buffer fill and compress the padding block directly.
    // Limited to messages whose bit length fits in Nat32 (< 512 MiB, i.e.
    // i_block < 2^23); larger messages fall through to the buffer path.
    if (buf.i_msg == 0 and buf.i_byte == 0 and buf.i_block < 0x80_0000) {
      let n_bits : Nat32 = nat64To32(buf.i_block) << 9; // i_block * 64 bytes * 8
      state.process_padding_block(n_bits);
      return;
    };
    let msg = buf.msg;
    var i_msg = buf.i_msg;
    // n_bits = length of message in bits
    // t = number of message bytes in the buffer
    let t : Nat8 = (i_msg << 2) +% buf.i_byte;
    let n_bits : Nat64 = ((buf.i_block << 6) +% intToNat64Wrap(nat8ToNat(t))) << 3;
    // separator byte, after the bytes of a word that was started
    msg[nat8ToNat(i_msg)] := switch (buf.i_byte) {
      case 0 0x8000_0000;
      case 1 (buf.word << 24) | 0x80_0000;
      case 2 (buf.word << 16) | 0x8000;
      case _ (buf.word << 8) | 0x80;
    };
    i_msg +%= 1;
    // zero padding with extra block if necessary
    if (i_msg > 14) {
      while (i_msg < 16) {
        msg[nat8ToNat(i_msg)] := 0;
        i_msg +%= 1;
      };
      state.process_block_from_msg(msg);
      i_msg := 0;
      // buf.i_block is not incremented: it is not used again after the padding.
    };
    // zero padding in last block
    while (i_msg < 14) {
      msg[nat8ToNat(i_msg)] := 0;
      i_msg +%= 1;
    };
    // 8 length bytes (big-endian) fill the last block exactly.
    msg[14] := nat64To32(n_bits >> 32);
    msg[15] := nat64To32(n_bits & 0xffff_ffff);
    state.process_block_from_msg(msg);
    // buf.i_msg is left as is: the buffer is not used again after the padding.
  };

  /// Finalize the digest by writing padding.
  /// Traps if `self` is closed.
  public func close(self : Digest) {
    if (self.closed) Prim.trap("Sha256: close of closed digest");
    self.closed := true;
    writePadding(self);
  };
};
