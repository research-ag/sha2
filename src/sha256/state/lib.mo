import VarArray "mo:core/VarArray";
import Prim "mo:prim";

import fromBlob "process/blocks/blob";
import fromMerge "process/blocks/merge";
import fromLeaf "process/blocks/leaf";
import fromStateBlob "process/blocks/stateBlob";
import fromBlobState "process/blocks/blobState";
import fromArray "process/blocks/array";
import fromVarArray "process/blocks/varArray";
import fromAccessor "process/blocks/accessor";
import fromReader "process/blocks/reader";
import fromMsg "process/msg_buffer";
import fromPadding "process/padding";
import fromPadding512 "process/padding512";
import fromFold "process/fold";

module {
  /// SHA256 internal state: the 8 state words of 32 bits.
  public type State = [var Nat32];

  /// Overwrite the 8 words of `self` with the first 8 entries of `vals`.
  public func set(self : State, vals : [Nat32]) {
    // An index array, not `Nat.range`: the range allocates its iterator and
    // costs more than twice the instructions.
    for (i in [0, 1, 2, 3, 4, 5, 6, 7].values()) self[i] := vals[i];
  };
  /// Return an independent copy of the state array.
  public let clone = VarArray.clone;
  /// Run the SHA256 compression on every full 64-byte block in the input `Blob` (see `process/blocks/blob`).
  public let process_blocks_from_blob = fromBlob.process;
  /// Inner block of a merge: hash one block of `s1 ++ s2` (two 32-byte digests) from the IV, overwriting `self`; `s1`/`s2` may alias `self` (see `process/blocks/merge`).
  public let process_merge_block = fromMerge.process;
  /// Inner block of a leaf combine: hash one block of `b1 ++ b2` (two 32-byte blobs) from the IV, overwriting `self` (see `process/blocks/leaf`).
  public let process_leaf_block = fromLeaf.process;
  /// Inner block of a mixed combine: hash one block of `s1 ++ b2` (a 32-byte digest, then a 32-byte blob) from the IV, overwriting `self`; `s1` may alias `self` (see `process/blocks/stateBlob`).
  public let process_state_blob_block = fromStateBlob.process;
  /// Inner block of a mixed combine: hash one block of `b1 ++ s2` (a 32-byte blob, then a 32-byte digest) from the IV, overwriting `self`; `s2` may alias `self` (see `process/blocks/blobState`).
  public let process_blob_state_block = fromBlobState.process;
  /// Run the SHA256 compression on every full 64-byte block in the input `[Nat8]` (see `process/blocks/array`).
  public let process_blocks_from_array = fromArray.process;
  /// Run the SHA256 compression on every full 64-byte block in the input `[var Nat8]` (see `process/blocks/varArray`).
  public let process_blocks_from_vararray = fromVarArray.process;
  /// Run the SHA256 compression on every full 64-byte block read via a positional accessor (see `process/blocks/accessor`).
  public let process_blocks_from_accessor = fromAccessor.process;
  /// Run the SHA256 compression on every full 64-byte block read via a reader function (see `process/blocks/reader`).
  public let process_blocks_from_reader = fromReader.process;
  /// Run the SHA256 compression on a single block already loaded into the message buffer (see `process/msg_buffer`).
  public let process_block_from_msg = fromMsg.process;
  /// Run the SHA256 compression on the all-constant final padding block for a block-aligned message, encoding only the bit length (see `process/padding`).
  public let process_padding_block = fromPadding.process;
  /// Run the SHA256 compression on the padding block of a 64-byte message (bit length 512) with a precomputed message schedule; the second block of every `Hasher` combine (see `process/padding512`).
  public let process_padding_block_512 = fromPadding512.process;
  /// Hash the 32-byte digest held in `src` as a fresh message in one specialized block, overwriting `self` with `SHA256(src)`; `src` may alias `self` (see `process/fold`).
  public let process_fold_block = fromFold.process;

  /// Serialize `self` as a `[Nat8]` of the requested truncation length: `28` for SHA-224 or `32` for SHA-256.
  public func toNat8Array(self : State, len : Nat) : [Nat8] {
    let (d0, d1, d2, d3) = Prim.explodeNat32(self[0]);
    let (d4, d5, d6, d7) = Prim.explodeNat32(self[1]);
    let (d8, d9, d10, d11) = Prim.explodeNat32(self[2]);
    let (d12, d13, d14, d15) = Prim.explodeNat32(self[3]);
    let (d16, d17, d18, d19) = Prim.explodeNat32(self[4]);
    let (d20, d21, d22, d23) = Prim.explodeNat32(self[5]);
    let (d24, d25, d26, d27) = Prim.explodeNat32(self[6]);

    if (len == 28) return [d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15, d16, d17, d18, d19, d20, d21, d22, d23, d24, d25, d26, d27];

    let (d28, d29, d30, d31) = Prim.explodeNat32(self[7]);

    return [d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15, d16, d17, d18, d19, d20, d21, d22, d23, d24, d25, d26, d27, d28, d29, d30, d31];
  };

};
