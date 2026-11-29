/// SHA256 internal types.

module {
  /// Message buffer.
  /// `msg`: block buffer, one 64-byte block as 16 words of 32 bits.
  /// `i_msg`: number of complete words in `msg`.
  /// `i_block`: number of 64-byte blocks processed so far.
  /// `i_byte`: number of bytes (0 to 3) of the word being built in `word`.
  /// `word`: the word being built while `i_byte` is not 0; its bytes so far
  /// are in the low `8 * i_byte` bits, first byte highest.
  public type Buffer = {
    msg : [var Nat32];
    var i_msg : Nat8;
    var i_block : Nat64;
    var i_byte : Nat8;
    var word : Nat32;
  };

  /// SHA256 state (8 words of 32 bits).
  public type State = [var Nat32];

  /// Digest type without the algorithm field.
  /// `buffer`: message buffer.
  /// `state`: current hash state.
  /// `closed`: whether the digest has been finalized.
  public type Digest = {
    buffer : Buffer;
    state : State;
    var closed : Bool;
  };
};
