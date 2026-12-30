(* session.sig

   Pure session handling, two backends sharing one data model.

   A `session` is an ordered string -> string map (insertion order preserved,
   last write wins). Helpers `get`/`put`/`remove`/`toList`/`fromList` are pure.

   Backends:
   - `Memory`: a server-side store keyed by session id. `create` makes the
     id from secure random bytes that the caller supplies; the store is an immutable value threaded
     through `load`/`save`/`destroy`. Good for tests and single-process apps.
   - `SignedCookie`: stateless. The whole session is JSON-serialized and stored
     in an HMAC-signed cookie value (sml-crypto); `decode` verifies and parses
     it back, rejecting tampered payloads. No server storage. *)

signature SESSION =
sig
  type session

  val empty   : session
  val get     : session -> string -> string option
  val put     : session -> string -> string -> session
  val remove  : session -> string -> session
  val toList  : session -> (string * string) list
  val fromList : (string * string) list -> session

  (* JSON round-trip used by the cookie backend (also handy directly). *)
  val toJson   : session -> string
  val fromJson : string -> session option

  structure Memory :
  sig
    type store
    val empty   : store
    (* Raised by `create`; the string says what is wrong with the bytes. *)
    exception Entropy of string
    (* `create store entropy sess` stores `sess` under a new id, the lowercase
       hex form of `entropy`, and returns the id and the new store.
       Whoever knows an id owns the session, so `entropy` must be 16 or more
       bytes taken from the operating system's secure generator (such as
       /dev/urandom) for this one call. Raises Entropy for fewer than 16 bytes,
       and for bytes whose id is already in the store: they were used before.
       It cannot tell whether the bytes are really random, or were used for a
       session that has since been destroyed. *)
    val create  : store -> string -> session -> string * store
    val load    : store -> string -> session option
    val save    : store -> string -> session -> store
    val destroy : store -> string -> store
  end

  structure SignedCookie :
  sig
    (* key -> session -> signed cookie value (use as a Set-Cookie value). *)
    val encode : string -> session -> string
    (* key -> cookie value -> SOME session if signature + JSON are valid
       and the value is spelled exactly as `encode` writes it. *)
    val decode : string -> string -> session option
  end
end
