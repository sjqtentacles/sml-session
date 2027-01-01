# sml-session

[![CI](https://github.com/sjqtentacles/sml-session/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-session/actions/workflows/ci.yml)

Pure session handling for Standard ML: one immutable `string -> string` session
model with two interchangeable backends — a server-side in-memory store and a
stateless HMAC-signed cookie. I/O-free, deterministic, and built test-first.
Dual-compiler: **MLton + Poly/ML**.

## Features

- **Session model** — an ordered, insertion-stable string map with pure
  `get` / `put` / `remove` / `toList` / `fromList`.
- **JSON serialization** — `toJson` / `fromJson` via
  [sml-json](https://github.com/sjqtentacles/sml-json) (flat object of strings).
  Integer fields carry an arbitrary-precision `IntInf.int`, so a large value
  (e.g. a millisecond timestamp like `1700000000000`) round-trips losslessly and
  identically on MLton (32-bit default `int`) and Poly/ML (63-bit `int`) — both
  fixed-width, so a naive `int` would overflow past their `Int` range.
  `fromJson` is lenient: it turns JSON integers and booleans into their text
  (`{"ts":1700000000000}` becomes the string `"1700000000000"`, and `-7`
  becomes `"~7"`) and lets a repeated key through, so `toJson` of its result
  need not be the text it read. `fromJsonStrict` accepts only strings with
  distinct keys; `fromJsonStrict (toJson s)` is always `s`.
- **Helpers and typed values** — `size`, `isEmpty`, `member`, `keys`, `values`,
  `fold`, `equal`, `sameBindings`, and `getInt` / `putInt` / `getBool` /
  `putBool` over the stored text.
- **`Memory` backend** — an immutable store keyed by session id. `create` makes
  the hex id from 16 or more secure random bytes that you pass in, so the
  library itself stays I/O-free. It raises `Entropy` for fewer than 16 bytes and
  for bytes whose id is already in the store. See [Session ids](#session-ids).
- **`SignedCookie` backend** — stateless: the session is JSON-encoded into an
  HMAC-SHA256 signed value via [sml-crypto](https://github.com/sjqtentacles/sml-crypto);
  `decode` verifies the signature and rejects tampered or wrong-key payloads.
- **Lifetimes** — time is an argument (`IntInf.int` seconds since the epoch),
  never a clock. `Memory.createAt` / `loadAt` / `touch` / `access` / `sweep`
  give idle and absolute timeouts; `SignedCookie.encodeFor` / `decodeFor` give
  cookies with an issue time, an expiry, a purpose, key rotation and a
  `minIat` cut-off. See [Lifetimes](#lifetimes).
- **Id renewal** — `Memory.regenerate` moves a session to a fresh id at login;
  `saveExisting` and `isValidId` keep a request from planting an id.
- **One signature for both backends** — `SESSION_BACKEND`, matched by
  `Session.MemoryBackend` and `Session.CookieBackend`, so request code can be
  a functor over the backend.
- **HTTP edge** — `SessionCookie` builds the `Set-Cookie` header (and the one
  that clears it) with [sml-cookie](https://github.com/sjqtentacles/sml-cookie)
  and reads the value back from a `Cookie` header. Optional: it has its own
  `session-cookie.mlb`. See [HTTP edge](#http-edge).

## API

```sml
type session
val empty    : session
val get      : session -> string -> string option
val put      : session -> string -> string -> session
val remove   : session -> string -> session
val toList   : session -> (string * string) list
val fromList : (string * string) list -> session
val toJson   : session -> string
val fromJson : string -> session option

structure Memory : sig
  type store
  val empty   : store
  exception Entropy of string
  val create  : store -> string -> session -> string * store   (* store -> random bytes -> session *)
  val load    : store -> string -> session option
  val save    : store -> string -> session -> store
  val destroy : store -> string -> store
end

structure SignedCookie : sig
  val encode : string -> session -> string          (* key -> session -> cookie value *)
  val decode : string -> string -> session option   (* key -> cookie value -> session *)
end
```

Added since (all of the above is unchanged):

```sml
type time = IntInf.int                               (* seconds since the Unix epoch *)
datatype ('a, 'e) result = Ok of 'a | Error of 'e

val fromJsonStrict : string -> session option        (* strings only, distinct keys *)
val size    : session -> int
val isEmpty : session -> bool
val member  : session -> string -> bool
val keys    : session -> string list
val values  : session -> string list
val fold    : (string * string * 'a -> 'a) -> 'a -> session -> 'a
val equal   : session * session -> bool              (* same bindings, same order *)
val sameBindings : session * session -> bool         (* any order *)
val getInt  : session -> string -> IntInf.int option
val putInt  : session -> string -> IntInf.int -> session
val getBool : session -> string -> bool option
val putBool : session -> string -> bool -> session

(* in Memory *)
val tryCreate    : store -> string -> session -> (string * store) option
val isValidId    : string -> bool
val saveExisting : store -> string -> session -> store option
val update       : store -> string -> (session -> session) -> store
val member       : store -> string -> bool
val count        : store -> int
val ids          : store -> string list
val regenerate   : store -> string -> string -> (string * store) option  (* store -> random bytes -> old id *)
type limits = {now : time, idle : time option, absolute : time option}
val createAt : store -> time -> string -> session -> (string * store) option
val loadAt   : store -> limits -> string -> session option
val touch    : store -> time -> string -> store
val access   : store -> limits -> string -> session option * store
val sweep    : store -> limits -> store * int
val times    : store -> string -> {created : time, lastUsed : time} option

(* in SignedCookie *)
datatype error = Malformed | BadSignature | BadPayload | Expired | NotYetValid | Revoked
val errorToString : error -> string
val validKey  : string -> bool                       (* 16 bytes or more *)
val encodeFor : {key : string, purpose : string, now : time, ttl : time option}
                -> session -> string
val decodeFor : {keys : string list, purpose : string, now : time, leeway : time,
                 minIat : time option} -> string -> (session * bool, error) result
val encodeAt  : {key : string, now : time, ttl : time option} -> session -> string
val decodeAt  : {key : string, now : time, leeway : time, minIat : time option}
                -> string -> (session, error) result
val decodeAny : string list -> {now : time, leeway : time, minIat : time option}
                -> string -> (session * bool, error) result
val inspectFor : {keys : string list, purpose : string} -> string
                 -> ({session : session, issuedAt : time, expires : time option,
                      rotated : bool}, error) result

signature SESSION_BACKEND = sig
  type session  type time  type state
  val read  : state -> time -> string -> session option
  val write : state -> time -> string option -> session -> (string * state) option
  val drop  : state -> string -> state
end
structure MemoryBackend : SESSION_BACKEND   (* state = {store, idle, absolute, entropy} *)
structure CookieBackend : SESSION_BACKEND   (* state = {keys, purpose, ttl, leeway, minIat} *)

(* from session-cookie.mlb, not sources.mlb *)
structure SessionCookie : sig
  type config = {name : string, path : string, domain : string option, secure : bool,
                 httpOnly : bool, sameSite : Cookie.same_site option, maxAge : int option}
  val maxBytes : int                                  (* 4096 *)
  val default  : string -> config                     (* Path=/, Secure, HttpOnly, SameSite=Lax *)
  val check    : config -> (unit, string) Session.result
  val setCookie         : config -> string -> (Cookie.set_cookie, string) Session.result
  val setCookieHeader   : config -> string -> (string, string) Session.result
  val clearCookie       : config -> Cookie.set_cookie
  val clearCookieHeader : config -> (string, string) Session.result
  val fromHeader    : config -> string -> string option
  val allFromHeader : config -> string -> string list
end
```

## Example

```sml
(* Stateless, signed-cookie session *)
val key  = "session-secret"
val sess = Session.fromList [("user","alice"), ("role","admin")]
val cookieValue = Session.SignedCookie.encode key sess
val SOME back   = Session.SignedCookie.decode key cookieValue
val SOME "alice" = Session.get back "user"

(* Server-side store; `osRandom` is defined below *)
val (sid, store)    = Session.Memory.create Session.Memory.empty (osRandom 16) sess
val SOME loaded     = Session.Memory.load store sid
```

## Session ids

Anyone who knows a session id can use that session, so ids must be impossible to
guess. Take fresh bytes from the operating system for every `create`:

```sml
(* n bytes from the operating system's secure generator (Linux, macOS, BSD) *)
fun osRandom n =
  let
    val f = BinIO.openIn "/dev/urandom"
    val v = BinIO.inputN (f, n) handle e => (BinIO.closeIn f; raise e)
  in
    BinIO.closeIn f;
    if Word8Vector.length v = n then Byte.bytesToString v
    else raise Fail "osRandom: too few bytes"
  end
```

Never use a seeded generator such as `sml-random` here: one output reveals all
the others.

Until December 2026, `create` took a `Random.t` and made guessable ids. Pass
`osRandom 16` instead, drop the returned generator, and discard sessions created
the old way. `Random` is no longer re-exported by this library.

Give a session a new id whenever its owner logs in or gains rights, so an id
that someone else planted or saw beforehand stops working:

```sml
val SOME (newId, store) = Session.Memory.regenerate store (osRandom 16) oldId
```

That keeps the session's times. Code written over `SESSION_BACKEND` does it
with two operations, which work for either backend; the new session's lifetime
starts at `now`:

```sml
fun login (state, now, old, sess) = B.write (B.drop state old) now NONE sess
```

Do not pass `old` to `write` there: the memory backend would keep the id. NONE
means nothing was stored (the memory backend has run out of random bytes, or
the cookie backend has no key); refuse the login and keep the old `state`.

`save` stores under any id it is given. On a request path use `saveExisting`,
which refuses an id the store does not hold, and `isValidId` before an id from
a cookie reaches a log. `isValidId` accepts ids of 32 to 128 digits, that is,
made from 16 to 64 bytes.

## Lifetimes

Nothing here reads a clock: pass the current time in seconds since the Unix
epoch, as an `IntInf.int`.

```sml
(* server-side: 15 minutes idle, 8 hours in all *)
fun limits now = {now = now, idle = SOME 900, absolute = SOME 28800}
val SOME (sid, store) = Session.Memory.createAt store now (osRandom 16) sess
val (found, store)    = Session.Memory.access store (limits now) sid   (* per request *)
val (store, removed)  = Session.Memory.sweep store (limits now)        (* now and then *)
```

`access` returns the session and marks it used, or removes it if it has
expired. `loadAt` only looks. A session made by the older `create` or `save`
carries no times and never expires until `touch` or `access` stamps it.

```sml
(* stateless: a cookie for one purpose that lasts an hour *)
val cookie = Session.SignedCookie.encodeFor
               {key = currentKey, purpose = "login", now = now, ttl = SOME 3600} sess
case Session.SignedCookie.decodeFor
       {keys = [currentKey, previousKey], purpose = "login", now = now,
        leeway = 30, minIat = NONE} cookie of
    Session.Ok (sess, reissue) => ...   (* reissue = true: an older key matched *)
  | Session.Error e => ...              (* Session.SignedCookie.errorToString e *)
```

These cookies are signed with sml-crypto's `Token.signWith` under a context
that names this library and the purpose, so a cookie made for one purpose, a
cookie from the older `encode`, or a `Token.sign` value made elsewhere with
the same key is refused. `minIat = SOME t` refuses every cookie issued before
`t`, which is the only way to revoke a stateless cookie.

## HTTP edge

```sml
val config = SessionCookie.default "__Host-sid"
val Session.Ok header = SessionCookie.setCookieHeader config cookie
(* header = "__Host-sid=...; Path=/; Secure; HttpOnly; SameSite=Lax" *)
val value = SessionCookie.fromHeader config requestCookieHeader   (* string option *)
val Session.Ok bye = SessionCookie.clearCookieHeader config       (* at logout *)
```

`setCookie` returns an error instead of a cookie that a browser would drop or
misread: a name that is not a token, a value with a character a cookie cannot
hold, `name=value` over 4096 bytes, a `__Host-` name without Secure, Path=/
and no Domain, a `__Secure-` name without Secure, or SameSite=None without
Secure. When a request carries several cookies of the configured name (a
sibling subdomain can plant one), `allFromHeader` returns all of them so that
each can be verified in turn.

`SessionCookie` is optional, because it needs sml-cookie. Choose one line for
your `.mlb`:

```
lib/github.com/sjqtentacles/sml-session/sources.mlb          Session only
lib/github.com/sjqtentacles/sml-session/session-cookie.mlb   Session and SessionCookie
```

| file | libraries that must be vendored beside `sml-session/` |
|---|---|
| `sources.mlb` (also `sml-session.mlb`) | sml-crypto, sml-codec, sml-json, sml-parsec |
| `session-cookie.mlb` | those, and sml-cookie, sml-datetime |

`session-cookie.mlb` also puts sml-cookie's and sml-datetime's own top-level
names (`Cookie`, `SignedCookie`, `DateTime` and their signatures) in scope.

## Security properties

- A signed cookie is readable by whoever holds it: the payload is Base64, not
  encryption. Do not put secrets in a cookie session.
- `encode` / `decode` cookies never expire. Use `encodeFor` / `decodeFor`.
- A stateless cookie cannot be withdrawn one at a time on the server. Clear it
  in the browser, keep its lifetime short, or raise `minIat`.
- Keys shorter than 16 bytes are accepted by every function; call `validKey`
  once at start-up. Use 32 random bytes.
- Every `Memory` operation scans the store, so cost per request grows with the
  number of live sessions; it suits tests and small single-process programs.

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
builds a session with `put`, round-trips it through JSON, stores and loads it
in the `Memory` backend under an id made from fixed demo bytes, and encodes/decodes it through
`SignedCookie` (including rejecting a tampered cookie), then shows typed
values, idle expiry and id renewal in the `Memory` backend, a cookie with an
expiry, a purpose and a key rotation, and the `Set-Cookie` headers (output is
byte-identical under MLton and Poly/ML):

```
sml-session demo
get user = alice
get role = admin
toList   = [user=alice, role=admin, theme=dark]
toJson   = {"user":"alice","role":"admin","theme":"dark"}
fromJson roundtrip matches original = true

Memory.create id = 64656d6f206f6e6c793a206669786564
Memory.load toList = [user=alice, role=admin, theme=dark]
after Memory.destroy, load = NONE

SignedCookie.encode = eyJ1c2VyIjoiYWxpY2UiLCJyb2xlIjoiYWRtaW4iLCJ0aGVtZSI6ImRhcmsifQ.iYy8Xka9BjKjP1sYCV8UYNpMGBm5_qIxkHWNR90E5TE
SignedCookie.decode roundtrip matches = true
SignedCookie.decode(tampered cookie)  = NONE

keys = [user, items, gift], size = 3
getInt items = 3, getBool gift = true
fromJsonStrict {"items":3} = NONE (fromJson turns it into the text "3")

access at 1600 = SOME, at 2400 = SOME, at 3400 = NONE; sessions left = 0
regenerate: old id = NONE, new id = SOME

encodeFor = eyJ2IjoxLCJpYXQiOjEwMDAsImV4cCI6MTYwMCwiZCI6eyJ1c2VyIjoiYWxpY2UiLCJpdGVtcyI6IjMiLCJnaWZ0IjoidHJ1ZSJ9fQ.FIaUm4QFzDjrAzBdGz5d_sbJ4EwLquE_RWYl5XG-X_w
at 1599                = ok
at 1600                = expired
for another purpose    = bad signature
after a key rotation   = ok (older key: re-issue)
old key retired        = bad signature
by the older decode    = NONE

Set-Cookie: __Host-sid=64656d6f206f6e6c793a206672657368; Path=/; Secure; HttpOnly; SameSite=Lax
from Cookie header = 64656d6f206f6e6c793a206672657368
without Secure: error: a __Host- cookie needs Secure, Path=/ and no Domain
log out: __Host-sid=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly; SameSite=Lax
```

## Build & test

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
```

**393 deterministic checks**, identical under MLton and Poly/ML.

## Installation

```
package github.com/sjqtentacles/sml-session
require {
  github.com/sjqtentacles/sml-cookie
  github.com/sjqtentacles/sml-crypto
  github.com/sjqtentacles/sml-json
}
```

Dependencies are also vendored under `lib/github.com/sjqtentacles/` and
committed, so `make` needs no network.

## Layout

```
lib/github.com/sjqtentacles/sml-session/
  session.sig  session.sml    model + Memory + SignedCookie backends
  session-cookie.sig  session-cookie.sml    Set-Cookie / Cookie headers
  sources.mlb  sml-session.mlb    without the headers; no sml-cookie needed
  session-cookie.mlb              with them; needs sml-cookie and sml-datetime
test/                         Harness suite (393 checks)
```

## License

MIT
