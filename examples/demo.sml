(* demo.sml - deterministic walkthrough of the pure session model, the
   in-memory backend, and the signed-cookie backend. No wall clock, no
   filesystem/network I/O; the Memory backend id is made from FIXED
   bytes so output is identical on every run. A real program must take fresh
   bytes from the operating system for each session; see the README.
   The second half shows typed values, lifetimes (the time is always an
   argument), cookies with an expiry, a purpose and key rotation, and the
   Set-Cookie / Cookie headers. *)

structure S = Session

val () = print "sml-session demo\n"

val sess = S.put (S.put (S.put S.empty "user" "alice") "role" "admin") "theme" "dark"
val () = print ("get user = " ^ valOf (S.get sess "user") ^ "\n")
val () = print ("get role = " ^ valOf (S.get sess "role") ^ "\n")
val () = print ("toList   = ["
                ^ String.concatWith ", "
                    (List.map (fn (k, v) => k ^ "=" ^ v) (S.toList sess))
                ^ "]\n")

val json = S.toJson sess
val () = print ("toJson   = " ^ json ^ "\n")
val sessBack = valOf (S.fromJson json)
val () = print ("fromJson roundtrip matches original = "
                ^ Bool.toString (S.toList sessBack = S.toList sess) ^ "\n")

val fixedBytes = "demo only: fixed"   (* 16 bytes; never do this in real code *)
val (sid, store1) = S.Memory.create S.Memory.empty fixedBytes sess
val () = print ("\nMemory.create id = " ^ sid ^ "\n")
val loaded = valOf (S.Memory.load store1 sid)
val () = print ("Memory.load toList = ["
                ^ String.concatWith ", "
                    (List.map (fn (k, v) => k ^ "=" ^ v) (S.toList loaded))
                ^ "]\n")
val store2 = S.Memory.destroy store1 sid
val () = print ("after Memory.destroy, load = "
                ^ (case S.Memory.load store2 sid of NONE => "NONE" | SOME _ => "SOME")
                ^ "\n")

val key = "fixed-secret-key"
val cookie = S.SignedCookie.encode key sess
val () = print ("\nSignedCookie.encode = " ^ cookie ^ "\n")
val decoded = valOf (S.SignedCookie.decode key cookie)
val () = print ("SignedCookie.decode roundtrip matches = "
                ^ Bool.toString (S.toList decoded = S.toList sess) ^ "\n")

fun flipFirst c = if c = #"A" then #"B" else #"A"
val tampered =
  case String.explode cookie of
    []      => cookie
  | c :: cs => String.implode (flipFirst c :: cs)
val () = print ("SignedCookie.decode(tampered cookie)  = "
                ^ (case S.SignedCookie.decode key tampered of NONE => "NONE" | SOME _ => "SOME")
                ^ "\n")

(* ---- typed values and helpers ---- *)

val cart = S.putBool (S.putInt (S.put S.empty "user" "alice") "items" 3) "gift" true
val () = print ("\nkeys = [" ^ String.concatWith ", " (S.keys cart) ^ "], size = "
                ^ Int.toString (S.size cart) ^ "\n")
val () = print ("getInt items = "
                ^ (case S.getInt cart "items" of SOME n => IntInf.toString n | NONE => "NONE")
                ^ ", getBool gift = "
                ^ (case S.getBool cart "gift" of SOME b => Bool.toString b | NONE => "NONE")
                ^ "\n")
val () = print ("fromJsonStrict {\"items\":3} = "
                ^ (case S.fromJsonStrict "{\"items\":3}" of NONE => "NONE" | SOME _ => "SOME")
                ^ " (fromJson turns it into the text \"3\")\n")

(* ---- lifetimes in the Memory backend: the clock is an argument ---- *)

fun show NONE = "NONE" | show (SOME _) = "SOME"
val limits = fn now => {now = now, idle = SOME 900, absolute = SOME 3600} : S.Memory.limits
val (tid, m1) = valOf (S.Memory.createAt S.Memory.empty 1000 "demo only: bytes" sess)
val (r1, m2) = S.Memory.access m1 (limits 1600) tid      (* used at 1600 *)
val (r2, m3) = S.Memory.access m2 (limits 2400) tid      (* 800 s later: live *)
val (r3, m4) = S.Memory.access m3 (limits 3400) tid      (* 1000 s later: idle *)
val () = print ("\naccess at 1600 = " ^ show r1 ^ ", at 2400 = " ^ show r2
                ^ ", at 3400 = " ^ show r3
                ^ "; sessions left = " ^ Int.toString (S.Memory.count m4) ^ "\n")

(* a new id at login, so an id seen before login stops working *)
val (newId, m5) = valOf (S.Memory.regenerate m2 "demo only: fresh" tid)
val () = print ("regenerate: old id = " ^ show (S.Memory.load m5 tid)
                ^ ", new id = " ^ show (S.Memory.load m5 newId) ^ "\n")

(* ---- cookies that expire, with a purpose and key rotation ---- *)

structure SC = S.SignedCookie
fun outcome (S.Ok (_, rotated)) = if rotated then "ok (older key: re-issue)" else "ok"
  | outcome (S.Error e) = SC.errorToString e
val oldKey = "demo-key-2026-0123456789"
val newKey = "demo-key-2027-0123456789"
val timed = SC.encodeFor {key = oldKey, purpose = "login", now = 1000, ttl = SOME 600} cart
fun check (keys, purpose, now) =
  outcome (SC.decodeFor {keys = keys, purpose = purpose, now = now, leeway = 0, minIat = NONE} timed)
val () = print ("\nencodeFor = " ^ timed ^ "\n")
val () = print ("at 1599                = " ^ check ([oldKey], "login", 1599) ^ "\n")
val () = print ("at 1600                = " ^ check ([oldKey], "login", 1600) ^ "\n")
val () = print ("for another purpose    = " ^ check ([oldKey], "cart", 1599) ^ "\n")
val () = print ("after a key rotation   = " ^ check ([newKey, oldKey], "login", 1599) ^ "\n")
val () = print ("old key retired        = " ^ check ([newKey], "login", 1599) ^ "\n")
val () = print ("by the older decode    = " ^ show (SC.decode oldKey timed) ^ "\n")

(* ---- the HTTP edge ---- *)

val config = SessionCookie.default "__Host-sid"
fun text (S.Ok s) = s | text (S.Error e) = "error: " ^ e
val () = print ("\nSet-Cookie: " ^ text (SessionCookie.setCookieHeader config newId) ^ "\n")
val () = print ("from Cookie header = "
                ^ (case SessionCookie.fromHeader config ("theme=dark; __Host-sid=" ^ newId) of
                       SOME v => v | NONE => "NONE") ^ "\n")
val () = print ("without Secure: "
                ^ text (SessionCookie.setCookieHeader
                          { name = "__Host-sid", path = "/", domain = NONE, secure = false
                          , httpOnly = true, sameSite = NONE, maxAge = NONE } newId) ^ "\n")
val () = print ("log out: " ^ text (SessionCookie.clearCookieHeader config) ^ "\n")
