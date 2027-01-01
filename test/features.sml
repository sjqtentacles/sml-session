(* features.sml -- tests for the lifetimes, key rotation, typed values,
   collection helpers, backend signature and HTTP edge, and tighter tests of
   the older functions. All data here was written for this file. *)

(* Request-handling code written once against SESSION_BACKEND: a visit
   counter. Each call is one request carrying `cookie`; the answer is the
   count seen and the cookie to send back. *)
functor VisitCounter (B : SESSION_BACKEND where type session = Session.session
                                          where type time = IntInf.int) =
struct
  fun visit (state, now, cookie) =
    let
      val sess = case cookie of
                     NONE => Session.empty
                   | SOME c => (case B.read state now c of
                                    SOME s => s
                                  | NONE => Session.empty)
      val n = case Session.getInt sess "visits" of SOME n => n + 1 | NONE => 1
    in
      case B.write state now cookie (Session.putInt sess "visits" n) of
          SOME (c, state') => SOME (n, c, state')
        | NONE => NONE
    end

  (* Visit at each time in turn, always sending back the last cookie. *)
  fun run (state, times) =
    let
      fun go ([], _, _, acc) = List.rev acc
        | go (t :: ts, state, cookie, acc) =
            (case visit (state, t, cookie) of
                 SOME (n, c, state') => go (ts, state', SOME c, n :: acc)
               | NONE => List.rev (~1 :: acc))
    in
      go (times, state, NONE, [])
    end
end

(* A login written once against SESSION_BACKEND, as session.sig describes: the
   value held before is dropped, never written to. *)
functor Login (B : SESSION_BACKEND) =
struct
  fun login (state, now, old, sess) = B.write (B.drop state old) now NONE sess
end

structure MemoryLogin = Login (Session.MemoryBackend)
structure CookieLogin = Login (Session.CookieBackend)

structure MemoryCounter = VisitCounter (Session.MemoryBackend)
structure CookieCounter = VisitCounter (Session.CookieBackend)

structure FeatureTests =
struct
  open Harness
  structure S = Session
  structure M = Session.Memory
  structure C = Session.SignedCookie
  structure B = Session.MemoryBackend
  structure K = Session.CookieBackend
  structure H = SessionCookie

  fun bytes (n, first) = CharVector.tabulate (n, fn i => Char.chr ((first + i) mod 256))
  (* 16 distinct bytes for each i in 0 .. 2^24 *)
  fun ent i =
    CharVector.tabulate (16, fn j =>
      if j = 0 then Char.chr (i mod 256)
      else if j = 1 then Char.chr ((i div 256) mod 256)
      else if j = 2 then Char.chr ((i div 65536) mod 256)
      else Char.chr (j * 7))
  fun all f xs = List.all f xs
  fun upto n = List.tabulate (n, fn i => i)
  fun pairsText s =
    String.concatWith "," (List.map (fn (k, v) => k ^ "=" ^ v) (S.toList s))
  fun showOpt NONE = "NONE" | showOpt (SOME s) = "SOME " ^ s
  fun showIntOpt NONE = "NONE"
    | showIntOpt (SOME (n : IntInf.int)) =
        "SOME " ^ (if n < 0 then "-" ^ IntInf.toString (~n) else IntInf.toString n)
  fun pow2 n : IntInf.int = IntInf.pow (2, n)
  fun raises f = (ignore (f ()); false) handle _ => true

  (* ------------------------------------------------------------------ *)
  fun mapTests () =
    let
      val () = section "session map laws"
      val table =
        [ []
        , [("a", "1")]
        , [("a", "1"), ("b", "2"), ("c", "3")]
        , [("", ""), (" ", " "), ("k", "")]
        , [("x", "1"), ("y", "2"), ("x", "3"), ("z", "4"), ("y", "5")]
        , [("\000", "\255"), ("\n", "\""), ("\\", "/")] ]
      val sessions = List.map S.fromList table
      val probes = ["a", "b", "x", "y", "", " ", "nope", "\000"]
      val () = check "fromList (toList s) = s"
        (all (fn s => S.equal (S.fromList (S.toList s), s)) sessions)
      val () = check "get after put is the value put"
        (all (fn s => all (fn k => S.get (S.put s k "new") k = SOME "new") probes) sessions)
      val () = check "put leaves other keys alone"
        (all (fn s => all (fn k => all (fn k' => k' = k orelse
                 S.get (S.put s k "new") k' = S.get s k') probes) probes) sessions)
      val () = check "put of a present key keeps every position"
        (all (fn s => all (fn k => not (S.member s k) orelse
                 S.keys (S.put s k "new") = S.keys s) probes) sessions)
      val () = check "put of an absent key appends it"
        (all (fn s => all (fn k => S.member s k orelse
                 S.keys (S.put s k "new") = S.keys s @ [k]) probes) sessions)
      val () = check "get after remove is NONE"
        (all (fn s => all (fn k => S.get (S.remove s k) k = NONE) probes) sessions)
      val () = check "remove of an absent key changes nothing"
        (all (fn s => all (fn k => S.member s k orelse S.equal (S.remove s k, s))
                 probes) sessions)
      val () = check "put twice is the last put"
        (all (fn s => all (fn k => S.equal (S.put (S.put s k "1") k "2", S.put s k "2"))
                 probes) sessions)
      val () = checkString "fromList: first position, last value"
        ("x=3,y=5,z=4", pairsText (List.nth (sessions, 4)))
      val () = checkString "remove keeps the order of the rest"
        ("x=3,z=4", pairsText (S.remove (List.nth (sessions, 4)) "y"))

      val () = section "collection helpers"
      val s = List.nth (sessions, 4)
      val () = checkIntList "size"
        ([0, 1, 3, 3, 3, 3], List.map S.size sessions)
      val () = check "size = length of toList"
        (all (fn s => S.size s = List.length (S.toList s)) sessions)
      val () = checkBool "isEmpty empty" (true, S.isEmpty S.empty)
      val () = checkBool "isEmpty after put" (false, S.isEmpty (S.put S.empty "" ""))
      val () = checkBool "isEmpty after put and remove"
        (true, S.isEmpty (S.remove (S.put S.empty "k" "v") "k"))
      val () = check "member agrees with get"
        (all (fn s => all (fn k => S.member s k = isSome (S.get s k)) probes) sessions)
      val () = checkBool "member of an empty key" (true, S.member (List.nth (sessions, 3)) "")
      val () = checkStringList "keys" (["x", "y", "z"], S.keys s)
      val () = checkStringList "values" (["3", "5", "4"], S.values s)
      val () = check "zip (keys, values) = toList"
        (all (fn s => ListPair.zip (S.keys s, S.values s) = S.toList s) sessions)
      val () = checkString "fold runs in insertion order"
        ("|x:3|y:5|z:4", S.fold (fn (k, v, acc) => acc ^ "|" ^ k ^ ":" ^ v) "" s)
      val () = checkInt "fold over empty" (7, S.fold (fn (_, _, n) => n + 1) 7 S.empty)
      val () = checkBool "equal: same" (true, S.equal (s, S.fromList [("x","3"),("y","5"),("z","4")]))
      val () = checkBool "equal: other order" (false, S.equal (s, S.fromList [("y","5"),("x","3"),("z","4")]))
      val () = checkBool "equal: other value" (false, S.equal (s, S.put s "z" "9"))
      val () = checkBool "equal: fewer keys" (false, S.equal (s, S.remove s "z"))
      val () = checkBool "equal: empty" (true, S.equal (S.empty, S.fromList []))
      val () = checkBool "sameBindings: other order"
        (true, S.sameBindings (s, S.fromList [("z","4"),("y","5"),("x","3")]))
      val () = checkBool "sameBindings: other value"
        (false, S.sameBindings (s, S.fromList [("z","4"),("y","6"),("x","3")]))
      val () = checkBool "sameBindings: extra key"
        (false, S.sameBindings (s, S.put s "w" "0"))
      val () = checkBool "sameBindings: key and value swapped"
        (false, S.sameBindings (S.fromList [("a","b")], S.fromList [("b","a")]))
      val () = checkBool "sameBindings: empty" (true, S.sameBindings (S.empty, S.empty))
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun jsonTests () =
    let
      val () = section "json forms"
      val () = checkString "toJson empty" ("{}", S.toJson S.empty)
      val () = checkBool "fromJson {} is empty" (true, S.isEmpty (valOf (S.fromJson "{}")))
      val () = checkBool "fromJsonStrict {} is empty"
        (true, S.isEmpty (valOf (S.fromJsonStrict "{}")))
      (* every byte value, as a key and as a value *)
      val one = S.fromList (List.map (fn i => (str (Char.chr i), str (Char.chr (255 - i)))) (upto 256))
      val allBytes = CharVector.tabulate (256, Char.chr)
      val two = S.fromList [(allBytes, allBytes), ("", allBytes), ("k", "")]
      val () = checkInt "256 one-byte keys" (256, S.size one)
      val () = checkBool "fromJson (toJson s) = s, every byte as key and value"
        (true, S.equal (valOf (S.fromJson (S.toJson one)), one))
      val () = checkBool "fromJsonStrict (toJson s) = s, every byte as key and value"
        (true, S.equal (valOf (S.fromJsonStrict (S.toJson one)), one))
      val () = checkBool "fromJson (toJson s) = s, all bytes in one string"
        (true, S.equal (valOf (S.fromJson (S.toJson two)), two))
      val () = checkBool "fromJsonStrict (toJson s) = s, all bytes in one string"
        (true, S.equal (valOf (S.fromJsonStrict (S.toJson two)), two))
      (* The JSON text itself must be the same bytes under both compilers.
         The digest was checked against Python's hashlib over the same text
         built independently (control characters and DEL as \u00xx, the
         short escapes for backspace, form feed, newline, return and tab,
         bytes from 0x80 up as they are). *)
      val () = checkString "toJson of every byte, SHA-256 of the text"
        ("6423881df4c85b3560ba4011e0af0b8ff12f8310409781ef83fb8deb89d3f5eb", Base16.encode (Sha256.digest (S.toJson one)))
      val () = checkString "toJson escapes"
        ("{\"q\":\"\\\"\\\\/\\n\\u0001\"}", S.toJson (S.fromList [("q", "\"\\/\n\001")]))

      val dup = "{\"a\":\"1\",\"b\":\"2\",\"a\":\"3\"}"
      val () = checkString "fromJson repeated key: first position, last value"
        ("a=3,b=2", pairsText (valOf (S.fromJson dup)))
      val () = checkBool "fromJsonStrict repeated key -> NONE"
        (false, isSome (S.fromJsonStrict dup))
      val () = checkString "fromJson coerces integer and boolean"
        ("n=42,m=~7,t=true,f=false",
         pairsText (valOf (S.fromJson "{\"n\":42,\"m\":-7,\"t\":true,\"f\":false}")))
      val refusedByBoth =
        [ "", " ", "null", "[]", "\"s\"", "7", "{", "}", "{\"a\"}", "{\"a\":}"
        , "{\"a\":null}", "{\"a\":{}}", "{\"a\":{\"b\":\"c\"}}", "{\"a\":[]}"
        , "{\"a\":[\"b\"]}", "{\"a\":1.5}", "{\"a\":\"b\"} x", "{\"a\":\"b\",}"
        , "{a:\"b\"}", "{'a':'b'}" ]
      val () = check "fromJson refuses nested, null, real and broken text"
        (all (fn t => not (isSome (S.fromJson t))) refusedByBoth)
      val () = check "fromJsonStrict refuses the same"
        (all (fn t => not (isSome (S.fromJsonStrict t))) refusedByBoth)
      val () = check "fromJsonStrict refuses integer and boolean values"
        (all (fn t => not (isSome (S.fromJsonStrict t)))
             ["{\"n\":42}", "{\"t\":true}", "{\"a\":\"b\",\"n\":0}", "{\"f\":false,\"a\":\"b\"}"])
      val () = checkString "fromJsonStrict allows white space"
        ("a=b,c=d", pairsText (valOf (S.fromJsonStrict " {\n \"a\" : \"b\" ,\t\"c\":\"d\" }\n")))
      val () = checkString "fromJsonStrict decodes escapes"
        ("k\n=A\"", pairsText (valOf (S.fromJsonStrict "{\"k\\n\":\"\\u0041\\\"\"}")))
      val () = check "fromJsonStrict accepts what fromJson accepts for strings"
        (all (fn t => case (S.fromJson t, S.fromJsonStrict t) of
                          (SOME a, SOME b) => S.equal (a, b)
                        | _ => false)
             ["{}", "{\"a\":\"\"}", "{\"\":\"a\"}", "{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\"}"])
      (* hostile text: deep nesting must be refused, not overflow a stack *)
      val deep = CharVector.tabulate (200000, fn _ => #"[")
      val deepObj = String.concat (List.tabulate (50000, fn _ => "{\"a\":"))
      val () = checkBool "fromJsonStrict: 200,000 open brackets -> NONE"
        (false, isSome (S.fromJsonStrict deep))
      val () = checkBool "fromJsonStrict: 50,000 nested objects -> NONE"
        (false, isSome (S.fromJsonStrict deepObj))
      val () = check "fromJsonStrict never raises on every one-byte and two-byte-prefix text"
        (all (fn i => not (raises (fn () =>
                 ( S.fromJsonStrict (str (Char.chr i))
                 ; S.fromJsonStrict ("{\"" ^ str (Char.chr i))
                 ; S.fromJsonStrict ("{\"a\":\"" ^ str (Char.chr i) ^ "\"}") )))) (upto 256))

      val () = section "typed values"
      val s = S.putInt (S.putInt (S.putInt S.empty "zero" 0) "neg" (~12345)) "big" (pow2 100)
      val () = checkString "putInt text"
        ("zero=0,neg=-12345,big=1267650600228229401496703205376", pairsText s)
      val () = checkString "getInt zero" ("SOME 0", showIntOpt (S.getInt s "zero"))
      val () = checkString "getInt negative" ("SOME -12345", showIntOpt (S.getInt s "neg"))
      val () = checkBool "getInt 2^100" (true, S.getInt s "big" = SOME (pow2 100))
      val () = checkString "getInt absent" ("NONE", showIntOpt (S.getInt s "nope"))
      val () = check "getInt (putInt n) = n around the int boundaries"
        (all (fn n => S.getInt (S.putInt S.empty "k" n) "k" = SOME n)
             (List.concat (List.map (fn e => [pow2 e - 1, pow2 e, pow2 e + 1,
                                              ~(pow2 e) - 1, ~(pow2 e), ~(pow2 e) + 1])
                                    [0, 7, 15, 30, 31, 32, 62, 63, 64, 127, 200])))
      val () = checkString "getInt reads the ~ that fromJson writes"
        ("SOME -7", showIntOpt (S.getInt (valOf (S.fromJson "{\"m\":-7}")) "m"))
      val () = checkString "getInt of a JSON integer past 64 bits"
        ("SOME 340282366920938463463374607431768211456",
         showIntOpt (S.getInt (valOf (S.fromJson "{\"m\":340282366920938463463374607431768211456}")) "m"))
      val () = checkString "getInt leading zeros" ("SOME 7", showIntOpt (S.getInt (S.put S.empty "k" "007") "k"))
      val () = checkString "getInt -0" ("SOME 0", showIntOpt (S.getInt (S.put S.empty "k" "-0") "k"))
      val () = check "getInt refuses everything that is not sign and digits"
        (all (fn t => S.getInt (S.put S.empty "k" t) "k" = NONE)
             [ "", "-", "~", "+5", " 5", "5 ", "5\n", "--5", "-~5", "~-5", "5-", "0x10"
             , "1e3", "1.0", "1,000", "five", "\2205", "5\000", "\2175", "12a", "a12" ])
      val longDigits = CharVector.tabulate (5000, fn i => Char.chr (48 + (i * 7 + 1) mod 10))
      val () = checkBool "getInt of 5,000 digits round-trips through putInt"
        (true, case S.getInt (S.put S.empty "k" longDigits) "k" of
                   SOME n => valOf (S.get (S.putInt S.empty "k" n) "k") = longDigits
                 | NONE => false)
      val b = S.putBool (S.putBool S.empty "t" true) "f" false
      val () = checkString "putBool text" ("t=true,f=false", pairsText b)
      val () = checkBool "getBool true" (true, S.getBool b "t" = SOME true)
      val () = checkBool "getBool false" (true, S.getBool b "f" = SOME false)
      val () = checkBool "getBool absent" (true, S.getBool b "nope" = NONE)
      val () = check "getBool refuses other spellings"
        (all (fn t => S.getBool (S.put S.empty "k" t) "k" = NONE)
             ["", "True", "TRUE", "1", "0", "yes", "no", " true", "true ", "false\n", "t", "f"])
      val () = checkString "putInt replaces in place"
        ("a=1,n=9,z=3", pairsText (S.putInt (S.fromList [("a","1"),("n","2"),("z","3")]) "n" 9))
      val () = checkString "typed values survive the strict JSON form"
        ("SOME -12345", showIntOpt (S.getInt (valOf (S.fromJsonStrict (S.toJson s))) "neg"))
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun memoryTests () =
    let
      val () = section "memory: older functions, exact behaviour"
      fun k v = S.fromList [("k", v)]
      fun at store i = case M.load store i of NONE => "none" | SOME s => valOf (S.get s "k")
      val id16 = "000102030405060708090a0b0c0d0e0f"
      val (a, st1) = M.create M.empty (bytes (16, 0)) (k "a")
      val () = checkString "create: id" (id16, a)
      val () = check "create: only lowercase hex, twice the byte count"
        (all (fn n => let val (i, _) = M.create M.empty (bytes (n, 250)) S.empty
                      in size i = 2 * n andalso
                         CharVector.all (fn c => Char.isDigit c orelse (c >= #"a" andalso c <= #"f")) i
                      end) [16, 17, 20, 32, 64, 100])
      val st2 = M.save st1 "made-up" (k "planted")
      val () = checkString "save on an unknown id creates it" ("planted", at st2 "made-up")
      val () = checkString "save on an unknown id keeps the others" ("a", at st2 a)
      val st3 = M.destroy st2 "never-there"
      val () = checkStringList "destroy on an unknown id changes nothing"
        (["made-up", a], M.ids st3)
      val () = checkString "load of the empty id" ("none", at st3 "")
      val () = checkString "ids are case sensitive" ("none", at st3 (String.map Char.toUpper a))

      val () = section "memory: helpers"
      val () = checkInt "count empty" (0, M.count M.empty)
      val () = checkInt "count" (2, M.count st3)
      val () = checkStringList "ids empty" ([], M.ids M.empty)
      val () = checkBool "member present" (true, M.member st3 a)
      val () = checkBool "member absent" (false, M.member st3 "nope")
      val () = check "member agrees with load"
        (all (fn i => M.member st3 i = isSome (M.load st3 i)) [a, "made-up", "", "nope", id16 ^ "00"])
      (* tryCreate is create without the exception *)
      val () = checkBool "tryCreate: same id and session as create"
        (true, case M.tryCreate M.empty (bytes (16, 0)) (k "a") of
                   SOME (i, st) => i = a andalso at st i = "a" andalso M.count st = 1
                 | NONE => false)
      val () = check "tryCreate: NONE for fewer than 16 bytes"
        (all (fn n => not (isSome (M.tryCreate M.empty (bytes (n, 1)) S.empty))) (upto 16))
      val () = checkBool "tryCreate: NONE for bytes used before"
        (false, isSome (M.tryCreate st1 (bytes (16, 0)) (k "b")))
      val () = checkBool "tryCreate: 17 bytes give a 34-digit id"
        (true, Option.map (fn (i, _) => size i) (M.tryCreate M.empty (bytes (17, 0)) S.empty) = SOME 34)
      val () = check "tryCreate is NONE exactly where create raises"
        (all (fn (st, e) =>
                let val raised = (ignore (M.create st e S.empty); false)
                                 handle M.Entropy _ => true
                in raised = not (isSome (M.tryCreate st e S.empty)) end)
             [(M.empty, ""), (M.empty, bytes (15, 0)), (M.empty, bytes (16, 0)),
              (st1, bytes (16, 0)), (st1, bytes (16, 1)), (st1, bytes (40, 0))])

      val () = checkBool "isValidId: an id from create" (true, M.isValidId a)
      val () = checkBool "isValidId: a 64-digit id" (true, M.isValidId (a ^ a))
      val () = check "isValidId refuses other text"
        (all (fn t => not (M.isValidId t))
             [ "", "nope", "made-up", String.substring (a, 0, 31), String.substring (a, 0, 30)
             , a ^ "0", String.map Char.toUpper "000102030405060708090a0b0c0d0e0f"
             , "000102030405060708090a0b0c0d0e0g", "000102030405060708090a0b0c0d0e0 "
             , " 00102030405060708090a0b0c0d0e0f", "000102030405060708090a0b0c0d0e0f\n"
             , "000102030405060708090a0b0c0d0e\2000", "../../../../../../../../etc/passwd" ])
      val () = check "isValidId accepts every id create makes"
        (all (fn n => M.isValidId (#1 (M.create M.empty (bytes (n, n * 3)) S.empty)))
             [16, 17, 18, 31, 32, 33, 64])
      fun digits n = CharVector.tabulate (n, fn _ => #"a")
      val () = checkBool "isValidId: 128 digits is the longest"
        (true, M.isValidId (digits 128) andalso not (M.isValidId (digits 130)))
      val () = checkBool "isValidId refuses a million digits" (false, M.isValidId (digits 1000000))

      val () = checkBool "saveExisting on an unknown id -> NONE"
        (false, isSome (M.saveExisting st1 "made-up" (k "planted")))
      val st4 = valOf (M.saveExisting st3 a (k "a2"))
      val () = checkString "saveExisting replaces" ("a2", at st4 a)
      val () = checkStringList "saveExisting keeps the order" (["made-up", a], M.ids st4)
      val () = checkString "saveExisting leaves the others" ("planted", at st4 "made-up")
      val st5 = M.update st4 a (fn s => S.put s "extra" "1")
      val () = checkString "update applies the function"
        ("k=a2,extra=1", pairsText (valOf (M.load st5 a)))
      val () = checkInt "update on an unknown id: nothing added"
        (2, M.count (M.update st5 "nope" (fn s => S.put s "x" "y")))
      val () = checkBool "update on an unknown id: function not called"
        (false, raises (fn () => M.update st5 "nope" (fn _ => raise Fail "called")))

      val () = section "memory: regenerate"
      val (old, r0) = valOf (M.createAt M.empty 1000 (ent 1) (k "login"))
      val (other, r1) = valOf (M.createAt r0 1001 (ent 2) (k "other"))
      val r1 = M.touch r1 1500 old
      val (new, r2) = valOf (M.regenerate r1 (ent 3) old)
      val () = checkBool "regenerate: a different id" (true, new <> old)
      val () = checkString "regenerate: the id is the hex of the bytes" (Base16.encode (ent 3), new)
      val () = checkString "regenerate: old id gone" ("none", at r2 old)
      val () = checkString "regenerate: session under the new id" ("login", at r2 new)
      val () = checkString "regenerate: other sessions stay" ("other", at r2 other)
      val () = checkInt "regenerate: count unchanged" (2, M.count r2)
      val () = checkBool "regenerate: times move with the session"
        (true, M.times r2 new = SOME {created = 1000, lastUsed = 1500})
      val () = checkBool "regenerate: no times left under the old id" (true, M.times r2 old = NONE)
      val () = checkBool "regenerate: old id no longer expires the new one"
        (true, isSome (M.loadAt r2 {now = 1600, idle = SOME 200, absolute = NONE} new))
      val () = checkBool "regenerate: unknown id -> NONE" (false, isSome (M.regenerate r1 (ent 3) "nope"))
      val () = checkBool "regenerate: short entropy -> NONE"
        (false, isSome (M.regenerate r1 (bytes (15, 0)) old))
      val () = checkBool "regenerate: entropy of another session -> NONE"
        (false, isSome (M.regenerate r1 (ent 2) old))
      val () = checkBool "regenerate: its own entropy again -> NONE"
        (false, isSome (M.regenerate r1 (ent 1) old))
      val () = checkBool "regenerate: the old id can be regenerated only once"
        (false, isSome (M.regenerate r2 (ent 4) old))
      val (u, u1) = M.create M.empty (ent 5) (k "untimed")
      val (u', u2) = valOf (M.regenerate u1 (ent 6) u)
      val () = checkBool "regenerate: a session without times still has none"
        (true, M.times u2 u' = NONE andalso at u2 u' = "untimed")

      val () = section "memory: lifetimes"
      fun lim (now, idle, absolute) : M.limits = {now = now, idle = idle, absolute = absolute}
      val (t, m0) = valOf (M.createAt M.empty 1000 (ent 10) (k "timed"))
      val () = checkBool "createAt: both times set"
        (true, M.times m0 t = SOME {created = 1000, lastUsed = 1000})
      val () = checkBool "createAt: NONE for short entropy"
        (false, isSome (M.createAt M.empty 1000 (bytes (15, 0)) S.empty))
      val () = checkBool "createAt: NONE for entropy used before"
        (false, isSome (M.createAt m0 1001 (ent 10) S.empty))
      fun live store l = isSome (M.loadAt store l t)
      val () = checkBool "idle: one second before the limit" (true, live m0 (lim (1299, SOME 300, NONE)))
      val () = checkBool "idle: at the limit" (false, live m0 (lim (1300, SOME 300, NONE)))
      val () = checkBool "idle: long after" (false, live m0 (lim (999999, SOME 300, NONE)))
      val () = checkBool "absolute: one second before the limit" (true, live m0 (lim (1599, NONE, SOME 600)))
      val () = checkBool "absolute: at the limit" (false, live m0 (lim (1600, NONE, SOME 600)))
      val () = checkBool "no limits: never expires" (true, live m0 (lim (pow2 80, NONE, NONE)))
      val () = checkBool "clock before creation: live" (true, live m0 (lim (0, SOME 300, SOME 600)))
      val () = checkBool "limit of zero expires at once" (false, live m0 (lim (1000, SOME 0, NONE)))
      val () = checkBool "negative limit expires at once" (false, live m0 (lim (1000, NONE, SOME (~5))))
      val () = checkBool "loadAt: unknown id" (false, isSome (M.loadAt m0 (lim (1000, NONE, NONE)) "nope"))
      val () = checkString "loadAt: the session"
        ("k=timed", pairsText (valOf (M.loadAt m0 (lim (1001, SOME 300, SOME 600)) t)))
      val () = checkBool "loadAt changes nothing: plain load still finds an expired session"
        (true, isSome (M.load m0 t))
      val m1 = M.touch m0 1250 t
      val () = checkBool "touch: lastUsed moves, created stays"
        (true, M.times m1 t = SOME {created = 1000, lastUsed = 1250})
      val () = checkBool "touch renews the idle limit" (true, live m1 (lim (1549, SOME 300, NONE)))
      val () = checkBool "touch: idle limit from the new time" (false, live m1 (lim (1550, SOME 300, NONE)))
      val () = checkBool "touch does not renew the absolute limit"
        (false, live m1 (lim (1600, SOME 300, SOME 600)))
      val () = checkInt "touch on an unknown id: nothing added" (1, M.count (M.touch m1 1 "nope"))
      val () = checkBool "touch on an unknown id: no times appear"
        (true, M.times (M.touch m1 1 "nope") "nope" = NONE)
      val () = checkBool "touch keeps the session" (true, at m1 t = "timed")
      val () = checkBool "save keeps the times"
        (true, M.times (M.save m1 t (k "saved")) t = SOME {created = 1000, lastUsed = 1250})
      val () = checkBool "saveExisting keeps the times"
        (true, M.times (valOf (M.saveExisting m1 t (k "saved"))) t = SOME {created = 1000, lastUsed = 1250})
      val () = checkBool "update keeps the times"
        (true, M.times (M.update m1 t (fn s => s)) t = SOME {created = 1000, lastUsed = 1250})
      (* sessions without times *)
      val (p, n0) = M.create m1 (ent 11) (k "plain")
      val () = checkBool "a session from create carries no times" (true, M.times n0 p = NONE)
      val () = checkBool "a session without times never expires"
        (true, isSome (M.loadAt n0 (lim (pow2 80, SOME 1, SOME 1)) p))
      val n1 = M.touch n0 2000 p
      val () = checkBool "touch gives it both times"
        (true, M.times n1 p = SOME {created = 2000, lastUsed = 2000})
      val () = checkBool "and then it expires"
        (false, isSome (M.loadAt n1 (lim (2001, SOME 1, NONE)) p))
      (* destroy forgets the times: the same bytes later must start afresh *)
      val d0 = M.destroy m1 t
      val () = checkBool "destroy removes the times" (true, M.times d0 t = NONE)
      val (t', d1) = M.create d0 (ent 10) (k "again")
      val () = checkBool "an id made again after destroy carries no old times"
        (true, t' = t andalso M.times d1 t = NONE)
      (* access *)
      val (got, a1) = M.access m1 (lim (1400, SOME 300, SOME 600)) t
      val () = checkString "access: live session returned" ("k=timed", pairsText (valOf got))
      val () = checkBool "access: live session touched"
        (true, M.times a1 t = SOME {created = 1000, lastUsed = 1400})
      val (gone, a2) = M.access a1 (lim (1700, SOME 300, NONE)) t
      val () = checkBool "access: expired session not returned" (false, isSome gone)
      val () = checkBool "access: expired session destroyed"
        (true, not (M.member a2 t) andalso M.times a2 t = NONE)
      val (none, a3) = M.access a1 (lim (1400, NONE, NONE)) "nope"
      val () = checkBool "access: unknown id" (true, not (isSome none) andalso M.count a3 = 1)
      val (pl, a4) = M.access n0 (lim (3000, SOME 1, SOME 1)) p
      val () = checkBool "access: a session without times is returned and stamped"
        (true, isSome pl andalso M.times a4 p = SOME {created = 3000, lastUsed = 3000})
      (* sweep *)
      fun mk (store, i, now) = #2 (valOf (M.createAt store now (ent i) (k (Int.toString i))))
      val w0 = List.foldl (fn (i, st) => mk (st, i, IntInf.fromInt (100 * i))) M.empty (upto 10)
      val (_, w0) = M.create w0 (ent 99) (k "plain")
      val w0 = M.touch w0 5000 (Base16.encode (ent 2))
      val (w1, removed) = M.sweep w0 (lim (1000, SOME 500, NONE))
      val () = checkInt "sweep: count removed" (5, removed)   (* created at 0..500, less the touched one *)
      val () = checkInt "sweep: count left" (6, M.count w1)
      val () = checkStringList "sweep: survivors in their old order"
        (["plain", "9", "8", "7", "6", "2"],
         List.map (at w1) (M.ids w1))
      val () = check "sweep: the removed have no times left"
        (all (fn i => M.times w1 (Base16.encode (ent i)) = NONE) [0, 1, 3, 4, 5])
      val () = check "sweep agrees with loadAt for every id"
        (all (fn i => let val id = Base16.encode (ent i)
                      in M.member w1 id = isSome (M.loadAt w0 (lim (1000, SOME 500, NONE)) id) end)
             (upto 10))
      val (w2, removed2) = M.sweep w1 (lim (1000, SOME 500, NONE))
      val () = checkBool "sweep twice removes nothing more" (true, removed2 = 0 andalso M.ids w2 = M.ids w1)
      val (w3, removed3) = M.sweep w0 (lim (pow2 80, SOME 1, SOME 1))
      val () = checkBool "sweep: everything with times goes, the rest stay"
        (true, removed3 = 10 andalso List.map (at w3) (M.ids w3) = ["plain"])
      val (w4, removed4) = M.sweep w0 (lim (pow2 80, NONE, NONE))
      val () = checkBool "sweep with no limits removes nothing" (true, removed4 = 0 andalso M.count w4 = 11)
      val () = checkBool "sweep of an empty store"
        (true, #2 (M.sweep M.empty (lim (0, SOME 0, SOME 0))) = 0)

      val () = section "memory: a larger store"
      (* Every store operation scans the store, as it always has, so building
         n sessions costs n^2 steps; 4,000 keeps this quick. *)
      val n = 4000
      val big = List.foldl (fn (i, st) => mk (st, i, IntInf.fromInt i)) M.empty (upto n)
      val () = checkInt "4,000 sessions created" (n, M.count big)
      val () = check "every id valid and distinct"
        (all M.isValidId (M.ids big) andalso
         List.length (Json.sortMembers (List.map (fn i => (i, ())) (M.ids big))) = n)
      val (swept, cnt) = M.sweep big (lim (4000, SOME 1000, NONE))
      val () = checkInt "sweep removes the 3,001 idle ones" (3001, cnt)
      val () = checkInt "sweep leaves 999" (999, M.count swept)
      val () = check "the survivors are the newest"
        (List.map (at swept) (M.ids swept)
         = List.map Int.toString (List.tabulate (999, fn i => n - 1 - i)))
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun cookieTests () =
    let
      val () = section "signed cookie: older functions, exact behaviour"
      val key = "fixed-secret-key"
      val sess = S.fromList [("user","alice"),("role","admin"),("theme","dark")]
      val golden = "eyJ1c2VyIjoiYWxpY2UiLCJyb2xlIjoiYWRtaW4iLCJ0aGVtZSI6ImRhcmsifQ.iYy8Xka9BjKjP1sYCV8UYNpMGBm5_qIxkHWNR90E5TE"
      val () = checkString "encode: pinned value" (golden, C.encode key sess)
      val () = checkString "decode: pinned value"
        ("user=alice,role=admin,theme=dark", pairsText (valOf (C.decode key golden)))
      (* change each character in turn to another Base64url character *)
      fun altered c i =
        CharVector.tabulate (size c, fn j =>
          if j <> i then String.sub (c, j)
          else if String.sub (c, j) = #"A" then #"B" else #"A")
      val () = check "decode: every single-character change is refused"
        (all (fn i => not (isSome (C.decode key (altered golden i)))) (upto (size golden)))
      val () = check "decode: every truncation is refused"
        (all (fn i => not (isSome (C.decode key (String.substring (golden, 0, i))))) (upto (size golden)))
      val () = check "decode: malformed tokens are refused"
        (all (fn t => not (isSome (C.decode key t)))
             [ "", ".", "..", "a", "a.b", "a.b.c", golden ^ ".", "." ^ golden
             , golden ^ "." ^ golden, "not base64!.also not", "\000.\000" ])
      val () = checkBool "decode: a valid signature over a non-object is refused"
        (false, isSome (C.decode key (Token.sign key "[1]")))
      val () = checkBool "decode: a valid signature over broken JSON is refused"
        (false, isSome (C.decode key (Token.sign key "{\"a\":")))
      val () = checkString "encode of the empty session decodes to it"
        ("", pairsText (valOf (C.decode key (C.encode key S.empty))))

      val () = section "signed cookie: issue time and expiry"
      val now : IntInf.int = 1800000000
      val c1 = C.encodeAt {key = key, now = now, ttl = SOME 3600} sess
      val c0 = C.encodeAt {key = key, now = now, ttl = NONE} sess
      (* Independent check: Python's hmac and base64 modules give these two
         strings for the Token.signWith construction described in
         sml-crypto's token.sig. *)
      val () = checkString "encodeAt with ttl: pinned value" ("eyJ2IjoxLCJpYXQiOjE4MDAwMDAwMDAsImV4cCI6MTgwMDAwMzYwMCwiZCI6eyJ1c2VyIjoiYWxpY2UiLCJyb2xlIjoiYWRtaW4iLCJ0aGVtZSI6ImRhcmsifX0.dowQUDPRdQ_SUdnu8gMPQx81hdET6c2pZVl-Lg4IVRk", c1)
      val () = checkString "encodeAt without ttl: pinned value" ("eyJ2IjoxLCJpYXQiOjE4MDAwMDAwMDAsImQiOnsidXNlciI6ImFsaWNlIiwicm9sZSI6ImFkbWluIiwidGhlbWUiOiJkYXJrIn19.eg8HlYUYJVXTmoNoo1oELbR1ACXvfquoqynBINiQHiA", c0)
      fun at (c, t, leeway, minIat) =
        case C.decodeAt {key = key, now = t, leeway = leeway, minIat = minIat} c of
            S.Ok s => "ok " ^ pairsText s
          | S.Error e => C.errorToString e
      val okText = "ok user=alice,role=admin,theme=dark"
      val () = checkString "decodeAt at the issue time" (okText, at (c1, now, 0, NONE))
      val () = checkString "decodeAt one second before expiry" (okText, at (c1, now + 3599, 0, NONE))
      val () = checkString "decodeAt at expiry" ("expired", at (c1, now + 3600, 0, NONE))
      val () = checkString "decodeAt long after" ("expired", at (c1, now + pow2 70, 0, NONE))
      val () = checkString "leeway: still good inside it" (okText, at (c1, now + 3629, 30, NONE))
      val () = checkString "leeway: expired at its end" ("expired", at (c1, now + 3630, 30, NONE))
      val () = checkString "negative leeway counts as zero: before expiry"
        (okText, at (c1, now + 3599, ~100, NONE))
      val () = checkString "negative leeway counts as zero: at expiry"
        ("expired", at (c1, now + 3600, ~100, NONE))
      val () = checkString "issued one second in the future" ("not yet valid", at (c1, now - 1, 0, NONE))
      val () = checkString "future issue inside the leeway" (okText, at (c1, now - 30, 30, NONE))
      val () = checkString "future issue past the leeway" ("not yet valid", at (c1, now - 31, 30, NONE))
      val () = checkString "no ttl: never expires" (okText, at (c0, now + pow2 70, 0, NONE))
      val () = checkString "no ttl: still not valid before issue" ("not yet valid", at (c0, now - 1, 0, NONE))
      val () = checkString "minIat equal to the issue time" (okText, at (c1, now, 0, SOME now))
      val () = checkString "minIat one second after the issue time" ("revoked", at (c1, now, 0, SOME (now + 1)))
      val () = checkString "minIat is not softened by leeway" ("revoked", at (c1, now, 1000, SOME (now + 1)))
      val () = checkString "revoked is reported before expired"
        ("revoked", at (c1, now + 9999, 0, SOME (now + 1)))
      val () = checkString "expired is reported before not yet valid"
        ("expired", at (C.encodeAt {key = key, now = now, ttl = SOME (~100)} sess, now - 50, 0, NONE))
      val () = checkString "ttl of zero: expired at once"
        ("expired", at (C.encodeAt {key = key, now = now, ttl = SOME 0} sess, now, 0, NONE))
      val () = checkString "negative ttl: expired at once"
        ("expired", at (C.encodeAt {key = key, now = now, ttl = SOME (~1)} sess, now, 0, NONE))
      val () = check "times far outside 64 bits and below zero round-trip"
        (all (fn t => at (C.encodeAt {key = key, now = t, ttl = SOME 10} sess, t + 9, 0, NONE) = okText
                      andalso at (C.encodeAt {key = key, now = t, ttl = SOME 10} sess, t + 10, 0, NONE) = "expired")
             [0, ~1, ~86400, pow2 31 - 5, pow2 31, pow2 32, pow2 63 - 5, pow2 64, pow2 100, ~(pow2 100)])
      val () = checkString "wrong key"
        ("bad signature",
         case C.decodeAt {key = "another-secret-key", now = now, leeway = 0, minIat = NONE} c1 of
             S.Ok _ => "ok" | S.Error e => C.errorToString e)
      val () = checkString "the empty session round-trips"
        ("ok ", at (C.encodeAt {key = key, now = now, ttl = NONE} S.empty, now, 0, NONE))
      val odd = S.fromList [(CharVector.tabulate (256, Char.chr), "\000\255"), ("", ""), ("v", "1"), ("iat", "0"), ("d", "{}")]
      val () = checkBool "every byte, and keys named like the envelope's, round-trip"
        (true, case C.decodeAt {key = key, now = now, leeway = 0, minIat = NONE}
                      (C.encodeAt {key = key, now = now, ttl = SOME 1} odd) of
                   S.Ok s => S.equal (s, odd) | S.Error _ => false)

      val () = section "signed cookie: tampering and malformed input"
      fun err c =
        case C.decodeAt {key = key, now = now, leeway = 0, minIat = NONE} c of
            S.Ok _ => "ok" | S.Error e => C.errorToString e
      val () = check "every single-character change is refused"
        (all (fn i => err (altered c1 i) <> "ok") (upto (size c1)))
      val () = check "every truncation is refused"
        (all (fn i => err (String.substring (c1, 0, i)) <> "ok") (upto (size c1)))
      val () = checkStringList "malformed shapes"
        (List.tabulate (9, fn _ => "malformed"),
         List.map err [ "", "a", "a.b.c", c1 ^ ".", "not base64!.also not"
                      , c1 ^ "=", "=" ^ c1, "\000.\000"
                      , String.map (fn #"_" => #"/" | #"-" => #"+" | c => c) c1 ])
      val () = checkString "a lone dot is a bad signature, as in Token" ("bad signature", err ".")
      val () = checkString "a cookie from encode is refused by decodeAt"
        ("bad signature", err (C.encode key sess))
      val () = checkBool "a cookie from encodeAt is refused by decode"
        (false, isSome (C.decode key c1))
      val () = checkString "a Token.sign value over the same envelope is refused"
        ("bad signature", err (Token.sign key "{\"v\":1,\"iat\":1800000000,\"d\":{}}"))
      val () = checkString "a Token.signWith value for another context is refused"
        ("bad signature",
         err (Token.signWith {key = key, context = "csrf"} "{\"v\":1,\"iat\":1800000000,\"d\":{}}"))
      val () = checkBool "hostile input never raises"
        (false, raises (fn () =>
           List.app (fn c => ignore (err c))
             [ CharVector.tabulate (300000, fn _ => #"A")
             , CharVector.tabulate (300000, fn _ => #".")
             , CharVector.tabulate (300000, fn i => Char.chr (i mod 256))
             , CharVector.tabulate (100000, fn _ => #"A") ^ "." ^ CharVector.tabulate (100000, fn _ => #"A") ]))
      val () = check "every one-byte cookie is an error, not an exception"
        (all (fn i => err (str (Char.chr i)) <> "ok") (upto 256))
      (* payloads that carry a good signature but are not a version 1 session *)
      fun signed payload = Token.signWith {key = key, context = "sml-session cookie v1/"} payload
      val () = checkString "hand-signed envelope is accepted (the test's signer matches)"
        ("ok a=b", at (signed "{\"v\":1,\"iat\":1800000000,\"d\":{\"a\":\"b\"}}", now, 0, NONE))
      val () = checkString "hand-signed envelope with an expiry is accepted"
        ("ok a=b", at (signed "{\"v\":1,\"iat\":1800000000,\"exp\":1800000060,\"d\":{\"a\":\"b\"}}", now, 0, NONE))
      val () = checkStringList "signed but not a version 1 session"
        (List.tabulate (20, fn _ => "bad payload"),
         List.map (fn p => err (signed p))
           [ "", "[1]", "null", "{}", "not json"
           , "{\"v\":2,\"iat\":1800000000,\"d\":{}}"
           , "{\"v\":2,\"iat\":1800000000,\"exp\":1800000060,\"d\":{}}"
           , "{\"v\":0,\"iat\":1800000000,\"exp\":1800000060,\"d\":{}}"
           , "{\"v\":-1,\"iat\":1800000000,\"exp\":1800000060,\"d\":{}}"
           , "{\"v\":\"1\",\"iat\":1800000000,\"d\":{}}"
           , "{\"v\":1,\"iat\":\"1800000000\",\"d\":{}}"
           , "{\"v\":1,\"iat\":1800000000.5,\"d\":{}}"
           , "{\"v\":1,\"iat\":1800000000,\"exp\":null,\"d\":{}}"
           , "{\"v\":1,\"iat\":1800000000,\"d\":{\"a\":1}}"
           , "{\"v\":1,\"iat\":1800000000,\"d\":{\"a\":\"b\",\"a\":\"c\"}}"
           , "{\"v\":1,\"iat\":1800000000,\"d\":{\"a\":{\"b\":\"c\"}}}"
           , "{\"v\":1,\"iat\":1800000000,\"d\":[]}"
           , "{\"iat\":1800000000,\"v\":1,\"d\":{}}"
           , "{\"v\":1,\"iat\":1800000000,\"d\":{},\"x\":\"y\"}"
           , "{\"v\":1,\"iat\":1800000000,\"iat\":1,\"d\":{}}" ])
      val () = checkString "signed deep nesting is a bad payload, not a crash"
        ("bad payload",
         err (signed ("{\"v\":1,\"iat\":1800000000,\"d\":" ^ String.concat (List.tabulate (20000, fn _ => "{\"a\":")))))

      val () = section "signed cookie: purposes and key rotation"
      fun forP (keys, purpose, c) =
        case C.decodeFor {keys = keys, purpose = purpose, now = now, leeway = 0, minIat = NONE} c of
            S.Ok (s, rotated) => "ok " ^ pairsText s ^ (if rotated then " (older key)" else "")
          | S.Error e => C.errorToString e
      val k1 = "key-one-0123456789abcdef" and k2 = "key-two-0123456789abcdef"
      val k3 = "key-three-0123456789abcd"
      val small = S.fromList [("u", "7")]
      val login = C.encodeFor {key = k2, purpose = "login", now = now, ttl = SOME 60} small
      val () = checkString "decodeFor: same key and purpose" ("ok u=7", forP ([k2], "login", login))
      val () = checkString "decodeFor: another purpose" ("bad signature", forP ([k2], "cart", login))
      val () = checkString "decodeFor: the empty purpose" ("bad signature", forP ([k2], "", login))
      val () = checkString "decodeFor: purpose is case sensitive" ("bad signature", forP ([k2], "Login", login))
      val () = checkString "purposes cannot run together"
        ("bad signature",
         forP ([k2], "a", C.encodeFor {key = k2, purpose = "a/b", now = now, ttl = NONE} small))
      val () = checkBool "a different purpose gives a different cookie"
        (true, login <> C.encodeFor {key = k2, purpose = "cart", now = now, ttl = SOME 60} small)
      val () = checkBool "encodeAt is encodeFor with the empty purpose"
        (true, c1 = C.encodeFor {key = key, purpose = "", now = now, ttl = SOME 3600} sess)
      val () = checkString "current key listed first" ("ok u=7", forP ([k2, k1], "login", login))
      val () = checkString "older key matched: flagged" ("ok u=7 (older key)", forP ([k3, k2, k1], "login", login))
      val () = checkString "oldest of three" ("ok u=7 (older key)", forP ([k3, k1, k2], "login", login))
      val () = checkString "key not listed" ("bad signature", forP ([k3, k1], "login", login))
      val () = checkString "no keys: well-formed cookie" ("bad signature", forP ([], "login", login))
      val () = checkString "no keys: malformed cookie" ("malformed", forP ([], "login", "a.b.c"))
      val () = checkString "malformed with several keys" ("malformed", forP ([k1, k2, k3], "login", login ^ "="))
      val () = checkString "the same key listed twice is not an older key"
        ("ok u=7", forP ([k2, k2], "login", login))
      val () = checkString "an expired cookie under an older key is expired"
        ("expired",
         case C.decodeFor {keys = [k3, k2], purpose = "login", now = now + 60, leeway = 0, minIat = NONE} login of
             S.Ok _ => "ok" | S.Error e => C.errorToString e)
      fun anyP (keys, c) =
        case C.decodeAny keys {now = now, leeway = 0, minIat = NONE} c of
            S.Ok (s, rotated) => "ok " ^ pairsText s ^ (if rotated then " (older key)" else "")
          | S.Error e => C.errorToString e
      val plain = C.encodeAt {key = k1, now = now, ttl = NONE} small
      val () = checkString "decodeAny: current key" ("ok u=7", anyP ([k1, k2], plain))
      val () = checkString "decodeAny: older key" ("ok u=7 (older key)", anyP ([k2, k1], plain))
      val () = checkString "decodeAny: unknown key" ("bad signature", anyP ([k2, k3], plain))
      val () = checkString "decodeAny refuses a cookie made for a purpose"
        ("bad signature", anyP ([k2], login))
      val () = checkString "decodeAny passes the clock on"
        ("revoked",
         case C.decodeAny [k1] {now = now, leeway = 0, minIat = SOME (now + 1)} plain of
             S.Ok _ => "ok" | S.Error e => C.errorToString e)
      val () = checkStringList "errorToString"
        (["malformed", "bad signature", "bad payload", "expired", "not yet valid", "revoked"],
         List.map C.errorToString [C.Malformed, C.BadSignature, C.BadPayload, C.Expired, C.NotYetValid, C.Revoked])
      val () = checkBool "validKey: 16 bytes" (true, C.validKey "0123456789abcdef")
      val () = checkBool "validKey: 15 bytes" (false, C.validKey "0123456789abcde")
      val () = checkBool "validKey: empty" (false, C.validKey "")
      val () = checkBool "validKey: 64 bytes" (true, C.validKey (CharVector.tabulate (64, fn i => Char.chr i)))

      val () = section "signed cookie: inspect"
      fun insp (keys, purpose, c) =
        case C.inspectFor {keys = keys, purpose = purpose} c of
            S.Ok {session, issuedAt, expires, rotated} =>
              pairsText session ^ " iat=" ^ IntInf.toString issuedAt ^ " exp=" ^
              (case expires of SOME e => IntInf.toString e | NONE => "none") ^
              (if rotated then " (older key)" else "")
          | S.Error e => C.errorToString e
      val () = checkString "inspectFor: times of a cookie with ttl"
        ("u=7 iat=1800000000 exp=1800000060", insp ([k2], "login", login))
      val () = checkString "inspectFor: no expiry" ("u=7 iat=1800000000 exp=none", insp ([k1], "", plain))
      val () = checkString "inspectFor: older key flagged"
        ("u=7 iat=1800000000 exp=1800000060 (older key)", insp ([k1, k2], "login", login))
      val () = checkString "inspectFor: wrong purpose" ("bad signature", insp ([k2], "cart", login))
      val () = checkString "inspectFor: malformed" ("malformed", insp ([k2], "login", "x"))
      val () = checkString "inspectFor answers for a cookie that decodeFor calls expired"
        ("u=7 iat=1800000000 exp=1799999990",
         insp ([k1], "", C.encodeAt {key = k1, now = now, ttl = SOME (~10)} small))

      val () = section "large sessions"
      (* A session of 100,000 keys, built through the strict JSON reader
         (put and fromList rescan the session for every key, as they always
         have). *)
      val n = 100000
      val text =
        "{" ^ String.concatWith ","
                (List.tabulate (n, fn i => "\"k" ^ Int.toString i ^ "\":\"" ^ Int.toString (i * 3) ^ "\""))
        ^ "}"
      val big = valOf (S.fromJsonStrict text)
      val () = checkInt "fromJsonStrict: 100,000 keys" (n, S.size big)
      val () = checkBool "toJson gives the text back" (true, S.toJson big = text)
      val () = checkInt "keys" (n, List.length (S.keys big))
      val () = checkString "last key and value"
        ("k99999=299997", List.last (S.keys big) ^ "=" ^ List.last (S.values big))
      val () = checkInt "fold counts every binding" (n, S.fold (fn (_, _, c) => c + 1) 0 big)
      val () = checkBool "equal to itself" (true, S.equal (big, valOf (S.fromJsonStrict text)))
      val rev = valOf (S.fromJsonStrict
        ("{" ^ String.concatWith ","
                 (List.tabulate (n, fn j => let val i = n - 1 - j in
                    "\"k" ^ Int.toString i ^ "\":\"" ^ Int.toString (i * 3) ^ "\"" end))
         ^ "}"))
      val () = checkBool "reversed order: not equal" (false, S.equal (big, rev))
      val () = checkBool "reversed order: same bindings" (true, S.sameBindings (big, rev))
      val () = checkBool "member, get and getInt reach the last key"
        (true, S.member big "k99999" andalso S.get big "k99999" = SOME "299997"
               andalso S.getInt big "k99999" = SOME 299997)
      val () = checkBool "a repeated key among 100,000 is refused"
        (false, isSome (S.fromJsonStrict (String.substring (text, 0, size text - 1) ^ ",\"k5\":\"x\"}")))
      val cookie = C.encodeAt {key = key, now = now, ttl = SOME 60} big
      val () = checkBool "encodeAt and decodeAt round-trip it"
        (true, case C.decodeAt {key = key, now = now, leeway = 0, minIat = NONE} cookie of
                   S.Ok s => S.equal (s, big) | S.Error _ => false)
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun backendTests () =
    let
      val () = section "backends behind one signature"
      val entropy = String.concat (List.map ent (upto 8))      (* 8 sessions' worth *)
      val mem : S.MemoryBackend.state =
        {store = M.empty, idle = SOME 300, absolute = SOME 1000, entropy = entropy}
      val ck : S.CookieBackend.state =
        {keys = ["backend-key-0123456789"], purpose = "visits", ttl = SOME 300, leeway = 0, minIat = NONE}
      (* the same script against both: the gap of 400 s ends the session *)
      val script : IntInf.int list = [0, 100, 350, 750, 800]
      val () = checkIntList "memory backend: counter restarts after the idle gap"
        ([1, 2, 3, 1, 2], List.map IntInf.toInt (MemoryCounter.run (mem, script)))
      val () = checkIntList "cookie backend: the same answers from the same code"
        ([1, 2, 3, 1, 2], List.map IntInf.toInt (CookieCounter.run (ck, script)))
      val () = checkIntList "memory backend: out of entropy is reported"
        ([~1], List.map IntInf.toInt
                 (MemoryCounter.run ({store = M.empty, idle = NONE, absolute = NONE, entropy = bytes (15, 0)}, script)))
      val () = checkIntList "cookie backend: no key is reported"
        ([~1], List.map IntInf.toInt
                 (CookieCounter.run ({keys = [], purpose = "", ttl = NONE, leeway = 0, minIat = NONE}, script)))

      val () = section "memory backend"
      val one = S.fromList [("n", "1")] and two = S.fromList [("n", "2")]
      val (id1, m1) = valOf (B.write mem 1000 NONE one)
      val () = checkString "write without a cookie: id from the first 16 bytes" (Base16.encode (ent 0), id1)
      val () = checkInt "write: 16 bytes taken from the pool" (size entropy - 16, size (#entropy m1))
      val () = checkBool "write: the rest of the pool is kept in order"
        (true, #entropy m1 = String.extract (entropy, 16, NONE))
      val () = checkBool "write: limits carried over" (true, #idle m1 = SOME 300 andalso #absolute m1 = SOME 1000)
      val () = checkString "read" ("n=1", pairsText (valOf (B.read m1 1100 id1)))
      val () = checkBool "read at the idle limit" (false, isSome (B.read m1 1300 id1))
      val () = checkBool "read of an unknown value" (false, isSome (B.read m1 1100 "nope"))
      val (id1', m2) = valOf (B.write m1 1200 (SOME id1) two)
      val () = checkBool "write with a live id: same id, no entropy used"
        (true, id1' = id1 andalso #entropy m2 = #entropy m1 andalso M.count (#store m2) = 1)
      val () = checkString "write with a live id: session replaced" ("n=2", pairsText (valOf (B.read m2 1200 id1)))
      val () = checkBool "write marks the session used" (true, isSome (B.read m2 1499 id1))
      val () = checkBool "read does not mark it used" (false, isSome (B.read m2 1500 id1))
      val planted = "ffffffffffffffffffffffffffffffff"
      val (id2, m3) = valOf (B.write m2 1200 (SOME planted) one)
      val () = checkBool "write never adopts an id the request chose"
        (true, id2 <> planted andalso id2 = Base16.encode (ent 1)
               andalso not (M.member (#store m3) planted) andalso M.count (#store m3) = 2)
      val (id3, m4) = valOf (B.write m2 5000 (SOME id1) one)
      val () = checkBool "write with an expired id: new id, old session removed"
        (true, id3 <> id1 andalso not (M.member (#store m4) id1) andalso M.count (#store m4) = 1)
      val () = checkBool "absolute limit ends a session that is used all the time"
        (true, let
                 fun go (st, t : IntInf.int, id) =
                   if t > 2100 then id
                   else case B.write st t (SOME id) one of
                            SOME (id', st') => go (st', t + 100, id')
                          | NONE => "out of entropy"
               in go (m1, 1100, id1) <> id1 end)
      val m5 = B.drop m2 id1
      val () = checkBool "drop" (true, not (isSome (B.read m5 1200 id1)) andalso M.count (#store m5) = 0)
      val () = checkBool "drop of an unknown value" (true, M.count (#store (B.drop m2 "nope")) = 1)
      val () = checkBool "write: NONE when the pool has 15 bytes"
        (false, isSome (B.write {store = M.empty, idle = NONE, absolute = NONE, entropy = bytes (15, 0)} 0 NONE one))
      val () = checkBool "write: NONE when the bytes were used before"
        (false, isSome (B.write {store = #store m1, idle = NONE, absolute = NONE, entropy = ent 0} 0 NONE one))
      val () = checkBool "write with a live id needs no entropy"
        (true, isSome (B.write {store = #store m1, idle = NONE, absolute = NONE, entropy = ""} 1000 (SOME id1) two))

      val () = section "login through SESSION_BACKEND"
      val (sid, l1) = valOf (B.write mem 1000 NONE one)
      val (sid', l2) = valOf (MemoryLogin.login (l1, 1200, sid, two))
      val () = checkBool "memory: login gives a new id" (true, sid' <> sid)
      val () = checkBool "memory: the id from before login is dead" (false, isSome (B.read l2 1200 sid))
      val () = checkString "memory: the session is under the new id" ("n=2", pairsText (valOf (B.read l2 1200 sid')))
      val () = checkInt "memory: one session in the store" (1, M.count (#store l2))
      val () = checkBool "memory: the lifetime starts at the login"
        (true, M.times (#store l2) sid' = SOME {created = 1200, lastUsed = 1200})
      val (pid, l3) = valOf (MemoryLogin.login (l1, 1200, planted, two))
      val () = checkBool "memory: a made-up id is not adopted at login"
        (true, pid <> planted andalso not (isSome (B.read l3 1200 planted)))
      val dry : B.state = {store = #store l1, idle = SOME 300, absolute = NONE, entropy = bytes (15, 0)}
      val () = checkBool "memory: login without entropy is NONE and the old state still reads"
        (true, not (isSome (MemoryLogin.login (dry, 1200, sid, two))) andalso isSome (B.read dry 1200 sid))
      val (c0, k0) = valOf (K.write ck 1000 NONE one)
      val (c1, k1) = valOf (CookieLogin.login (k0, 1200, c0, two))
      val () = checkString "cookie: login gives a cookie for the new session"
        ("n=2", pairsText (valOf (K.read k1 1499 c1)))

      val () = section "cookie backend"
      val (v1, ck1) = valOf (K.write ck 1000 NONE one)
      val () = checkString "write: the value is the signed cookie"
        (C.encodeFor {key = "backend-key-0123456789", purpose = "visits", now = 1000, ttl = SOME 300} one, v1)
      val () = checkBool "write: state unchanged" (true, ck1 = ck)
      val () = checkString "read" ("n=1", pairsText (valOf (K.read ck 1299 v1)))
      val () = checkBool "read after the ttl" (false, isSome (K.read ck 1300 v1))
      val () = checkBool "read of a forged value" (false, isSome (K.read ck 1000 (v1 ^ "A")))
      val () = checkBool "read under another purpose"
        (false, isSome (K.read {keys = #keys ck, purpose = "other", ttl = NONE, leeway = 0, minIat = NONE} 1000 v1))
      val () = checkBool "read after the key moved down the list"
        (true, isSome (K.read {keys = "new-key-0123456789abcd" :: #keys ck, purpose = "visits",
                               ttl = SOME 300, leeway = 0, minIat = NONE} 1000 v1))
      val () = checkBool "write ignores the old value"
        (true, #1 (valOf (K.write ck 1000 (SOME "anything") one)) = v1)
      val twoKeys : K.state =
        {keys = ["first-key-0123456789abc", "second-key-0123456789ab"], purpose = "visits",
         ttl = SOME 300, leeway = 0, minIat = NONE}
      val () = checkString "write signs with the first key of several"
        (C.encodeFor {key = "first-key-0123456789abc", purpose = "visits", now = 1000, ttl = SOME 300} one,
         #1 (valOf (K.write twoKeys 1000 NONE one)))
      val () = checkBool "drop cannot withdraw a stateless cookie"
        (true, K.drop ck v1 = ck andalso isSome (K.read (K.drop ck v1) 1000 v1))
      val () = checkBool "raising minIat does withdraw it"
        (false, isSome (K.read {keys = #keys ck, purpose = "visits", ttl = SOME 300, leeway = 0,
                                minIat = SOME 1001} 1000 v1))
    in
      ()
    end

  (* ------------------------------------------------------------------ *)
  fun httpTests () =
    let
      val () = section "http edge: Set-Cookie"
      fun text (S.Ok s) = s | text (S.Error e) = "ERROR: " ^ e
      fun isOk (S.Ok _) = true | isOk (S.Error _) = false
      fun with' (c : H.config) {name, path, domain, secure, sameSite} : H.config =
        { name = name, path = path, domain = domain, secure = secure
        , httpOnly = #httpOnly c, sameSite = sameSite, maxAge = #maxAge c }
      val d = H.default "sid"
      fun cfg (name, path, domain, secure, sameSite) =
        with' d {name = name, path = path, domain = domain, secure = secure, sameSite = sameSite}
      val id = "000102030405060708090a0b0c0d0e0f"
      val () = checkInt "maxBytes" (4096, H.maxBytes)
      val () = checkString "default: header text"
        ("sid=" ^ id ^ "; Path=/; Secure; HttpOnly; SameSite=Lax", text (H.setCookieHeader d id))
      val () = checkString "every attribute"
        ("sid=v; Path=/app; Domain=example.test; Max-Age=3600; Secure; SameSite=Strict",
         text (H.setCookieHeader { name = "sid", path = "/app", domain = SOME "example.test"
                                 , secure = true, httpOnly = false
                                 , sameSite = SOME Cookie.Strict, maxAge = SOME 3600 } "v"))
      val () = checkString "no flags at all"
        ("sid=v; Path=/",
         text (H.setCookieHeader { name = "sid", path = "/", domain = NONE, secure = false
                                 , httpOnly = false, sameSite = NONE, maxAge = NONE } "v"))
      val () = checkString "negative Max-Age is written with a minus sign"
        ("sid=v; Path=/; Max-Age=-1",
         text (H.setCookieHeader { name = "sid", path = "/", domain = NONE, secure = false
                                 , httpOnly = false, sameSite = NONE, maxAge = SOME (~1) } "v"))
      val () = checkBool "setCookie gives the record that Cookie.build prints"
        (true, case H.setCookie d id of
                   S.Ok r => Cookie.build r = text (H.setCookieHeader d id)
                             andalso #name r = "sid" andalso #value r = id
                             andalso #path r = SOME "/" andalso #expires r = NONE
                 | S.Error _ => false)
      val () = checkBool "the header reads back with Cookie.parseSetCookie"
        (true, case Cookie.parseSetCookie (text (H.setCookieHeader d id)) of
                   SOME r => #name r = "sid" andalso #value r = id andalso #secure r
                             andalso #httpOnly r andalso #sameSite r = SOME Cookie.Lax
                 | NONE => false)
      val signedValue = C.encodeAt {key = "fixed-secret-key", now = 0, ttl = SOME 60}
                          (S.fromList [("user", "alice")])
      val () = checkBool "a signed cookie is an allowed value" (true, isOk (H.setCookie d signedValue))
      val () = checkBool "the empty value is allowed" (true, isOk (H.setCookie d ""))

      val () = section "http edge: refusals"
      val () = checkString "empty name" ("ERROR: cookie name is empty", text (H.setCookieHeader (H.default "") "v"))
      val () = check "a one-byte name is accepted exactly when it is a token character"
        (all (fn i =>
                let val c = Char.chr i
                    val token = Char.isAlphaNum c andalso i < 128
                                orelse Char.contains "!#$%&'*+-.^_`|~" c
                in isOk (H.setCookieHeader (H.default (str c)) "v") = token
                   andalso isOk (H.check (H.default (str c))) = token
                   andalso isOk (H.setCookie (H.default (str c)) "v") = token end) (upto 256))
      val () = checkString "name with a space"
        ("ERROR: cookie name is not a token", text (H.setCookieHeader (H.default "my sid") "v"))
      val () = checkString "name that would add a header line"
        ("ERROR: cookie name is not a token", text (H.setCookieHeader (H.default "sid\r\nSet-Cookie: x") "v"))
      val () = check "a one-byte value is accepted exactly when it is a cookie-octet"
        (all (fn i =>
                let val octet = i = 0x21 orelse (i >= 0x23 andalso i <= 0x2B)
                                orelse (i >= 0x2D andalso i <= 0x3A)
                                orelse (i >= 0x3C andalso i <= 0x5B)
                                orelse (i >= 0x5D andalso i <= 0x7E)
                in isOk (H.setCookieHeader d (str (Char.chr i))) = octet end) (upto 256))
      val () = checkString "value with a semicolon"
        ("ERROR: cookie value contains a character a cookie cannot hold",
         text (H.setCookieHeader d "a; Domain=evil.test"))
      val () = checkString "value with a line break"
        ("ERROR: cookie value contains a character a cookie cannot hold",
         text (H.setCookieHeader d "a\r\nSet-Cookie: x=y"))
      fun long n = CharVector.tabulate (n, fn _ => #"a")
      val () = checkBool "name=value of exactly 4096 bytes" (true, isOk (H.setCookieHeader d (long 4092)))
      val () = checkString "name=value of 4097 bytes"
        ("ERROR: cookie name=value is longer than 4096 bytes", text (H.setCookieHeader d (long 4093)))
      val () = checkBool "the limit counts the name"
        (false, isOk (H.setCookieHeader (H.default (long 100)) (long 3996)))
      val () = checkBool "the limit counts the name: one byte less"
        (true, isOk (H.setCookieHeader (H.default (long 100)) (long 3995)))
      val () = checkString "a value of 1,000,000 bytes"
        ("ERROR: cookie name=value is longer than 4096 bytes", text (H.setCookieHeader d (long 1000000)))
      val () = checkStringList "paths"
        ([ "ERROR: cookie path does not start with '/'"
         , "ERROR: cookie path does not start with '/'"
         , "ERROR: cookie path contains ';' or a control character"
         , "ERROR: cookie path contains ';' or a control character"
         , "ERROR: cookie path is longer than 1024 bytes"
         , "sid=v; Path=/a b/c; Secure; HttpOnly; SameSite=Lax" ],
         List.map (fn p => text (H.setCookieHeader (cfg ("sid", p, NONE, true, SOME Cookie.Lax)) "v"))
                  ["", "app", "/a;b", "/a\nb", "/" ^ long 1024, "/a b/c"])
      val () = checkBool "a path of exactly 1024 bytes"
        (true, isOk (H.check (cfg ("sid", "/" ^ long 1023, NONE, true, SOME Cookie.Lax))))
      val () = checkStringList "domains"
        ([ "ERROR: cookie domain is empty or not a host name"
         , "ERROR: cookie domain is empty or not a host name"
         , "ERROR: cookie domain is empty or not a host name"
         , "ERROR: cookie domain is empty or not a host name"
         , "ERROR: cookie domain is longer than 1024 bytes"
         , "sid=v; Path=/; Domain=.Example-1.test; Secure; HttpOnly; SameSite=Lax" ],
         List.map (fn dm => text (H.setCookieHeader (cfg ("sid", "/", SOME dm, true, SOME Cookie.Lax)) "v"))
                  ["", "a b.test", "a.test; Secure", "a.test\r\n", long 1025, ".Example-1.test"])
      val () = checkStringList "__Host- names"
        ([ "__Host-sid=v; Path=/; Secure; HttpOnly; SameSite=Lax"
         , "ERROR: a __Host- cookie needs Secure, Path=/ and no Domain"
         , "ERROR: a __Host- cookie needs Secure, Path=/ and no Domain"
         , "ERROR: a __Host- cookie needs Secure, Path=/ and no Domain"
         , "ERROR: a __Host- cookie needs Secure, Path=/ and no Domain" ],
         List.map (fn c => text (H.setCookieHeader c "v"))
           [ H.default "__Host-sid"
           , cfg ("__Host-sid", "/", NONE, false, SOME Cookie.Lax)
           , cfg ("__Host-sid", "/app", NONE, true, SOME Cookie.Lax)
           , cfg ("__Host-sid", "/", SOME "example.test", true, SOME Cookie.Lax)
           , cfg ("__host-sid", "/app", NONE, true, SOME Cookie.Lax) ])
      val () = checkStringList "__Secure- names"
        ([ "__Secure-sid=v; Path=/app; Domain=example.test; Secure; HttpOnly; SameSite=Lax"
         , "ERROR: a __Secure- cookie needs Secure"
         , "ERROR: a __Secure- cookie needs Secure" ],
         List.map (fn c => text (H.setCookieHeader c "v"))
           [ cfg ("__Secure-sid", "/app", SOME "example.test", true, SOME Cookie.Lax)
           , cfg ("__Secure-sid", "/", NONE, false, SOME Cookie.Lax)
           , cfg ("__SECURE-sid", "/", NONE, false, SOME Cookie.Lax) ])
      val () = checkBool "a name that only resembles a prefix is not held to it"
        (true, isOk (H.check (cfg ("_Host-sid", "/app", NONE, false, SOME Cookie.Lax)))
               andalso isOk (H.check (cfg ("__Host", "/app", NONE, false, SOME Cookie.Lax))))
      val () = checkStringList "SameSite=None"
        ([ "sid=v; Path=/; Secure; HttpOnly; SameSite=None", "ERROR: SameSite=None needs Secure"
         , "sid=v; Path=/; HttpOnly; SameSite=Strict", "sid=v; Path=/; HttpOnly" ],
         List.map (fn c => text (H.setCookieHeader c "v"))
           [ cfg ("sid", "/", NONE, true, SOME Cookie.None), cfg ("sid", "/", NONE, false, SOME Cookie.None)
           , cfg ("sid", "/", NONE, false, SOME Cookie.Strict), cfg ("sid", "/", NONE, false, NONE) ])
      val () = checkBool "check agrees with setCookie on a good value"
        (true, all (fn c => isOk (H.check c) = isOk (H.setCookie c "v"))
                 [ d, H.default "", H.default "a b", cfg ("sid", "x", NONE, true, NONE)
                 , cfg ("__Host-a", "/", NONE, false, NONE), cfg ("sid", "/", SOME "", true, NONE) ])

      val () = section "http edge: clearing"
      val () = checkString "clearCookieHeader"
        ("sid=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly; SameSite=Lax",
         text (H.clearCookieHeader d))
      val () = checkString "clearing keeps path, domain and flags"
        ("__Secure-sid=; Path=/app; Domain=example.test; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly; SameSite=Lax",
         text (H.clearCookieHeader (cfg ("__Secure-sid", "/app", SOME "example.test", true, SOME Cookie.Lax))))
      val () = checkString "clearing ignores the configured Max-Age"
        ("sid=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
         text (H.clearCookieHeader { name = "sid", path = "/", domain = NONE, secure = false
                                   , httpOnly = false, sameSite = NONE, maxAge = SOME 3600 }))
      val () = checkBool "the 1970 date is what sml-cookie's httpDate writes for the epoch"
        (true, #expires (H.clearCookie d)
               = SOME (Cookie.httpDate {year = 1970, month = 1, day = 1} (0, 0, 0)))
      val () = checkString "clearCookieHeader runs the checks"
        ("ERROR: cookie name is not a token", text (H.clearCookieHeader (H.default "a b")))
      val () = checkBool "clearCookie itself does not" (true, #name (H.clearCookie (H.default "a b")) = "a b")

      val () = section "http edge: Cookie request header"
      val () = checkString "one cookie" ("SOME abc", showOpt (H.fromHeader d "sid=abc"))
      val () = checkString "among others" ("SOME abc", showOpt (H.fromHeader d "theme=dark; sid=abc; lang=en"))
      val () = checkString "absent" ("NONE", showOpt (H.fromHeader d "theme=dark; lang=en"))
      val () = checkString "empty header" ("NONE", showOpt (H.fromHeader d ""))
      val () = checkString "names are case sensitive" ("NONE", showOpt (H.fromHeader d "SID=abc"))
      val () = checkString "a longer name is another cookie" ("NONE", showOpt (H.fromHeader d "sid2=abc; xsid=def"))
      val () = checkString "first of two with the name" ("SOME one", showOpt (H.fromHeader d "sid=one; sid=two"))
      val () = checkStringList "allFromHeader: every value in order"
        (["one", "two", ""], H.allFromHeader d "sid=one; a=b; sid=two; sid=")
      val () = checkStringList "allFromHeader: none" ([], H.allFromHeader d "a=b")
      val () = checkStringList "allFromHeader: names that only start or end alike are left out"
        (["yes"], H.allFromHeader d "sid2=no; xsid=no; sid=yes; si=no; SID=no")
      val () = checkString "a value that holds '='" ("SOME a=b=", showOpt (H.fromHeader d "sid=a=b="))
      val () = checkString "spaces around the pair" ("SOME abc", showOpt (H.fromHeader d "  sid = abc ;x=y"))
      val cookie = C.encodeFor {key = "fixed-secret-key", purpose = "login", now = 50, ttl = SOME 60}
                     (S.fromList [("user", "alice")])
      val header = "theme=dark; " ^ String.extract (text (H.setCookieHeader d cookie), 0, SOME (4 + size cookie))
      val () = checkString "a signed cookie survives Set-Cookie and Cookie"
        ("user=alice",
         case C.decodeFor {keys = ["fixed-secret-key"], purpose = "login", now = 60, leeway = 0, minIat = NONE}
                (valOf (H.fromHeader d header)) of
             S.Ok (s, _) => pairsText s | S.Error e => C.errorToString e)
      (* a planted cookie ahead of the real one: try each *)
      val tossed = "sid=AAAA.AAAA; sid=" ^ cookie
      val () = checkStringList "trying every value finds the authentic one"
        (["bad signature", "ok"],
         List.map (fn v => case C.decodeFor {keys = ["fixed-secret-key"], purpose = "login", now = 60,
                                             leeway = 0, minIat = NONE} v of
                               S.Ok _ => "ok" | S.Error e => C.errorToString e)
                  (H.allFromHeader d tossed))
      val bigHeader = String.concatWith "; " (List.tabulate (100000, fn i => "c" ^ Int.toString i ^ "=v" ^ Int.toString i))
                      ^ "; sid=last"
      val () = checkString "a header of 100,000 cookies" ("SOME last", showOpt (H.fromHeader d bigHeader))
      val () = checkInt "allFromHeader on 100,000 cookies of the name"
        (100000, List.length (H.allFromHeader (H.default "c")
                                (String.concatWith ";" (List.tabulate (100000, fn _ => "c=1")))))
      val () = checkBool "no header byte raises"
        (false, raises (fn () => List.app (fn i => ( ignore (H.fromHeader d (str (Char.chr i) ^ "sid=a" ^ str (Char.chr i)))
                                                   ; ignore (H.allFromHeader d (str (Char.chr i))))) (upto 256)))
    in
      ()
    end

  (* core-before.sml and core-after.sml do the work, when they compile. *)
  fun buildListTests () =
    let
      val () = section "build lists"
      val () = checkStringList "sources.mlb leaves sml-cookie, sml-datetime and the HTTP edge out"
        (["Cookie", "SignedCookie", "DateTime", "SessionCookie"], CoreNames.mine)
      val () = checkString "session-cookie.mlb brings the HTTP edge in" ("sid", #name (H.default "sid"))
    in
      ()
    end

  fun run () =
    ( buildListTests (); mapTests (); jsonTests (); memoryTests (); cookieTests ()
    ; backendTests (); httpTests () )
end
