(* core-before.sml -- loaded before the library's sources.mlb. A program may
   have structures of its own with these names; sources.mlb must not replace
   them. core-after.sml looks at them again once sources.mlb is loaded, and
   does not compile if it loaded sml-cookie, sml-datetime or the HTTP edge. *)

structure Cookie = struct val mine = "Cookie" end
structure SignedCookie = struct val mine = "SignedCookie" end
structure DateTime = struct val mine = "DateTime" end
structure SessionCookie = struct val mine = "SessionCookie" end
