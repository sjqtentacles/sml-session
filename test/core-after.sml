(* core-after.sml -- loaded between sources.mlb and session-cookie.mlb; see
   core-before.sml. *)

structure CoreNames =
struct
  val mine = [Cookie.mine, SignedCookie.mine, DateTime.mine, SessionCookie.mine]
  (* the backends are there without the HTTP edge *)
  structure Memory : SESSION_BACKEND = Session.MemoryBackend
  structure SignedValue : SESSION_BACKEND = Session.CookieBackend
end
