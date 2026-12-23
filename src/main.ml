(* rb-allowlist: publish the reverse-bin host name list and push it to sinks.
   Semantics: README.md.
   Arm watches, full scan, publish+push; on any event (incl. Q_overflow)
   drain and rescan; publish+push only on change. Any error: one line, exit 1. *)
open Names

let usage = "rb-allowlist --suffix-from FILE --app-dir DIR [--lan-dir SUFFIX=DIR]... [--host-dir DIR] --list FILE [--exec 'CMD ARG...']...\n\
  Sink argv is split on spaces (no shell, no quoting); sinks run in order after each publish."

let env = ref "/etc/default/reverse-bin" and apps = ref "/var/lib/reverse-bin/apps"
and sites = ref None and lan = ref [] and out = ref "/run/rb-allowlist/hosts" and sinks = ref []

let () =
  Arg.parse [
    "--suffix-from", Arg.Set_string env, "FILE env file with DOMAIN_SUFFIX=";
    "--app-dir", Arg.Set_string apps, "DIR apps dir";
    "--host-dir", Arg.String (fun s -> sites := Some s), "DIR sites.d (optional)";
    "--lan-dir", Arg.String (fun s ->
      match String.index_opt s '=' with
      | Some i when valid_host (String.sub s 0 i) ->
        lan := (String.sub s 0 i, String.sub s (i + 1) (String.length s - i - 1)) :: !lan
      | _ -> raise (Arg.Bad (Printf.sprintf "--lan-dir %S: want SUFFIX=DIR" s))), "SUFFIX=DIR app dir with its own suffix (repeatable)";
    "--list", Arg.Set_string out, "FILE names file";
    "--exec", Arg.String (fun s ->
      sinks := List.filter (( <> ) "") (String.split_on_char ' ' s) :: !sinks), "'CMD ARG...' sink";
  ] (fun a -> raise (Arg.Bad ("unexpected argument " ^ a))) usage;
  sinks := List.rev !sinks

let fail msg = prerr_endline ("rb-allowlist: fatal: " ^ msg); exit 1
let ok = function Ok x -> x | Error (`Msg m) -> fail m

let rec retry_eintr f = try f () with Unix.Unix_error (EINTR, _, _) -> retry_eintr f

(* Watches die with the dir: any of these means our view is gone. *)
let fatal_kind = Inotify.(function Ignored | Delete_self | Move_self | Unmount -> true | _ -> false)

let watch fd dir sel =
  try ignore (Inotify.add_watch fd dir sel)
  with Unix.Unix_error (e, fn, _) -> fail (Printf.sprintf "watch %s: %s %s" dir fn (Unix.error_message e))

(* Block for one batch, then handle whatever else is already queued. *)
let drain fd handle =
  let rec more () =
    match retry_eintr (fun () -> Unix.select [ fd ] [] [] 0.) with
    | [], _, _ -> ()
    | _ -> List.iter handle (retry_eintr (fun () -> Inotify.read fd)); more () in
  List.iter handle (retry_eintr (fun () -> Inotify.read fd)); more ()

let push () = List.iter (fun argv ->
  match Bos.OS.Cmd.run (Bos.Cmd.of_list argv) with
  | Ok () -> ()
  | Error (`Msg m) -> fail ("sink " ^ String.concat " " argv ^ ": " ^ m)) !sinks

let () =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  if !sinks = [] then warn "no sinks configured";
  let suffix = ok (Result.bind (Bos.OS.File.read (Fpath.v !env)) suffix_of_env) in
  let fd = Inotify.create () in
  Unix.set_close_on_exec fd; (* inotify 2.6 uses inotify_init without IN_CLOEXEC; sinks must not inherit it *)
  let dir_sel = Inotify.[ S_Create; S_Delete; S_Moved_from; S_Moved_to; S_Delete_self; S_Move_self; S_Onlydir ] in
  watch fd !apps dir_sel; (* arm before the first scan *)
  List.iter (fun (_, d) -> watch fd d dir_sel) !lan;
  Option.iter (fun s -> watch fd s dir_sel) !sites;
  let rec loop last =
    let names = ok (scan ~lan:!lan ~suffix ~apps:!apps ~sites:!sites ()) in
    let last = if ok (publish ~out:!out ~last names) then begin
        warn "published %d names" (List.length names); push (); Some names end
      else last in
    drain fd (fun (_, kinds, _, name) ->
      List.iter (fun k ->
        if k = Inotify.Q_overflow then warn "inotify queue overflow, rescanning"
        else if fatal_kind k then
          fail (Printf.sprintf "watched dir gone (%s%s)" (Inotify.string_of_event_kind k)
                  (match name with Some n -> " " ^ n | None -> ""))) kinds);
    loop last in
  loop None
