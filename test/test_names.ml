(* Unit tests for name rules and publish logic (Names). Plain asserts, no deps. *)
open Names

let failures = ref 0
let check name cond = if not cond then (incr failures; Printf.printf "FAIL %s\n%!" name)
let get = function Ok x -> x | Error (`Msg m) -> failwith m

let tmp = Filename.concat (Filename.get_temp_dir_name ()) (Printf.sprintf "rbn-test-%d" (Unix.getpid ()))
let p rel = Filename.concat tmp rel
let mkdir rel = Unix.mkdir (p rel) 0o755
let touch rel = close_out (open_out (p rel))

let () =
  (* Intent: label pattern ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ exactly. *)
  List.iter (fun s -> check ("valid " ^ s) (valid_label s)) [ "a"; "0"; "a-b"; "logs"; String.make 63 'a' ];
  List.iter (fun s -> check ("invalid " ^ s) (not (valid_label s)))
    [ ""; "-a"; "a-"; "A"; "a_b"; "a.b"; ".hidden"; "ä"; String.make 64 'a' ];
  (* Intent: host names are dot-joined valid labels, no empty label (trailing dot). *)
  check "host ok" (valid_host "ha.example.net");
  check "host trailing dot" (not (valid_host "ha.example.net."));
  check "host upper" (not (valid_host "Ha.example.net"));

  (* Intent: DOMAIN_SUFFIX parsing: quotes stripped, last wins, missing/invalid is an error. *)
  check "suffix plain" (suffix_of_env "A=1\nDOMAIN_SUFFIX=ex.dev\n" = Ok "ex.dev");
  check "suffix quoted" (suffix_of_env "DOMAIN_SUFFIX=\"ex.dev\"" = Ok "ex.dev");
  check "suffix last wins" (suffix_of_env "DOMAIN_SUFFIX=a.dev\nDOMAIN_SUFFIX=b.dev" = Ok "b.dev");
  check "suffix missing" (Result.is_error (suffix_of_env "X=1"));
  check "suffix invalid" (Result.is_error (suffix_of_env "DOMAIN_SUFFIX=Bad_Name"));

  Unix.mkdir tmp 0o755;
  List.iter mkdir [ "apps"; "sites"; "apps/blog"; "apps/www"; "apps/Bad"; "apps/.git"; "elsewhere"; "locked" ];
  touch "apps/file";
  touch "elsewhere/f";
  Unix.symlink "../elsewhere" (p "apps/linked");
  Unix.symlink "../elsewhere/f" (p "apps/tofile");
  Unix.symlink "../nowhere" (p "apps/dangling");
  touch "sites/ha.example.net.caddy";
  touch "sites/blog.ex.dev.caddy";   (* duplicate of an app name *)
  touch "sites/README";
  touch "sites/Bad.caddy";
  let scan () = scan ~suffix:"ex.dev" ~apps:(p "apps") ~sites:(Some (p "sites")) () in
  (* Intent: dirs (incl. symlinked dirs) with valid labels, apex via www, sites.d names,
     sorted+deduped; files, dangling links, invalid labels and non-.caddy files skipped. *)
  check "scan" (get (scan ()) = [ "blog.ex.dev"; "ex.dev"; "ha.example.net"; "linked.ex.dev"; "www.ex.dev" ]);
  (* Intent: no www -> no apex. *)
  Unix.rmdir (p "apps/www");
  check "no apex" (not (List.mem "ex.dev" (get (scan ()))));
  (* Intent: an empty apps dir is a valid (empty) list. *)
  check "empty" (get (Names.scan ~suffix:"ex.dev" ~apps:(p "elsewhere") ~sites:None ()) = []);
  (* Intent: missing apps dir is an error, not an empty list. *)
  check "missing apps" (Result.is_error (Names.scan ~suffix:"ex.dev" ~apps:(p "nope") ~sites:None ()));
  check "missing sites" (Result.is_error (Names.scan ~suffix:"ex.dev" ~apps:(p "apps") ~sites:(Some (p "nope")) ()));
  (* Intent: a stat error other than ENOENT (here EACCES) fails the scan instead of dropping the name. *)
  if Unix.getuid () <> 0 then begin
    mkdir "locked/d"; Unix.chmod (p "locked") 0;
    Unix.symlink "../locked/d" (p "apps/hidden");
    check "eacces fails scan" (Result.is_error (scan ()));
    Unix.unlink (p "apps/hidden"); Unix.chmod (p "locked") 0o755
  end;

  (* Intent: render is one name per line, LF-terminated, nothing else. *)
  check "render" (render [ "a.x"; "b.x" ] = "a.x\nb.x\n");
  check "render empty" (render [] = "");

  (* Intent: publish writes on first call even for an empty list, skips unchanged,
     rewrites (new inode via rename) on change, and leaves no temp files. *)
  let out = p "out/names" in
  Unix.mkdir (p "out") 0o755;
  check "publish first" (get (publish ~out ~last:None []) = true);
  check "publish first content" (In_channel.with_open_bin out In_channel.input_all = "");
  let ino () = (Unix.stat out).st_ino in
  let i0 = ino () in
  check "publish unchanged" (get (publish ~out ~last:(Some []) []) = false && ino () = i0);
  check "publish changed" (get (publish ~out ~last:(Some []) [ "a.x" ]) = true && ino () <> i0);
  check "publish content" (In_channel.with_open_bin out In_channel.input_all = "a.x\n");
  check "no temp left" (Sys.readdir (p "out") = [| "names" |]);
  (* Intent: a publish error is reported, not raised or ignored. *)
  check "publish error" (Result.is_error (publish ~out:(p "nodir/names") ~last:None [ "a" ]));

  ignore (Sys.command ("rm -rf " ^ Filename.quote tmp));
  if !failures > 0 then (Printf.printf "%d failures\n" !failures; exit 1) else print_endline "test_names: all passed"
