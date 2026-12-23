(* Pure-ish parts of rb-allowlist: name rules, rendering, atomic publish.
   Kept free of inotify so the unit tests link without it. *)
open Bos

let ( let* ) = Result.bind
let err e fn a = Error (`Msg (Printf.sprintf "%s %s: %s" fn a (Unix.error_message e)))
let unix f x = try Ok (f x) with Unix.Unix_error (e, fn, a) -> err e fn a

(* ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ *)
let valid_label s =
  let n = String.length s in
  let alnum c = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') in
  n >= 1 && n <= 63 && alnum s.[0] && alnum s.[n - 1]
  && String.for_all (fun c -> alnum c || c = '-') s

let valid_host s =
  String.length s <= 253 && List.for_all valid_label (String.split_on_char '.' s)

(* DOMAIN_SUFFIX=foo.example (optionally quoted) from an env file *)
let suffix_of_env text =
  let unquote v =
    let n = String.length v in
    if n >= 2 && (v.[0] = '"' || v.[0] = '\'') && v.[n - 1] = v.[0] then String.sub v 1 (n - 2) else v in
  let found = String.split_on_char '\n' text |> List.filter_map (fun l ->
    let l = String.trim l in
    match String.index_opt l '=' with
    | Some i when String.sub l 0 i = "DOMAIN_SUFFIX" ->
      Some (unquote (String.trim (String.sub l (i + 1) (String.length l - i - 1))))
    | _ -> None) in
  match List.rev found with (* last assignment wins, as in sh *)
  | s :: _ when valid_host s -> Ok s
  | s :: _ -> Error (`Msg (Printf.sprintf "DOMAIN_SUFFIX %S is not a valid host name" s))
  | [] -> Error (`Msg "DOMAIN_SUFFIX not set")

(* Directory entries; dotfiles included, "." and ".." not. *)
let entries dir = unix (fun d ->
  let h = Unix.opendir d in
  Fun.protect ~finally:(fun () -> Unix.closedir h) (fun () ->
    let rec go acc = match Unix.readdir h with
      | "." | ".." -> go acc
      | e -> go (e :: acc)
      | exception End_of_file -> acc in
    go [])) dir

(* Follows symlinks. A name that vanished or dangles is absent, not an error;
   anything else (EACCES, EIO...) fails the scan. *)
let is_dir path = match Unix.stat path with
  | st -> Ok (st.st_kind = Unix.S_DIR)
  | exception Unix.Unix_error ((ENOENT | ENOTDIR | ELOOP), _, _) -> Ok false
  | exception Unix.Unix_error (e, fn, a) -> err e fn a

let warn fmt = Printf.ksprintf (fun s -> prerr_endline ("rb-allowlist: " ^ s)) fmt

let rec filter_r f = function
  | [] -> Ok []
  | x :: xs -> let* keep = f x in let* rest = filter_r f xs in Ok (if keep then x :: rest else rest)

(* Subdirs of [apps] whose name is a valid label. *)
let labels apps =
  let* es = entries apps in
  let* dirs = filter_r (fun e -> is_dir (Filename.concat apps e)) es in
  Ok (List.filter (fun e ->
    valid_label e || (warn "skipping app %S: not a valid label" e; false)) dirs)

(* The whole name list, sorted and deduplicated. Any error means no list.
   [lan]: further (suffix, dir) pairs, each dir with its own suffix. *)
let scan ?(lan = []) ~suffix ~apps ~sites () =
  let under suffix = List.map (fun l -> l ^ "." ^ suffix) in
  let* labels' = labels apps in
  let* lan_names = List.fold_left (fun acc (suffix, dir) ->
    let* acc = acc in let* ls = labels dir in Ok (under suffix ls @ acc)) (Ok []) lan in
  let app_names = under suffix labels' in
  let apex = if List.mem "www" labels' then [ suffix ] else [] in
  let* site_names = match sites with
    | None -> Ok []
    | Some sites ->
      let* es = entries sites in
      Ok (List.filter_map (fun e ->
        match Filename.chop_suffix_opt ~suffix:".caddy" e with
        | Some n when not (String.contains n '.') -> None (* shared config, e.g. lan.caddy *)
        | Some n when valid_host n -> Some n
        | Some _ -> warn "skipping site %S: not a valid host name" e; None
        | None -> None) es) in
  Ok (List.sort_uniq compare (apex @ app_names @ lan_names @ site_names))

let render names = String.concat "" (List.map (fun n -> n ^ "\n") names)

let sync_dir dir = unix (fun d ->
  let fd = Unix.openfile d [ O_RDONLY; O_CLOEXEC ] 0 in
  Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> Unix.fsync fd)) dir

(* temp file in the same dir + fsync + rename + fsync dir (as pgkit.ml) *)
let write_atomic file s =
  let file = Fpath.v file in
  let* () = Result.join @@ OS.File.with_oc ~mode:0o644 file (fun oc () ->
    output_string oc s; flush oc;
    unix Unix.fsync (Unix.descr_of_out_channel oc)) () in
  sync_dir (Fpath.to_string (Fpath.parent file))

(* Publish when the list changed or nothing was published yet (start).
   Returns whether it wrote, so the caller knows to push the sinks. *)
let publish ~out ~last names =
  if last = Some names then Ok false
  else let* () = write_atomic out (render names) in Ok true
