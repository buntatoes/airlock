open Types

let is_windows = Sys.win32

let path_sep_for ~win32 = if win32 then ';' else ':'
let path_sep = path_sep_for ~win32:is_windows

let default_pathext = [ ".exe"; ".cmd"; ".bat"; ".com" ]

let parse_pathext pathext_opt =
  match pathext_opt with
  | None -> default_pathext
  | Some raw ->
      let parts =
        String.split_on_char ';' raw
        |> List.filter_map (fun s ->
               let t = String.trim s in
               if t = "" then None
               else if t.[0] = '.' then Some t
               else Some ("." ^ t))
      in
      if parts = [] then default_pathext else parts

let strip_surrounding_quotes s =
  let len = String.length s in
  if len >= 2 && s.[0] = '"' && s.[len - 1] = '"' then
    String.sub s 1 (len - 2)
  else s

let is_existing_file p =
  try Sys.file_exists p && not (Sys.is_directory p) with Sys_error _ -> false

let dedup_strings xs =
  let rec go seen acc = function
    | [] -> List.rev acc
    | x :: rest ->
        if List.mem x seen then go seen acc rest
        else go (x :: seen) (x :: acc) rest
  in
  go [] [] xs

let candidate_names_for ~win32 ~exts exe =
  if not win32 then [ exe ]
  else
    let lower_exe = String.lowercase_ascii exe in
    let has_known_ext =
      List.exists
        (fun ext -> ends_with ~suffix:(String.lowercase_ascii ext) lower_exe)
        exts
    in
    if has_known_ext then [ exe ]
    else
      let ext_variants =
        List.concat_map
          (fun ext ->
            let low = String.lowercase_ascii ext in
            if ext = low then [ ext ] else [ ext; low ])
          exts
        |> dedup_strings
      in
      List.map (fun ext -> exe ^ ext) ext_variants @ [ exe ]

let find_in_path_with ~win32 ~path_env ?pathext exe =
  let exe = String.trim exe in
  if exe = "" then None
  else
    let exts = parse_pathext pathext in
    let names = candidate_names_for ~win32 ~exts exe in
    let has_dir_sep = String.contains exe '/' || String.contains exe '\\' in
    if has_dir_sep then
      List.find_map (fun p -> if is_existing_file p then Some p else None) names
    else
      let sep = path_sep_for ~win32 in
      let dirs =
        String.split_on_char sep path_env
        |> List.filter_map (fun raw_d ->
               let d = strip_surrounding_quotes (String.trim raw_d) in
               if d = "" then None else Some d)
      in
      List.find_map
        (fun d ->
          List.find_map
            (fun name ->
              let p = Filename.concat d name in
              if is_existing_file p then Some p else None)
            names)
        dirs

let find_in_path exe =
  let path_env =
    match Sys.getenv_opt "PATH" with
    | Some p when String.trim p <> "" -> p
    | _ -> if is_windows then "" else "/usr/local/bin:/usr/bin:/bin"
  in
  let pathext = Sys.getenv_opt "PATHEXT" in
  find_in_path_with ~win32:is_windows ~path_env ?pathext exe

let temp_dir_from ~win32 ~getenv ~fallback =
  let check var =
    match getenv var with
    | Some v ->
        let t = String.trim v in
        if t <> "" then Some t else None
    | None -> None
  in
  let vars =
    if win32 then [ "TEMP"; "TMP"; "TMPDIR" ] else [ "TMPDIR"; "TEMP"; "TMP" ]
  in
  match List.find_map check vars with
  | Some d -> d
  | None -> fallback ()

let is_existing_dir d =
  try Sys.file_exists d && Sys.is_directory d with Sys_error _ -> false

let temp_dir () =
  let getenv_dir var =
    match Sys.getenv_opt var with
    | Some v ->
        let t = String.trim v in
        if t <> "" && is_existing_dir t then Some t else None
    | None -> None
  in
  temp_dir_from ~win32:is_windows ~getenv:getenv_dir
    ~fallback:Filename.get_temp_dir_name

let temp_counter = Atomic.make 0

let make_temp_dir ?(prefix = "airlock_extract") () =
  let base = temp_dir () in
  let pid = Unix.getpid () in
  let rec try_create attempt =
    let seq = Atomic.fetch_and_add temp_counter 1 in
    let name = Printf.sprintf "%s_%d_%d" prefix pid seq in
    let dir = Filename.concat base name in
    try
      Unix.mkdir dir 0o700;
      dir
    with Unix.Unix_error (Unix.EEXIST, _, _) when attempt < 100 ->
      try_create (attempt + 1)
  in
  try_create 0

let rec rm_rf path =
  try
    let st = Unix.lstat path in
    match st.Unix.st_kind with
    | Unix.S_DIR ->
        let entries = try Sys.readdir path with Sys_error _ -> [||] in
        Array.iter (fun e -> rm_rf (Filename.concat path e)) entries;
        Unix.rmdir path
    | _ ->
        (try Unix.chmod path 0o600 with Unix.Unix_error _ -> ());
        Unix.unlink path
  with Unix.Unix_error _ | Sys_error _ -> ()

let rec mkdir_p dir =
  if dir = "" || dir = "." || dir = "/" then ()
  else if Sys.file_exists dir then ()
  else (
    let parent = Filename.dirname dir in
    if parent <> dir then mkdir_p parent;
    try Unix.mkdir dir 0o755 with Unix.Unix_error (Unix.EEXIST, _, _) -> ())

let chmod_exec path = if not is_windows then Unix.chmod path 0o755

let to_posix_path path = String.map (fun c -> if c = '\\' then '/' else c) path

let to_sarif_uri path =
  let s = to_posix_path path in
  if starts_with ~prefix:"./" s then String.sub s 2 (String.length s - 2) else s

let normalize_rel_path path =
  let s = to_posix_path path in
  let rec strip_dot_slash cur =
    if starts_with ~prefix:"./" cur then
      strip_dot_slash (String.sub cur 2 (String.length cur - 2))
    else cur
  in
  let s = strip_dot_slash s in
  let len = String.length s in
  if len > 1 && s.[len - 1] = '/' then String.sub s 0 (len - 1) else s

let posix_basename path =
  let norm = to_posix_path path in
  let len = String.length norm in
  let rec strip_end i =
    if i > 1 && norm.[i - 1] = '/' then strip_end (i - 1) else i
  in
  let trimmed = String.sub norm 0 (strip_end len) in
  match String.rindex_opt trimmed '/' with
  | None -> trimmed
  | Some idx ->
      if trimmed = "/" then "/"
      else String.sub trimmed (idx + 1) (String.length trimmed - idx - 1)

let strip_cr line =
  let len = String.length line in
  if len > 0 && line.[len - 1] = '\r' then String.sub line 0 (len - 1)
  else line

let strip_utf8_bom s =
  if starts_with ~prefix:"\xef\xbb\xbf" s then
    String.sub s 3 (String.length s - 3)
  else s

let normalize_newlines s =
  if not (String.contains s '\r') then s
  else
    let len = String.length s in
    let buf = Buffer.create len in
    let rec loop i =
      if i >= len then ()
      else if s.[i] = '\r' then
        if i + 1 < len && s.[i + 1] = '\n' then (
          Buffer.add_char buf '\n';
          loop (i + 2))
        else (
          Buffer.add_char buf '\n';
          loop (i + 1))
      else (
        Buffer.add_char buf s.[i];
        loop (i + 1))
    in
    loop 0;
    Buffer.contents buf

let split_lines s = String.split_on_char '\n' (normalize_newlines s)

let read_all_bytes ic =
  let buf = Buffer.create 4096 in
  let chunk = Bytes.create 8192 in
  let rec loop () =
    let n = input ic chunk 0 8192 in
    if n > 0 then (
      Buffer.add_subbytes buf chunk 0 n;
      loop ())
  in
  loop ();
  Buffer.to_bytes buf

let read_all_channel ic = Bytes.to_string (read_all_bytes ic)

let merge_env extra =
  if extra = [] then Unix.environment ()
  else
    let base = Array.to_list (Unix.environment ()) in
    let keys = List.map (fun (k, _) -> String.uppercase_ascii k) extra in
    let keep entry =
      match String.index_opt entry '=' with
      | None -> true
      | Some idx ->
          let k = String.uppercase_ascii (String.sub entry 0 idx) in
          not (List.mem k keys)
    in
    let filtered = List.filter keep base in
    let added = List.map (fun (k, v) -> k ^ "=" ^ v) extra in
    Array.of_list (filtered @ added)

let run_cmd_bytes ?(extra_env = []) prog argv =
  try
    let env = merge_env extra_env in
    let ic, oc, ec = Unix.open_process_args_full prog argv env in
    set_binary_mode_in ic true;
    set_binary_mode_in ec true;
    close_out_noerr oc;
    let stdout = read_all_bytes ic in
    let stderr = read_all_channel ec in
    match Unix.close_process_full (ic, oc, ec) with
    | Unix.WEXITED code -> Ok (code, stdout, stderr)
    | Unix.WSIGNALED s -> Error (Printf.sprintf "%s killed by signal %d" prog s)
    | Unix.WSTOPPED s -> Error (Printf.sprintf "%s stopped by signal %d" prog s)
  with Unix.Unix_error (err, _, _) ->
    Error (Printf.sprintf "%s: %s" prog (Unix.error_message err))

let run_cmd ?(extra_env = []) prog argv =
  match run_cmd_bytes ~extra_env prog argv with
  | Ok (code, out_b, err) -> Ok (code, Bytes.to_string out_b, err)
  | Error e -> Error e
