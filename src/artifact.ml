open Types

type artifact_kind =
  | Elf of string
  | Pe of string
  | MachO of string
  | Archive_tar_gz
  | Archive_tar_xz
  | Archive_tar
  | Archive_zip
  | Other_binary
  | Text_file

type scan_outcome = {
  findings : finding list;
  bytes_scanned : int;
  binaries_scanned : int;
  archives_scanned : int;
}

let read_file_bytes path =
  let ic = open_in_bin path in
  Fun.protect
    ~finally:(fun () -> close_in_noerr ic)
    (fun () ->
      let len = in_channel_length ic in
      let buf = Bytes.create len in
      really_input ic buf 0 len;
      buf)

let u16_le b off =
  Char.code (Bytes.get b off) lor (Char.code (Bytes.get b (off + 1)) lsl 8)

let u32_le b off =
  Char.code (Bytes.get b off)
  lor (Char.code (Bytes.get b (off + 1)) lsl 8)
  lor (Char.code (Bytes.get b (off + 2)) lsl 16)
  lor (Char.code (Bytes.get b (off + 3)) lsl 24)

let has_magic b off magic =
  let mlen = String.length magic in
  if off < 0 || off + mlen > Bytes.length b then false
  else
    let rec loop i =
      if i = mlen then true
      else if Bytes.get b (off + i) <> magic.[i] then false
      else loop (i + 1)
    in
    loop 0

let detect_kind ~path (b : bytes) : artifact_kind =
  let lower = String.lowercase_ascii path in
  let len = Bytes.length b in
  if
    ends_with ~suffix:".tar.gz" lower
    || ends_with ~suffix:".tgz" lower
  then Archive_tar_gz
  else if
    ends_with ~suffix:".tar.xz" lower
    || ends_with ~suffix:".txz" lower
  then Archive_tar_xz
  else if ends_with ~suffix:".tar" lower then Archive_tar
  else if ends_with ~suffix:".zip" lower then Archive_zip
  else if len >= 5 && has_magic b 0 "\x7fELF" then
    let cls =
      match Char.code (Bytes.get b 4) with
      | 1 -> "ELF32"
      | 2 -> "ELF64"
      | _ -> "ELF"
    in
    Elf cls
  else if len >= 64 && has_magic b 0 "MZ" then
    let pe_off = u32_le b 0x3c in
    if pe_off >= 0 && pe_off + 26 <= len && has_magic b pe_off "PE\x00\x00" then
      let opt_magic = u16_le b (pe_off + 24) in
      let sub =
        if opt_magic = 0x020b then "PE32+"
        else if opt_magic = 0x010b then "PE32"
        else "PE"
      in
      Pe sub
    else if
      ends_with ~suffix:".exe" lower
      || ends_with ~suffix:".dll" lower
      || ends_with ~suffix:".sys" lower
    then Pe "PE"
    else Other_binary
  else if
    len >= 4
    && (has_magic b 0 "\xfe\xed\xfa\xce"
       || has_magic b 0 "\xce\xfa\xed\xfe"
       || has_magic b 0 "\xfe\xed\xfa\xcf"
       || has_magic b 0 "\xcf\xfa\xed\xfe"
       || has_magic b 0 "\xca\xfe\xba\xbe")
  then
    let sub =
      if has_magic b 0 "\xcf\xfa\xed\xfe" || has_magic b 0 "\xfe\xed\xfa\xcf"
      then "MachO64"
      else if has_magic b 0 "\xca\xfe\xba\xbe" then "MachO-Fat"
      else "MachO32"
    in
    MachO sub
  else if len >= 4 && has_magic b 0 "PK\x03\x04" then Archive_zip
  else if len >= 263 && has_magic b 257 "ustar" then Archive_tar
  else
    (* Heuristic text vs binary classification over leading sample *)
    let sample = min len 4096 in
    let rec check i bad =
      if i >= sample then
        if sample > 0 && bad * 5 > sample then Other_binary else Text_file
      else
        let c = Char.code (Bytes.get b i) in
        if c = 0 then Other_binary
        else
          let is_bad = c < 0x09 || (c > 0x0d && c < 0x20) || c = 0x7f in
          check (i + 1) (if is_bad then bad + 1 else bad)
    in
    check 0 0

let is_printable_ascii c =
  let code = Char.code c in
  code >= 0x20 && code <= 0x7e

let extract_ascii_strings ?(min_len = 6) (b : bytes) : (int * string) list =
  let len = Bytes.length b in
  let acc = ref [] in
  let i = ref 0 in
  while !i < len do
    if is_printable_ascii (Bytes.get b !i) then (
      let start = !i in
      while !i < len && is_printable_ascii (Bytes.get b !i) do
        incr i
      done;
      let run_len = !i - start in
      if run_len >= min_len then
        acc := (start, Bytes.sub_string b start run_len) :: !acc)
    else incr i
  done;
  List.rev !acc

let extract_utf16le_strings ?(min_len = 6) (b : bytes) : (int * string) list =
  let len = Bytes.length b in
  let acc = ref [] in
  let scan_phase phase =
    let i = ref phase in
    while !i + 1 < len do
      let lo = Bytes.get b !i in
      let hi = Bytes.get b (!i + 1) in
      if is_printable_ascii lo && hi = '\x00' then (
        let start = !i in
        let buf = Buffer.create 32 in
        while
          !i + 1 < len
          && is_printable_ascii (Bytes.get b !i)
          && Bytes.get b (!i + 1) = '\x00'
        do
          Buffer.add_char buf (Bytes.get b !i);
          i := !i + 2
        done;
        if Buffer.length buf >= min_len then
          acc := (start, Buffer.contents buf) :: !acc)
      else i := !i + 2
    done
  in
  scan_phase 0;
  scan_phase 1;
  List.rev !acc

let kind_label = function
  | Elf s -> s
  | Pe s -> s
  | MachO s -> s
  | Archive_tar_gz -> "tar.gz"
  | Archive_tar_xz -> "tar.xz"
  | Archive_tar -> "tar"
  | Archive_zip -> "zip"
  | Other_binary -> "BIN"
  | Text_file -> "TEXT"

let format_member_tag ~member_prefix ~fmt ~encoding ~offset =
  let tag = Printf.sprintf "%s(%s@0x%x)" fmt encoding offset in
  match member_prefix with
  | None -> tag
  | Some p -> Printf.sprintf "%s :: %s" p tag

let scan_binary_bytes ?(config = Config.default) ~policy ~ignores ~rel_path
    ~display_path ?member_prefix ~kind (b : bytes) : finding list =
  let fmt = kind_label kind in
  let ascii = extract_ascii_strings ~min_len:6 b in
  let utf16 = extract_utf16le_strings ~min_len:6 b in
  let acc = ref [] in
  List.iter
    (fun (off, s) ->
      let member =
        format_member_tag ~member_prefix ~fmt ~encoding:"ascii" ~offset:off
      in
      let fs =
        Rules.scan_binary_string ~config ~policy ~ignores ~rel_path
          ~display_path ~member s
      in
      acc := List.rev_append fs !acc)
    ascii;
  List.iter
    (fun (off, s) ->
      let member =
        format_member_tag ~member_prefix ~fmt ~encoding:"utf16le" ~offset:off
      in
      let fs =
        Rules.scan_binary_string ~config ~policy ~ignores ~rel_path
          ~display_path ~member s
      in
      acc := List.rev_append fs !acc)
    utf16;
  List.rev !acc

(* --- Safe Subprocess Helpers (No Shell) --- *)

let read_all_channel = Platform.read_all_channel
let run_cmd prog argv = Platform.run_cmd prog argv
let find_in_path = Platform.find_in_path
let make_temp_dir () = Platform.make_temp_dir ~prefix:"airlock_extract" ()
let rm_rf = Platform.rm_rf

let is_unsafe_member_path entry =
  let s = String.trim entry in
  if s = "" then false
  else if String.contains s '\x00' then true
  else
    let norm = Platform.to_posix_path s in
    starts_with ~prefix:"/" norm
    || (String.length norm >= 2 && norm.[1] = ':')
    || List.mem ".." (String.split_on_char '/' norm)

let parse_entry_lines out =
  Platform.split_lines out
  |> List.map String.trim
  |> List.filter (fun s -> s <> "")

let find_tar_candidates () =
  let from_path =
    match Platform.find_in_path "tar" with
    | Some p -> [ p ]
    | None -> []
  in
  let win_sys_tar =
    if Platform.is_windows then
      match Sys.getenv_opt "SystemRoot" with
      | Some sr when String.trim sr <> "" ->
          let p =
            Filename.concat
              (Filename.concat (String.trim sr) "System32")
              "tar.exe"
          in
          if Platform.is_existing_file p then [ p ] else []
      | _ -> []
    else []
  in
  Platform.dedup_strings (from_path @ win_sys_tar)

let find_python_candidates () =
  let py3 =
    match Platform.find_in_path "python3" with
    | Some p -> [ p ]
    | None -> []
  in
  let py =
    match Platform.find_in_path "python" with
    | Some p -> [ p ]
    | None -> []
  in
  Platform.dedup_strings (py3 @ py)

let find_powershell_candidates () =
  let ps =
    match Platform.find_in_path "powershell" with
    | Some p -> [ p ]
    | None -> []
  in
  let pwsh =
    match Platform.find_in_path "pwsh" with
    | Some p -> [ p ]
    | None -> []
  in
  Platform.dedup_strings (ps @ pwsh)

let try_providers providers ~none_msg =
  let rec loop last_err = function
    | [] -> (
        match last_err with
        | Some e -> Error e
        | None -> Error none_msg)
    | fn :: rest -> (
        match fn () with
        | Ok v -> Ok v
        | Error e -> loop (Some e) rest)
  in
  loop None providers

let list_tar_entries ~flag archive_path =
  let tars = find_tar_candidates () in
  let providers =
    List.map
      (fun tar () ->
        let argv =
          match flag with
          | Some f -> [| tar; "-t"; f; "-f"; archive_path |]
          | None -> [| tar; "-t"; "-f"; archive_path |]
        in
        match Platform.run_cmd tar argv with
        | Ok (0, out, _) -> Ok (parse_entry_lines out)
        | Ok (code, _, err) ->
            Error
              (Printf.sprintf "tar list failed (exit %d): %s" code
                 (String.trim err))
        | Error e -> Error e)
      tars
  in
  try_providers providers ~none_msg:"tar executable not found in PATH"

let extract_tar ~flag archive_path dest_dir =
  let tars = find_tar_candidates () in
  let providers =
    List.map
      (fun tar () ->
        let argv =
          match flag with
          | Some f -> [| tar; "-x"; f; "-f"; archive_path; "-C"; dest_dir |]
          | None -> [| tar; "-x"; "-f"; archive_path; "-C"; dest_dir |]
        in
        match Platform.run_cmd tar argv with
        | Ok (0, _, _) -> Ok ()
        | Ok (code, _, err) ->
            Error
              (Printf.sprintf "tar extract failed (exit %d): %s" code
                 (String.trim err))
        | Error e -> Error e)
      tars
  in
  try_providers providers ~none_msg:"tar executable not found in PATH"

let list_zip_entries archive_path =
  let unzip_providers =
    match Platform.find_in_path "unzip" with
    | None -> []
    | Some unzip ->
        [
          (fun () ->
            match Platform.run_cmd unzip [| unzip; "-Z1"; archive_path |] with
            | Ok (0, out, _) -> Ok (parse_entry_lines out)
            | Ok (c, _, err) ->
                Error
                  (Printf.sprintf "unzip -Z1 failed (%d): %s" c
                     (String.trim err))
            | Error e -> Error e);
        ]
  in
  let py_code =
    "import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); [print(n) for n in z.namelist()]; z.close()"
  in
  let py_providers =
    List.map
      (fun py () ->
        match Platform.run_cmd py [| py; "-c"; py_code; archive_path |] with
        | Ok (0, out, _) -> Ok (parse_entry_lines out)
        | Ok (c, _, err) ->
            Error
              (Printf.sprintf "python zip list failed (%d): %s" c
                 (String.trim err))
        | Error e -> Error e)
      (find_python_candidates ())
  in
  let bsdtar_providers =
    List.map
      (fun tar () ->
        match Platform.run_cmd tar [| tar; "-t"; "-f"; archive_path |] with
        | Ok (0, out, _) -> Ok (parse_entry_lines out)
        | Ok (c, _, err) ->
            Error
              (Printf.sprintf "tar zip list failed (%d): %s" c
                 (String.trim err))
        | Error e -> Error e)
      (find_tar_candidates ())
  in
  let ps_cmd =
    "Add-Type -AssemblyName System.IO.Compression.FileSystem; $z = [System.IO.Compression.ZipFile]::OpenRead($env:AIRLOCK_ARCHIVE_PATH); try { $z.Entries | ForEach-Object { $_.FullName } } finally { $z.Dispose() }"
  in
  let ps_providers =
    List.map
      (fun ps () ->
        match
          Platform.run_cmd
            ~extra_env:[ ("AIRLOCK_ARCHIVE_PATH", archive_path) ]
            ps
            [| ps; "-NoProfile"; "-NonInteractive"; "-Command"; ps_cmd |]
        with
        | Ok (0, out, _) -> Ok (parse_entry_lines out)
        | Ok (c, _, err) ->
            Error
              (Printf.sprintf "powershell zip list failed (%d): %s" c
                 (String.trim err))
        | Error e -> Error e)
      (find_powershell_candidates ())
  in
  try_providers
    (unzip_providers @ py_providers @ bsdtar_providers @ ps_providers)
    ~none_msg:"no zip listing tool found (tried unzip, python3/python, tar, powershell)"

let extract_zip archive_path dest_dir =
  let unzip_providers =
    match Platform.find_in_path "unzip" with
    | None -> []
    | Some unzip ->
        [
          (fun () ->
            match
              Platform.run_cmd unzip
                [| unzip; "-q"; "-o"; archive_path; "-d"; dest_dir |]
            with
            | Ok (0, _, _) -> Ok ()
            | Ok (c, _, err) ->
                Error
                  (Printf.sprintf "unzip failed (%d): %s" c (String.trim err))
            | Error e -> Error e);
        ]
  in
  let py_providers =
    List.map
      (fun py () ->
        match
          Platform.run_cmd py
            [| py; "-m"; "zipfile"; "-e"; archive_path; dest_dir |]
        with
        | Ok (0, _, _) -> Ok ()
        | Ok (c, _, err) ->
            Error
              (Printf.sprintf "python -m zipfile extract failed (%d): %s" c
                 (String.trim err))
        | Error e -> Error e)
      (find_python_candidates ())
  in
  let bsdtar_providers =
    List.map
      (fun tar () ->
        match
          Platform.run_cmd tar [| tar; "-x"; "-f"; archive_path; "-C"; dest_dir |]
        with
        | Ok (0, _, _) -> Ok ()
        | Ok (c, _, err) ->
            Error
              (Printf.sprintf "tar zip extract failed (%d): %s" c
                 (String.trim err))
        | Error e -> Error e)
      (find_tar_candidates ())
  in
  let ps_cmd =
    "Expand-Archive -LiteralPath $env:AIRLOCK_ARCHIVE_PATH -DestinationPath $env:AIRLOCK_DEST_DIR -Force"
  in
  let ps_providers =
    List.map
      (fun ps () ->
        match
          Platform.run_cmd
            ~extra_env:
              [
                ("AIRLOCK_ARCHIVE_PATH", archive_path);
                ("AIRLOCK_DEST_DIR", dest_dir);
              ]
            ps
            [| ps; "-NoProfile"; "-NonInteractive"; "-Command"; ps_cmd |]
        with
        | Ok (0, _, _) -> Ok ()
        | Ok (c, _, err) ->
            Error
              (Printf.sprintf "powershell Expand-Archive failed (%d): %s" c
                 (String.trim err))
        | Error e -> Error e)
      (find_powershell_candidates ())
  in
  try_providers
    (unzip_providers @ py_providers @ bsdtar_providers @ ps_providers)
    ~none_msg:
      "no zip extraction tool found (tried unzip, python3/python, tar, powershell)"

let walk_dir_files root =
  let acc = ref [] in
  let rec go dir rel_prefix =
    let entries =
      try Sys.readdir dir with Sys_error _ -> [||]
    in
    Array.sort String.compare entries;
    Array.iter
      (fun name ->
        let full = Filename.concat dir name in
        let norm_name = Platform.to_posix_path name in
        let rel =
          if rel_prefix = "" then norm_name else rel_prefix ^ "/" ^ norm_name
        in
        try
          let st = Unix.lstat full in
          match st.Unix.st_kind with
          | Unix.S_DIR -> go full rel
          | Unix.S_REG -> acc := (full, rel) :: !acc
          | _ -> ()
        with Unix.Unix_error _ -> ())
      entries
  in
  go root "";
  List.rev !acc

let rec scan_file_internal ~config ~depth ~policy ~ignores ~rel_path
    ~display_path ?member_prefix file_path : scan_outcome =
  let b =
    try read_file_bytes file_path with Sys_error _ -> Bytes.empty
  in
  let size = Bytes.length b in
  let kind = detect_kind ~path:file_path b in
  match kind with
  | Text_file ->
      let content = Bytes.to_string b in
      let findings =
        Rules.scan_text ~config ~policy ~ignores ~rel_path ~display_path
          ?member:member_prefix content
      in
      {
        findings;
        bytes_scanned = size;
        binaries_scanned = 0;
        archives_scanned = 0;
      }
  | Elf _ | Pe _ | MachO _ | Other_binary ->
      let findings =
        scan_binary_bytes ~config ~policy ~ignores ~rel_path ~display_path
          ?member_prefix ~kind b
      in
      {
        findings;
        bytes_scanned = size;
        binaries_scanned = 1;
        archives_scanned = 0;
      }
  | Archive_tar_gz | Archive_tar_xz | Archive_tar | Archive_zip ->
      if depth >= 3 then
        {
          findings = [];
          bytes_scanned = size;
          binaries_scanned = 0;
          archives_scanned = 1;
        }
      else
        scan_archive ~config ~depth ~policy ~ignores ~rel_path ~display_path
          ?member_prefix ~kind ~archive_size:size file_path

and scan_archive ~config ~depth ~policy ~ignores ~rel_path ~display_path
    ?member_prefix ~kind ~archive_size archive_path : scan_outcome =
  let entries_res, extract_fn =
    match kind with
    | Archive_tar_gz ->
        ( list_tar_entries ~flag:(Some "-z") archive_path,
          extract_tar ~flag:(Some "-z") archive_path )
    | Archive_tar_xz ->
        ( list_tar_entries ~flag:(Some "-J") archive_path,
          extract_tar ~flag:(Some "-J") archive_path )
    | Archive_tar ->
        ( list_tar_entries ~flag:None archive_path,
          extract_tar ~flag:None archive_path )
    | Archive_zip ->
        (list_zip_entries archive_path, extract_zip archive_path)
    | _ -> (Error "not an archive", fun _ -> Error "not an archive")
  in
  match entries_res with
  | Error msg ->
      let f =
        {
          rule_id = "ART-001";
          severity = Sev_warning;
          category = BinaryLeak;
          message = Printf.sprintf "Unable to inspect archive: %s" msg;
          location =
            {
              file = display_path;
              line = None;
              column = None;
              member = member_prefix;
            };
          snippet = None;
        }
      in
      {
        findings = [ f ];
        bytes_scanned = archive_size;
        binaries_scanned = 0;
        archives_scanned = 1;
      }
  | Ok entries ->
      let unsafe = List.filter is_unsafe_member_path entries in
      if unsafe <> [] then
        let findings =
          List.map
            (fun u ->
              {
                rule_id = "ART-001";
                severity = Sev_error;
                category = BinaryLeak;
                message =
                  "Archive member contains path traversal or absolute path";
                location =
                  {
                    file = display_path;
                    line = None;
                    column = None;
                    member = Some u;
                  };
                snippet = Some u;
              })
            unsafe
        in
        {
          findings;
          bytes_scanned = archive_size;
          binaries_scanned = 0;
          archives_scanned = 1;
        }
      else
        let tmp = make_temp_dir () in
        Fun.protect
          ~finally:(fun () -> rm_rf tmp)
          (fun () ->
            match extract_fn tmp with
            | Error msg ->
                let f =
                  {
                    rule_id = "ART-001";
                    severity = Sev_warning;
                    category = BinaryLeak;
                    message =
                      Printf.sprintf "Unable to extract archive: %s" msg;
                    location =
                      {
                        file = display_path;
                        line = None;
                        column = None;
                        member = member_prefix;
                      };
                    snippet = None;
                  }
                in
                {
                  findings = [ f ];
                  bytes_scanned = archive_size;
                  binaries_scanned = 0;
                  archives_scanned = 1;
                }
            | Ok () ->
                let members = walk_dir_files tmp in
                let acc_f = ref [] in
                let acc_bytes = ref archive_size in
                let acc_bins = ref 0 in
                let acc_arcs = ref 1 in
                List.iter
                  (fun (full_m, rel_m) ->
                    let nested_member =
                      match member_prefix with
                      | None -> rel_m
                      | Some p -> p ^ " :: " ^ rel_m
                    in
                    let path_fs =
                      Rules.check_path ~config ~policy ~rel_path:rel_m
                        ~display_path ~member:nested_member ()
                    in
                    acc_f := List.rev_append path_fs !acc_f;
                    let sub =
                      scan_file_internal ~config ~depth:(depth + 1) ~policy
                        ~ignores ~rel_path:(rel_path ^ "/" ^ rel_m)
                        ~display_path ~member_prefix:nested_member full_m
                    in
                    acc_f := List.rev_append sub.findings !acc_f;
                    acc_bytes := !acc_bytes + sub.bytes_scanned;
                    acc_bins := !acc_bins + sub.binaries_scanned;
                    acc_arcs := !acc_arcs + sub.archives_scanned)
                  members;
                {
                  findings = List.rev !acc_f;
                  bytes_scanned = !acc_bytes;
                  binaries_scanned = !acc_bins;
                  archives_scanned = !acc_arcs;
                })

let scan_file ?(config = Config.default) ~policy ~ignores ~rel_path
    ~display_path file_path =
  scan_file_internal ~config ~depth:0 ~policy ~ignores ~rel_path ~display_path
    file_path

let scan_bytes ?(config = Config.default) ~policy ~ignores ~rel_path
    ~display_path (b : bytes) =
  let kind = detect_kind ~path:display_path b in
  match kind with
  | Text_file ->
      let findings =
        Rules.scan_text ~config ~policy ~ignores ~rel_path ~display_path
          (Bytes.to_string b)
      in
      {
        findings;
        bytes_scanned = Bytes.length b;
        binaries_scanned = 0;
        archives_scanned = 0;
      }
  | Elf _ | Pe _ | MachO _ | Other_binary ->
      let findings =
        scan_binary_bytes ~config ~policy ~ignores ~rel_path ~display_path ~kind
          b
      in
      {
        findings;
        bytes_scanned = Bytes.length b;
        binaries_scanned = 1;
        archives_scanned = 0;
      }
  | Archive_tar_gz | Archive_tar_xz | Archive_tar | Archive_zip ->
      (* Write to a temp file and inspect safely *)
      let tmp = make_temp_dir () in
      Fun.protect
        ~finally:(fun () -> rm_rf tmp)
        (fun () ->
          let tmp_arc =
            Filename.concat tmp (Platform.posix_basename display_path)
          in
          let oc = open_out_bin tmp_arc in
          Fun.protect
            ~finally:(fun () -> close_out_noerr oc)
            (fun () -> output_bytes oc b);
          scan_file_internal ~config ~depth:0 ~policy ~ignores ~rel_path
            ~display_path tmp_arc)
