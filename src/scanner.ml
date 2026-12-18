open Types

type work_item = {
  full_path : string;
  rel_path : string;
  display_path : string;
  ignores : Policy.ignore_set;
}

type worker_acc = {
  w_findings : finding list;
  w_files : int;
  w_bytes : int;
  w_binaries : int;
  w_archives : int;
}

let collect_target ~config ~policy ~items_acc ~dir_findings_acc target =
  let st = Unix.lstat target in
  match st.Unix.st_kind with
  | Unix.S_REG ->
      let parent = Filename.dirname target in
      let ignores =
        Policy.merge_config_ignores (Policy.load_ignore_for_root parent) config
      in
      let rel = Platform.normalize_rel_path (Platform.posix_basename target) in
      if not (Policy.is_path_ignored ignores rel) then
        items_acc :=
          { full_path = target; rel_path = rel; display_path = target; ignores }
          :: !items_acc
  | Unix.S_DIR ->
      let ignores =
        Policy.merge_config_ignores (Policy.load_ignore_for_root target) config
      in
      let rec walk dir rel_prefix =
        let entries =
          try Sys.readdir dir with Sys_error _ -> [||]
        in
        Array.sort String.compare entries;
        Array.iter
          (fun name ->
            if not (Policy.is_skipped_dir_name name) then (
              let full = Filename.concat dir name in
              let rel =
                Platform.normalize_rel_path
                  (if rel_prefix = "" then name else rel_prefix ^ "/" ^ name)
              in
              if not (Policy.is_path_ignored ignores rel) then
                try
                  let est = Unix.lstat full in
                  match est.Unix.st_kind with
                  | Unix.S_DIR ->
                      let dfs =
                        Rules.check_path ~config ~policy ~rel_path:rel
                          ~display_path:full ()
                        |> List.filter (fun f ->
                               not
                                 (Policy.is_rule_ignored ignores
                                    ~rule_id:f.rule_id rel))
                      in
                      if dfs <> [] then
                        dir_findings_acc :=
                          List.rev_append dfs !dir_findings_acc;
                      walk full rel
                  | Unix.S_REG ->
                      items_acc :=
                        {
                          full_path = full;
                          rel_path = rel;
                          display_path = full;
                          ignores;
                        }
                        :: !items_acc
                  | _ -> ()
                with Unix.Unix_error _ -> ()))
          entries
      in
      walk target ""
  | _ -> ()

let process_item ~config ~policy item =
  let path_fs =
    Rules.check_path ~config ~policy ~rel_path:item.rel_path
      ~display_path:item.display_path ()
    |> List.filter (fun f ->
           not
             (Policy.is_rule_ignored item.ignores ~rule_id:f.rule_id
                item.rel_path))
  in
  let out =
    Artifact.scan_file ~config ~policy ~ignores:item.ignores
      ~rel_path:item.rel_path ~display_path:item.display_path item.full_path
  in
  (path_fs @ out.findings, out.bytes_scanned, out.binaries_scanned, out.archives_scanned)

let run_parallel ~config ~policy ~jobs (items : work_item array) initial_findings =
  let t0 = Unix.gettimeofday () in
  let total = Array.length items in
  let requested = if jobs < 1 then 1 else jobs in
  let domains_used = if total <= 1 then 1 else min requested total in
  let next_idx = Atomic.make 0 in
  let worker () =
    let f_acc = ref [] in
    let files = ref 0 in
    let bytes = ref 0 in
    let bins = ref 0 in
    let arcs = ref 0 in
    let rec loop () =
      let idx = Atomic.fetch_and_add next_idx 1 in
      if idx < total then (
        let fs, b, bin_c, arc_c = process_item ~config ~policy items.(idx) in
        f_acc := List.rev_append fs !f_acc;
        incr files;
        bytes := !bytes + b;
        bins := !bins + bin_c;
        arcs := !arcs + arc_c;
        loop ())
    in
    loop ();
    {
      w_findings = List.rev !f_acc;
      w_files = !files;
      w_bytes = !bytes;
      w_binaries = !bins;
      w_archives = !arcs;
    }
  in
  let all_accs =
    if domains_used <= 1 then [ worker () ]
    else
      let spawned =
        List.init (domains_used - 1) (fun _ -> Domain.spawn worker)
      in
      let main_acc = worker () in
      let joined = List.map Domain.join spawned in
      main_acc :: joined
  in
  let merged_findings = ref initial_findings in
  let total_files = ref 0 in
  let total_bytes = ref 0 in
  let total_bins = ref 0 in
  let total_arcs = ref 0 in
  List.iter
    (fun a ->
      merged_findings := List.rev_append a.w_findings !merged_findings;
      total_files := !total_files + a.w_files;
      total_bytes := !total_bytes + a.w_bytes;
      total_bins := !total_bins + a.w_binaries;
      total_arcs := !total_arcs + a.w_archives)
    all_accs;
  let elapsed_ms = (Unix.gettimeofday () -. t0) *. 1000.0 in
  {
    policy;
    findings = dedup_and_sort_findings !merged_findings;
    stats =
      {
        files_scanned = !total_files;
        bytes_scanned = !total_bytes;
        binaries_scanned = !total_bins;
        archives_scanned = !total_arcs;
        domains_used;
        elapsed_ms;
      };
  }

let scan_paths ?(config = Config.default) ~policy ~jobs paths :
    (scan_result, string) result =
  let missing = List.filter (fun p -> not (Sys.file_exists p)) paths in
  if missing <> [] then
    Error
      (Printf.sprintf "Path not found: %s" (String.concat ", " missing))
  else
    let items_acc = ref [] in
    let dir_findings_acc = ref [] in
    List.iter (collect_target ~config ~policy ~items_acc ~dir_findings_acc) paths;
    let items = Array.of_list (List.rev !items_acc) in
    Ok (run_parallel ~config ~policy ~jobs items (List.rev !dir_findings_acc))

let scan_artifacts ?(config = Config.default) ~policy ~jobs paths :
    (scan_result, string) result =
  let missing = List.filter (fun p -> not (Sys.file_exists p)) paths in
  if missing <> [] then
    Error
      (Printf.sprintf "Artifact not found: %s" (String.concat ", " missing))
  else
    let ignores = Policy.merge_config_ignores Policy.empty_ignore config in
    let items_acc = ref [] in
    let dir_findings_acc = ref [] in
    List.iter
      (fun p ->
        if Sys.is_directory p then
          collect_target ~config ~policy ~items_acc ~dir_findings_acc p
        else
          let rel = Platform.normalize_rel_path (Platform.posix_basename p) in
          if not (Policy.is_path_ignored ignores rel) then
            items_acc :=
              { full_path = p; rel_path = rel; display_path = p; ignores }
              :: !items_acc)
      paths;
    let items = Array.of_list (List.rev !items_acc) in
    Ok (run_parallel ~config ~policy ~jobs items (List.rev !dir_findings_acc))
