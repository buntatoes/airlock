open Types

type ignore_entry = {
  rule_filter : string option;
  pattern : string;
}

type ignore_set = ignore_entry list

let empty_ignore : ignore_set = []

let default_domains () =
  let n = Domain.recommended_domain_count () in
  let clamped = if n < 1 then 1 else if n > 8 then 8 else n in
  clamped

let policy_description = function
  | Global ->
      "Global PII, secrets, local paths, network, agent artifacts, AI markers, \
       and proprietary SDK checks"
  | Permissive ->
      "Global checks plus strict OSI-permissive corporate licensing enforcement"
  | Cleanroom ->
      "Global checks plus clean-room zero-proprietary-SDK and zero-legacy-compat \
       header enforcement"

let is_skipped_dir_name name =
  match name with
  | ".git" | ".hg" | ".svn" -> true
  | _ -> false

let normalize_rel_path path = Platform.normalize_rel_path path

(* Glob matcher supporting '*', '?', and '**'. *)
let glob_match pattern text =
  let plen = String.length pattern in
  let tlen = String.length text in
  let memo = Hashtbl.create 64 in
  let rec go pi ti =
    match Hashtbl.find_opt memo (pi, ti) with
    | Some v -> v
    | None ->
        let res =
          if pi = plen && ti = tlen then true
          else if pi = plen then false
          else if pi + 1 < plen && pattern.[pi] = '*' && pattern.[pi + 1] = '*'
          then
            let next_pi =
              if pi + 2 < plen && pattern.[pi + 2] = '/' then pi + 3
              else pi + 2
            in
            go next_pi ti || (ti < tlen && go pi (ti + 1))
          else if pattern.[pi] = '*' then
            go (pi + 1) ti
            || (ti < tlen && text.[ti] <> '/' && go pi (ti + 1))
          else if ti < tlen && pattern.[pi] = '?' && text.[ti] <> '/' then
            go (pi + 1) (ti + 1)
          else if ti < tlen && pattern.[pi] = text.[ti] then
            go (pi + 1) (ti + 1)
          else false
        in
        Hashtbl.add memo (pi, ti) res;
        res
  in
  go 0 0

let match_ignore_pattern pat rel_path =
  let norm_path = normalize_rel_path rel_path in
  let pat = normalize_rel_path pat in
  if pat = "" then false
  else
    let base = Platform.posix_basename norm_path in
    let pat_has_slash = String.contains pat '/' in
    if not pat_has_slash then
      glob_match pat base
      || glob_match pat norm_path
      || glob_match ("**/" ^ pat) norm_path
      || glob_match (pat ^ "/**") norm_path
      || glob_match ("**/" ^ pat ^ "/**") norm_path
    else
      glob_match pat norm_path
      || glob_match (pat ^ "/**") norm_path

let looks_like_rule_id s =
  let len = String.length s in
  if len < 4 || len > 24 then false
  else
    let has_dash = ref false in
    let ok = ref true in
    for i = 0 to len - 1 do
      let c = s.[i] in
      if c = '-' then has_dash := true
      else if not ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) then
        ok := false
    done;
    !ok && !has_dash

let parse_ignore_lines lines =
  List.filter_map
    (fun raw_line ->
      let line =
        String.trim (Platform.strip_cr (Platform.strip_utf8_bom raw_line))
      in
      if line = "" || line.[0] = '#' then None
      else
        match String.index_opt line ':' with
        | Some idx ->
            let left = String.trim (String.sub line 0 idx) in
            let right =
              String.trim
                (String.sub line (idx + 1) (String.length line - idx - 1))
            in
            if looks_like_rule_id left && right <> "" then
              Some { rule_filter = Some left; pattern = right }
            else Some { rule_filter = None; pattern = line }
        | None -> Some { rule_filter = None; pattern = line })
    lines

let load_ignore_file path : ignore_set =
  if not (Sys.file_exists path) then empty_ignore
  else
    try
      let ic = open_in_bin path in
      Fun.protect
        ~finally:(fun () -> close_in_noerr ic)
        (fun () ->
          let content = Platform.read_all_channel ic in
          parse_ignore_lines (Platform.split_lines (Platform.strip_utf8_bom content)))
    with Sys_error _ -> empty_ignore

let load_ignore_for_root root =
  let p = Filename.concat root ".airlockignore" in
  load_ignore_file p

let is_path_ignored (ignores : ignore_set) rel_path =
  List.exists
    (fun entry ->
      match entry.rule_filter with
      | None -> match_ignore_pattern entry.pattern rel_path
      | Some _ -> false)
    ignores

let is_rule_ignored (ignores : ignore_set) ~rule_id rel_path =
  List.exists
    (fun entry ->
      match entry.rule_filter with
      | None -> match_ignore_pattern entry.pattern rel_path
      | Some r ->
          String.equal r rule_id && match_ignore_pattern entry.pattern rel_path)
    ignores

let has_inline_ignore ~rule_id ~line =
  let marker = "airlock:ignore" in
  match index_sub ~needle:marker line with
  | None -> false
  | Some idx ->
      let after = idx + String.length marker in
      let len = String.length line in
      if after < len && line.[after] = '[' then
        match String.index_from_opt line (after + 1) ']' with
        | None -> false
        | Some close_idx ->
            let inside = String.sub line (after + 1) (close_idx - after - 1) in
            let rules =
              String.split_on_char ',' inside
              |> List.map String.trim
              |> List.filter (fun s -> s <> "")
            in
            List.exists (fun r -> r = "*" || String.equal r rule_id) rules
      else true

let is_rule_enabled_for_policy ?(config = Config.default) policy rule_id =
  if Config.is_rule_explicitly_disabled config rule_id then false
  else if Config.is_rule_explicitly_enabled config rule_id then true
  else if starts_with ~prefix:"LIC-PERM-" rule_id || rule_id = "LIC-004" then
    policy = Permissive
  else if starts_with ~prefix:"CLEAN-" rule_id then policy = Cleanroom
  else true

let merge_config_ignores (ignores : ignore_set) (config : Config.t) : ignore_set
    =
  if config.ignore_paths = [] then ignores
  else ignores @ parse_ignore_lines config.ignore_paths
