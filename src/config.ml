open Types

type t = {
  policy : policy option;
  strict : bool option;
  disable_rules : string list;
  enable_rules : string list;
  ignore_paths : string list;
  allow_email_domains : string list;
  allow_git_email_domains : string list;
  forbidden_terms : string list;
  forbidden_files : string list;
  sdk_files : string list;
  sdk_markers : string list;
  cleanroom_headers : string list;
  cleanroom_markers : string list;
  extra_manifest_files : string list;
  profiles : (string * t) list;
}

let default : t =
  {
    policy = None;
    strict = None;
    disable_rules = [];
    enable_rules = [];
    ignore_paths = [];
    allow_email_domains = [];
    allow_git_email_domains = [];
    forbidden_terms = [];
    forbidden_files = [];
    sdk_files = [];
    sdk_markers = [];
    cleanroom_headers = [];
    cleanroom_markers = [];
    extra_manifest_files = [];
    profiles = [];
  }

let dedup_list xs =
  let rec go seen acc = function
    | [] -> List.rev acc
    | x :: rest ->
        if List.mem x seen then go seen acc rest
        else go (x :: seen) (x :: acc) rest
  in
  go [] [] xs

let rec merge (base : t) (overlay : t) : t =
  let merge_profiles bp op =
    let tbl = ref [] in
    List.iter (fun (k, v) -> tbl := (k, v) :: !tbl) bp;
    List.iter
      (fun (k, v) ->
        match List.assoc_opt k !tbl with
        | None -> tbl := (k, v) :: !tbl
        | Some old ->
            tbl := (k, merge old v) :: List.remove_assoc k !tbl)
      op;
    List.rev !tbl
  in
  {
    policy =
      (match overlay.policy with
      | Some _ as p -> p
      | None -> base.policy);
    strict =
      (match overlay.strict with
      | Some _ as s -> s
      | None -> base.strict);
    disable_rules = dedup_list (base.disable_rules @ overlay.disable_rules);
    enable_rules = dedup_list (base.enable_rules @ overlay.enable_rules);
    ignore_paths = dedup_list (base.ignore_paths @ overlay.ignore_paths);
    allow_email_domains =
      dedup_list (base.allow_email_domains @ overlay.allow_email_domains);
    allow_git_email_domains =
      dedup_list
        (base.allow_git_email_domains @ overlay.allow_git_email_domains);
    forbidden_terms =
      dedup_list (base.forbidden_terms @ overlay.forbidden_terms);
    forbidden_files =
      dedup_list (base.forbidden_files @ overlay.forbidden_files);
    sdk_files = dedup_list (base.sdk_files @ overlay.sdk_files);
    sdk_markers = dedup_list (base.sdk_markers @ overlay.sdk_markers);
    cleanroom_headers =
      dedup_list (base.cleanroom_headers @ overlay.cleanroom_headers);
    cleanroom_markers =
      dedup_list (base.cleanroom_markers @ overlay.cleanroom_markers);
    extra_manifest_files =
      dedup_list (base.extra_manifest_files @ overlay.extra_manifest_files);
    profiles = merge_profiles base.profiles overlay.profiles;
  }

let find_profile cfg name =
  let key = String.lowercase_ascii (String.trim name) in
  List.assoc_opt key cfg.profiles

let normalize_rule_id s = String.uppercase_ascii (String.trim s)
let normalize_domain s = String.lowercase_ascii (String.trim s)

let is_rule_explicitly_disabled cfg rule_id =
  let rid = normalize_rule_id rule_id in
  List.exists (fun r -> String.equal (normalize_rule_id r) rid) cfg.disable_rules

let is_rule_explicitly_enabled cfg rule_id =
  let rid = normalize_rule_id rule_id in
  List.exists (fun r -> String.equal (normalize_rule_id r) rid) cfg.enable_rules

let is_domain_in list domain =
  let d = normalize_domain domain in
  List.exists
    (fun raw ->
      let entry = normalize_domain raw in
      entry <> ""
      && (String.equal d entry || ends_with ~suffix:("." ^ entry) d))
    list

let is_email_domain_allowed cfg domain =
  is_domain_in cfg.allow_email_domains domain

let is_git_email_domain_allowed cfg domain =
  is_domain_in cfg.allow_git_email_domains domain
  || is_domain_in cfg.allow_email_domains domain

let is_extra_manifest cfg base_lower =
  List.exists
    (fun raw ->
      let m = String.lowercase_ascii (String.trim raw) in
      m <> "" && String.equal base_lower m)
    cfg.extra_manifest_files

(* --- Minimal Zero-Dependency TOML Subset Parser --- *)

let is_ws c = c = ' ' || c = '\t' || c = '\r' || c = '\n'

let skip_ws_and_comments s len pos =
  let i = ref pos in
  let cont = ref true in
  while !cont && !i < len do
    let c = s.[!i] in
    if is_ws c then incr i
    else if c = '#' then (
      while !i < len && s.[!i] <> '\n' do
        incr i
      done)
    else cont := false
  done;
  !i

let skip_inline_ws s len pos =
  let i = ref pos in
  while !i < len && (s.[!i] = ' ' || s.[!i] = '\t') do
    incr i
  done;
  !i

let parse_basic_string s len pos =
  let buf = Buffer.create 32 in
  let i = ref (pos + 1) in
  let closed = ref false in
  let err = ref None in
  while !i < len && (not !closed) && !err = None do
    let c = s.[!i] in
    if c = '"' then (
      closed := true;
      incr i)
    else if c = '\\' then (
      if !i + 1 >= len then err := Some "Unterminated escape sequence in string"
      else (
        let esc = s.[!i + 1] in
        (match esc with
        | '"' -> Buffer.add_char buf '"'
        | '\\' -> Buffer.add_char buf '\\'
        | 'n' -> Buffer.add_char buf '\n'
        | 'r' -> Buffer.add_char buf '\r'
        | 't' -> Buffer.add_char buf '\t'
        | _ -> err := Some (Printf.sprintf "Unsupported string escape '\\%c'" esc));
        i := !i + 2))
    else if c = '\n' then err := Some "Unterminated string literal"
    else (
      Buffer.add_char buf c;
      incr i)
  done;
  match !err with
  | Some e -> Error e
  | None ->
      if !closed then Ok (Buffer.contents buf, !i)
      else Error "Unterminated string literal"

let parse_literal_string s len pos =
  let i = ref (pos + 1) in
  while !i < len && s.[!i] <> '\'' && s.[!i] <> '\n' do
    incr i
  done;
  if !i < len && s.[!i] = '\'' then
    Ok (String.sub s (pos + 1) (!i - pos - 1), !i + 1)
  else Error "Unterminated single-quoted string literal"

let parse_string s len pos =
  if pos >= len then Error "Expected string literal"
  else if s.[pos] = '"' then parse_basic_string s len pos
  else if s.[pos] = '\'' then parse_literal_string s len pos
  else Error "Expected quoted string literal"

let parse_string_array s len pos =
  let i = ref (skip_ws_and_comments s len (pos + 1)) in
  let acc = ref [] in
  let done_arr = ref false in
  let err = ref None in
  while !i < len && (not !done_arr) && !err = None do
    if s.[!i] = ']' then (
      done_arr := true;
      incr i)
    else
      match parse_string s len !i with
      | Error e -> err := Some e
      | Ok (item, next_i) -> (
          acc := item :: !acc;
          let j = skip_ws_and_comments s len next_i in
          if j >= len then err := Some "Unterminated array literal"
          else if s.[j] = ',' then i := skip_ws_and_comments s len (j + 1)
          else if s.[j] = ']' then (
            done_arr := true;
            i := j + 1)
          else err := Some "Expected ',' or ']' in array literal")
  done;
  match !err with
  | Some e -> Error e
  | None ->
      if !done_arr then Ok (List.rev !acc, !i)
      else Error "Unterminated array literal"

let parse_bool s len pos =
  if pos + 4 <= len && String.sub s pos 4 = "true" then Ok (true, pos + 4)
  else if pos + 5 <= len && String.sub s pos 5 = "false" then Ok (false, pos + 5)
  else Error "Expected boolean 'true' or 'false'"

let is_key_char c =
  (c >= 'a' && c <= 'z')
  || (c >= 'A' && c <= 'Z')
  || (c >= '0' && c <= '9')
  || c = '_' || c = '-'

let check_eol s len pos =
  let i = skip_inline_ws s len pos in
  if i >= len || s.[i] = '\n' then Ok (min len (i + 1))
  else if s.[i] = '#' then (
    let j = ref i in
    while !j < len && s.[!j] <> '\n' do
      incr j
    done;
    Ok (min len (!j + 1)))
  else Error (Printf.sprintf "Unexpected trailing character '%c'" s.[i])

let apply_string_list_key cfg key values =
  let cleaned =
    List.filter_map
      (fun v ->
        let t = String.trim v in
        if t = "" then None else Some t)
      values
  in
  match key with
  | "disable_rules" -> Ok { cfg with disable_rules = dedup_list (cfg.disable_rules @ cleaned) }
  | "enable_rules" -> Ok { cfg with enable_rules = dedup_list (cfg.enable_rules @ cleaned) }
  | "ignore_paths" -> Ok { cfg with ignore_paths = dedup_list (cfg.ignore_paths @ cleaned) }
  | "allow_email_domains" ->
      Ok { cfg with allow_email_domains = dedup_list (cfg.allow_email_domains @ cleaned) }
  | "allow_git_email_domains" ->
      Ok
        {
          cfg with
          allow_git_email_domains =
            dedup_list (cfg.allow_git_email_domains @ cleaned);
        }
  | "forbidden_terms" ->
      Ok { cfg with forbidden_terms = dedup_list (cfg.forbidden_terms @ cleaned) }
  | "forbidden_files" ->
      Ok { cfg with forbidden_files = dedup_list (cfg.forbidden_files @ cleaned) }
  | "sdk_files" ->
      Ok { cfg with sdk_files = dedup_list (cfg.sdk_files @ cleaned) }
  | "sdk_markers" ->
      Ok { cfg with sdk_markers = dedup_list (cfg.sdk_markers @ cleaned) }
  | "cleanroom_headers" ->
      Ok { cfg with cleanroom_headers = dedup_list (cfg.cleanroom_headers @ cleaned) }
  | "cleanroom_markers" ->
      Ok { cfg with cleanroom_markers = dedup_list (cfg.cleanroom_markers @ cleaned) }
  | "extra_manifest_files" ->
      Ok
        {
          cfg with
          extra_manifest_files = dedup_list (cfg.extra_manifest_files @ cleaned);
        }
  | _ -> Error (Printf.sprintf "Unknown config array key '%s'" key)

let parse_toml content : (t, string) result =
  let s = Platform.normalize_newlines (Platform.strip_utf8_bom content) in
  let len = String.length s in
  let get_target (cfg : t) active_profile =
    match active_profile with
    | None -> cfg
    | Some pname ->
        Option.value (List.assoc_opt pname cfg.profiles) ~default:default
  in
  let set_target (cfg : t) active_profile updated =
    match active_profile with
    | None -> updated
    | Some pname ->
        let rest = List.remove_assoc pname cfg.profiles in
        { cfg with profiles = rest @ [ (pname, updated) ] }
  in
  let is_profile_name s =
    s <> ""
    && String.for_all
         (fun c ->
           (c >= 'a' && c <= 'z')
           || (c >= '0' && c <= '9')
           || c = '_' || c = '-')
         s
  in
  let rec loop (cfg : t) active_profile pos =
    let i = skip_ws_and_comments s len pos in
    if i >= len then Ok cfg
    else if s.[i] = '[' then (
      let j = ref (i + 1) in
      while !j < len && s.[!j] <> ']' && s.[!j] <> '\n' do
        incr j
      done;
      if !j >= len || s.[!j] <> ']' then Error "Unterminated section header"
      else
        let sec = String.lowercase_ascii (String.trim (String.sub s (i + 1) (!j - i - 1))) in
        let next_profile_res =
          match sec with
          | "airlock" | "rules" | "custom" | "cleanroom" | "allow" | "ignore"
          | "license" | "git" | "sdk" ->
              Ok None
          | _ when starts_with ~prefix:"profiles." sec ->
              let pname =
                String.trim (String.sub sec 9 (String.length sec - 9))
              in
              if not (is_profile_name pname) then
                Error (Printf.sprintf "Invalid profile name '[%s]'" sec)
              else if policy_of_string pname <> None then
                Error
                  (Printf.sprintf
                     "Profile name '%s' conflicts with built-in policy" pname)
              else Ok (Some pname)
          | _ -> Error (Printf.sprintf "Unknown config section '[%s]'" sec)
        in
        match next_profile_res with
        | Error e -> Error e
        | Ok np -> (
            match check_eol s len (!j + 1) with
            | Error e -> Error e
            | Ok next_pos -> loop cfg np next_pos))
    else
      let kstart = i in
      let j = ref i in
      while !j < len && is_key_char s.[!j] do
        incr j
      done;
      if !j = kstart then
        Error (Printf.sprintf "Unexpected character '%c' in config" s.[i])
      else
        let key = String.lowercase_ascii (String.sub s kstart (!j - kstart)) in
        let eq = skip_inline_ws s len !j in
        if eq >= len || s.[eq] <> '=' then
          Error (Printf.sprintf "Expected '=' after key '%s'" key)
        else
          let vpos = skip_inline_ws s len (eq + 1) in
          if vpos >= len then
            Error (Printf.sprintf "Missing value for key '%s'" key)
          else
            let cur = get_target cfg active_profile in
            match key with
            | "policy" -> (
                match parse_string s len vpos with
                | Error e -> Error e
                | Ok (pval, after) -> (
                    match policy_of_string pval with
                    | None ->
                        Error
                          (Printf.sprintf
                             "Invalid policy '%s' (expected global, permissive, \
                              or cleanroom)"
                             pval)
                    | Some p -> (
                        match check_eol s len after with
                        | Error e -> Error e
                        | Ok next_pos ->
                            let cfg' =
                              set_target cfg active_profile
                                { cur with policy = Some p }
                            in
                            loop cfg' active_profile next_pos)))
            | "strict" -> (
                match parse_bool s len vpos with
                | Error e -> Error e
                | Ok (b, after) -> (
                    match check_eol s len after with
                    | Error e -> Error e
                    | Ok next_pos ->
                        let cfg' =
                          set_target cfg active_profile
                            { cur with strict = Some b }
                        in
                        loop cfg' active_profile next_pos))
            | _ -> (
                if s.[vpos] <> '[' then
                  Error (Printf.sprintf "Unknown or non-array config key '%s'" key)
                else
                  match parse_string_array s len vpos with
                  | Error e -> Error e
                  | Ok (vals, after) -> (
                      match apply_string_list_key cur key vals with
                      | Error e -> Error e
                      | Ok cur' -> (
                          match check_eol s len after with
                          | Error e -> Error e
                          | Ok next_pos ->
                              let cfg' = set_target cfg active_profile cur' in
                              loop cfg' active_profile next_pos)))
  in
  loop default None 0

let load_file path : (t, string) result =
  if not (Sys.file_exists path) then
    Error (Printf.sprintf "Config file not found: %s" path)
  else
    try
      let ic = open_in_bin path in
      Fun.protect
        ~finally:(fun () -> close_in_noerr ic)
        (fun () ->
          let content = Platform.read_all_channel ic in
          match parse_toml content with
          | Ok cfg -> Ok cfg
          | Error msg -> Error (Printf.sprintf "%s: %s" path msg))
    with Sys_error msg -> Error (Printf.sprintf "%s: %s" path msg)

let user_config_path () =
  let xdg =
    match Sys.getenv_opt "XDG_CONFIG_HOME" with
    | Some v when String.trim v <> "" -> Some (String.trim v)
    | _ -> None
  in
  match xdg with
  | Some base ->
      Some (Filename.concat (Filename.concat base "airlock") "config.toml")
  | None -> (
      if Platform.is_windows then
        match Sys.getenv_opt "APPDATA" with
        | Some app when String.trim app <> "" ->
            Some
              (Filename.concat (Filename.concat (String.trim app) "airlock")
                 "config.toml")
        | _ -> None
      else
        match Sys.getenv_opt "HOME" with
        | Some home when String.trim home <> "" ->
            Some
              (Filename.concat
                 (Filename.concat
                    (Filename.concat (String.trim home) ".config")
                    "airlock")
                 "config.toml")
        | _ -> None)

let load_effective ?explicit_path ?(no_config = false) ?repo_root () :
    (t, string) result =
  if no_config then Ok default
  else
    let env_path =
      match Sys.getenv_opt "AIRLOCK_CONFIG" with
      | Some v when String.trim v <> "" -> Some (String.trim v)
      | _ -> None
    in
    match explicit_path with
    | Some p -> load_file p
    | None -> (
        match env_path with
        | Some p -> load_file p
        | None -> (
            let base_res =
              match user_config_path () with
              | Some p when Sys.file_exists p -> load_file p
              | _ -> Ok default
            in
            match base_res with
            | Error e -> Error e
            | Ok base -> (
                match repo_root with
                | None -> Ok base
                | Some root ->
                    let repo_cfg = Filename.concat root ".airlock.toml" in
                    if Sys.file_exists repo_cfg then
                      match load_file repo_cfg with
                      | Error e -> Error e
                      | Ok rc -> Ok (merge base rc)
                    else Ok base)))
