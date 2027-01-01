let version = "1.0.0"

type policy =
  | Global
  | Permissive
  | Cleanroom

type severity =
  | Sev_error
  | Sev_warning
  | Sev_info

type category =
  | Pii
  | Secret
  | LocalPath
  | Network
  | AgentArtifact
  | AiMeta
  | ProprietarySdk
  | LegacyCompat
  | License
  | GitHygiene
  | BinaryLeak
  | PrSecurity
  | Custom

type output_format =
  | Text
  | Json
  | Sarif

type location = {
  file : string;
  line : int option;
  column : int option;
  member : string option;
}

type finding = {
  rule_id : string;
  severity : severity;
  category : category;
  message : string;
  location : location;
  snippet : string option;
}

type scan_stats = {
  files_scanned : int;
  bytes_scanned : int;
  binaries_scanned : int;
  archives_scanned : int;
  domains_used : int;
  elapsed_ms : float;
}

type scan_result = {
  policy : policy;
  findings : finding list;
  stats : scan_stats;
}

type license_id =
  | Mit
  | Mit_cmu
  | Apache_2_0
  | Bsd_3_Clause
  | Bsd_2_Clause
  | Isc
  | Zlib
  | Unlicense
  | Zero_bsd
  | Cc0_1_0
  | Bsl_1_0
  | Osl_2_1
  | Mitnc_1_0
  | Mitnc_1_1
  | PolyForm_Strict_1_0_0
  | PolyForm_Noncommercial_1_0_0
  | PolyForm_Shield_1_0_0
  | Gpl_2_0
  | Gpl_3_0
  | Agpl_3_0
  | Lgpl_2_1
  | Lgpl_3_0
  | Mpl_2_0
  | Sspl_1_0
  | Bsl_1_1
  | Unknown of string

type license_report = {
  repo_dir : string;
  license_file : string option;
  detected_license : license_id option;
  readme_file : string option;
  badge_licenses : license_id list;
  raw_badges : string list;
  findings : finding list;
}

let string_of_policy = function
  | Global -> "global"
  | Permissive -> "permissive"
  | Cleanroom -> "cleanroom"

let policy_of_string s =
  match String.lowercase_ascii (String.trim s) with
  | "global" -> Some Global
  | "permissive" -> Some Permissive
  | "cleanroom" -> Some Cleanroom
  | _ -> None

let string_of_severity = function
  | Sev_error -> "error"
  | Sev_warning -> "warning"
  | Sev_info -> "info"

let sarif_level_of_severity = function
  | Sev_error -> "error"
  | Sev_warning -> "warning"
  | Sev_info -> "note"

let string_of_category = function
  | Pii -> "pii"
  | Secret -> "secret"
  | LocalPath -> "local_path"
  | Network -> "network"
  | AgentArtifact -> "agent_artifact"
  | AiMeta -> "ai_meta"
  | ProprietarySdk -> "proprietary_sdk"
  | LegacyCompat -> "legacy_compat"
  | License -> "license"
  | GitHygiene -> "git_hygiene"
  | BinaryLeak -> "binary_leak"
  | PrSecurity -> "pr_security"
  | Custom -> "custom"

let string_of_output_format = function
  | Text -> "text"
  | Json -> "json"
  | Sarif -> "sarif"

let output_format_of_string s =
  match String.lowercase_ascii (String.trim s) with
  | "text" -> Some Text
  | "json" -> Some Json
  | "sarif" -> Some Sarif
  | _ -> None

let string_of_license_id = function
  | Mit -> "MIT"
  | Mit_cmu -> "MIT-CMU"
  | Apache_2_0 -> "Apache-2.0"
  | Bsd_3_Clause -> "BSD-3-Clause"
  | Bsd_2_Clause -> "BSD-2-Clause"
  | Isc -> "ISC"
  | Zlib -> "Zlib"
  | Unlicense -> "Unlicense"
  | Zero_bsd -> "0BSD"
  | Cc0_1_0 -> "CC0-1.0"
  | Bsl_1_0 -> "BSL-1.0"
  | Osl_2_1 -> "OSL-2.1"
  | Mitnc_1_0 -> "LicenseRef-MITNC-1.0"
  | Mitnc_1_1 -> "LicenseRef-MITNC-1.1"
  | PolyForm_Strict_1_0_0 -> "PolyForm-Strict-1.0.0"
  | PolyForm_Noncommercial_1_0_0 -> "PolyForm-Noncommercial-1.0.0"
  | PolyForm_Shield_1_0_0 -> "PolyForm-Shield-1.0.0"
  | Gpl_2_0 -> "GPL-2.0"
  | Gpl_3_0 -> "GPL-3.0"
  | Agpl_3_0 -> "AGPL-3.0"
  | Lgpl_2_1 -> "LGPL-2.1"
  | Lgpl_3_0 -> "LGPL-3.0"
  | Mpl_2_0 -> "MPL-2.0"
  | Sspl_1_0 -> "SSPL-1.0"
  | Bsl_1_1 -> "BSL-1.1"
  | Unknown s -> s

let is_osi_permissive = function
  | Mit
  | Mit_cmu
  | Apache_2_0
  | Bsd_3_Clause
  | Bsd_2_Clause
  | Isc
  | Zlib
  | Unlicense
  | Zero_bsd
  | Cc0_1_0
  | Bsl_1_0 -> true
  | Osl_2_1
  | Mitnc_1_0
  | Mitnc_1_1
  | PolyForm_Strict_1_0_0
  | PolyForm_Noncommercial_1_0_0
  | PolyForm_Shield_1_0_0
  | Gpl_2_0
  | Gpl_3_0
  | Agpl_3_0
  | Lgpl_2_1
  | Lgpl_3_0
  | Mpl_2_0
  | Sspl_1_0
  | Bsl_1_1
  | Unknown _ -> false

(* Assemble pattern literals at runtime from segments to avoid embedding raw
   trigger strings in source files or compiled native binaries. *)
let lit parts = String.concat "" parts

let starts_with ~prefix s =
  let plen = String.length prefix in
  let slen = String.length s in
  if plen > slen then false
  else
    let rec loop i =
      if i = plen then true
      else if s.[i] <> prefix.[i] then false
      else loop (i + 1)
    in
    loop 0

let ends_with ~suffix s =
  let plen = String.length suffix in
  let slen = String.length s in
  if plen > slen then false
  else
    let off = slen - plen in
    let rec loop i =
      if i = plen then true
      else if s.[off + i] <> suffix.[i] then false
      else loop (i + 1)
    in
    loop 0

let index_sub ?(start = 0) ~needle haystack =
  let nlen = String.length needle in
  let hlen = String.length haystack in
  if nlen = 0 then Some start
  else if start < 0 || start + nlen > hlen then None
  else
    let limit = hlen - nlen in
    let first = needle.[0] in
    let rec outer i =
      if i > limit then None
      else if haystack.[i] <> first then outer (i + 1)
      else
        let rec inner j =
          if j = nlen then Some i
          else if haystack.[i + j] <> needle.[j] then outer (i + 1)
          else inner (j + 1)
        in
        inner 1
    in
    outer start

let contains_sub ~needle haystack =
  match index_sub ~needle haystack with
  | Some _ -> true
  | None -> false

let contains_sub_ci ~needle haystack =
  contains_sub
    ~needle:(String.lowercase_ascii needle)
    (String.lowercase_ascii haystack)

let redact_secret s =
  let n = String.length s in
  if n <= 4 then "[redacted]"
  else if n <= 10 then
    Printf.sprintf "%c***%c [redacted:%d]" s.[0] s.[n - 1] n
  else
    Printf.sprintf "%s****%s [redacted:%d]"
      (String.sub s 0 4)
      (String.sub s (n - 2) 2)
      n

let redact_email email =
  match String.index_opt email '@' with
  | None -> redact_secret email
  | Some at ->
      let local = String.sub email 0 at in
      let domain = String.sub email (at + 1) (String.length email - at - 1) in
      let local_red =
        if String.length local <= 1 then "*"
        else Printf.sprintf "%c***" local.[0]
      in
      let domain_red =
        match String.rindex_opt domain '.' with
        | None -> "***"
        | Some dot ->
            let tld =
              String.sub domain (dot + 1) (String.length domain - dot - 1)
            in
            let host_ch = if dot > 0 then domain.[0] else '*' in
            Printf.sprintf "%c***.%s" host_ch tld
      in
      local_red ^ "@" ^ domain_red

let redact_path p =
  let len = String.length p in
  let find_sep start =
    let rec loop i =
      if i >= len then len
      else if p.[i] = '/' || p.[i] = '\\' then i
      else loop (i + 1)
    in
    loop start
  in
  let u_fbsd_home = lit [ "/"; "usr/"; "ho"; "me/" ] in
  let u_home = lit [ "/"; "ho"; "me/" ] in
  let u_users = lit [ "/"; "Use"; "rs/" ] in
  let w_bs = lit [ ":\\"; "use"; "rs\\" ] in
  let w_fs = lit [ ":/"; "use"; "rs/" ] in
  let lower = String.lowercase_ascii p in
  let is_drive_letter c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') in
  let replace_after plen =
    let next_sep = find_sep plen in
    let rest =
      if next_sep < len then String.sub p next_sep (len - next_sep) else ""
    in
    String.sub p 0 plen ^ "<redacted>" ^ rest
  in
  if starts_with ~prefix:u_fbsd_home p then
    replace_after (String.length u_fbsd_home)
  else if starts_with ~prefix:u_home p then
    replace_after (String.length u_home)
  else if starts_with ~prefix:u_users p then
    replace_after (String.length u_users)
  else if
    len >= 2 && is_drive_letter p.[0]
    && starts_with ~prefix:w_bs (String.sub lower 1 (len - 1))
  then replace_after (1 + String.length w_bs)
  else if
    len >= 2 && is_drive_letter p.[0]
    && starts_with ~prefix:w_fs (String.sub lower 1 (len - 1))
  then replace_after (1 + String.length w_fs)
  else redact_secret p

let opt_int_compare a b =
  match (a, b) with
  | None, None -> 0
  | None, Some _ -> -1
  | Some _, None -> 1
  | Some x, Some y -> Int.compare x y

let opt_str_compare a b =
  match (a, b) with
  | None, None -> 0
  | None, Some _ -> -1
  | Some _, None -> 1
  | Some x, Some y -> String.compare x y

let compare_finding a b =
  let c1 = String.compare a.location.file b.location.file in
  if c1 <> 0 then c1
  else
    let c2 = opt_str_compare a.location.member b.location.member in
    if c2 <> 0 then c2
    else
      let c3 = opt_int_compare a.location.line b.location.line in
      if c3 <> 0 then c3
      else
        let c4 = opt_int_compare a.location.column b.location.column in
        if c4 <> 0 then c4
        else
          let c5 = String.compare a.rule_id b.rule_id in
          if c5 <> 0 then c5 else String.compare a.message b.message

let dedup_and_sort_findings findings =
  let sorted = List.sort compare_finding findings in
  let rec dedup prev acc = function
    | [] -> List.rev acc
    | x :: xs -> (
        match prev with
        | Some p when compare_finding p x = 0 -> dedup prev acc xs
        | _ -> dedup (Some x) (x :: acc) xs)
  in
  dedup None [] sorted

let count_by_severity findings =
  List.fold_left
    (fun (e, w, i) f ->
      match f.severity with
      | Sev_error -> (e + 1, w, i)
      | Sev_warning -> (e, w + 1, i)
      | Sev_info -> (e, w, i + 1))
    (0, 0, 0) findings

let has_blocking_findings ~strict findings =
  List.exists
    (fun f ->
      match f.severity with
      | Sev_error -> true
      | Sev_warning -> strict
      | Sev_info -> false)
    findings

let empty_stats ~domains =
  {
    files_scanned = 0;
    bytes_scanned = 0;
    binaries_scanned = 0;
    archives_scanned = 0;
    domains_used = domains;
    elapsed_ms = 0.0;
  }
