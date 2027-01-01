open Types

let read_file_string path =
  let ic = open_in_bin path in
  Fun.protect
    ~finally:(fun () -> close_in_noerr ic)
    (fun () ->
      let len = in_channel_length ic in
      really_input_string ic len)

let normalize_ws s =
  let buf = Buffer.create (String.length s) in
  let prev_sp = ref true in
  String.iter
    (fun c ->
      match c with
      | ' ' | '\t' | '\n' | '\r' ->
          if not !prev_sp then (
            Buffer.add_char buf ' ';
            prev_sp := true)
      | _ ->
          Buffer.add_char buf (Char.lowercase_ascii c);
          prev_sp := false)
    s;
  String.trim (Buffer.contents buf)

let detect_license_from_text text : license_id =
  let clean = Platform.normalize_newlines (Platform.strip_utf8_bom text) in
  let n = normalize_ws clean in
  let head = if String.length n > 400 then String.sub n 0 400 else n in
  let has sub = contains_sub ~needle:sub n in
  let has_head sub = contains_sub ~needle:sub head in
  if
    has "polyform strict license 1.0.0"
    || has "polyformproject.org/licenses/strict/1.0.0"
  then PolyForm_Strict_1_0_0
  else if
    has "polyform noncommercial license 1.0.0"
    || has "polyformproject.org/licenses/noncommercial/1.0.0"
  then PolyForm_Noncommercial_1_0_0
  else if
    has "polyform shield license 1.0.0"
    || has "polyformproject.org/licenses/shield/1.0.0"
  then PolyForm_Shield_1_0_0
  else if has "apache license" && (has "version 2.0" || has "apache-2.0") then
    Apache_2_0
  else if
    has "permission to use, copy, modify, and distribute this software"
    && has "without fee is hereby granted"
    && has "advertising or publicity"
  then Mit_cmu
  else if
    has "mit + no capture license"
    || has "licenseref-mitnc-1.1"
    || has "mitnc-1.1"
    || has "mitnc 1.1"
  then Mitnc_1_1
  else if
    has "mit + no claude license"
    || has "licenseref-mitnc-1.0"
    || has "mitnc-1.0"
    || has "mitnc 1.0"
  then Mitnc_1_0
  else if
    has "permission is hereby granted, free of charge"
    && has "without restriction"
  then Mit
  else if has "redistribution and use in source and binary forms" then
    if
      has "neither the name of"
      || has "endorse or promote products derived from this software"
    then Bsd_3_Clause
    else Bsd_2_Clause
  else if
    has "permission to use, copy, modify, and/or distribute this software"
    && has "for any purpose with or without fee is hereby granted"
    && (not (has "appear in all copies"))
  then Zero_bsd
  else if has "bsd zero clause" || has "0bsd" then Zero_bsd
  else if
    has "permission to use, copy, modify, and/or distribute this software"
  then Isc
  else if
    has "cc0 1.0 universal"
    || has "creative commons legal code" && has "cc0"
    || has "creativecommons.org/publicdomain/zero/1.0"
  then Cc0_1_0
  else if
    has "this software is provided 'as-is'"
    && has "altered source versions must be plainly marked"
  then Zlib
  else if
    has "this is free and unencumbered software released into the public domain"
  then Unlicense
  else if has "boost software license" && (has "1.0" || has "version 1.0") then
    Bsl_1_0
  else if has "open software license" && has "2.1" then Osl_2_1
  else if has_head "gnu affero general public license" && has_head "version 3"
  then Agpl_3_0
  else if has_head "gnu lesser general public license" && has_head "version 3"
  then Lgpl_3_0
  else if has_head "gnu lesser general public license" && has_head "version 2.1"
  then Lgpl_2_1
  else if has_head "gnu general public license" && has_head "version 3" then
    Gpl_3_0
  else if has_head "gnu general public license" && has_head "version 2" then
    Gpl_2_0
  else if has "gnu affero general public license" && has "version 3" then
    Agpl_3_0
  else if has "gnu lesser general public license" && has "version 3" then
    Lgpl_3_0
  else if has "gnu lesser general public license" && has "version 2.1" then
    Lgpl_2_1
  else if has "gnu general public license" && has "version 3" then Gpl_3_0
  else if has "gnu general public license" && has "version 2" then Gpl_2_0
  else if has "mozilla public license" && has "2.0" then Mpl_2_0
  else if has "server side public license" then Sspl_1_0
  else if has "business source license" then Bsl_1_1
  else if has "mit license" then Mit
  else if has "bsd 3-clause" then Bsd_3_Clause
  else if has "bsd 2-clause" then Bsd_2_Clause
  else Unknown "Unknown"

let parse_license_label raw : license_id list =
  let url_decode s =
    let len = String.length s in
    let buf = Buffer.create len in
    let hex_val c =
      if c >= '0' && c <= '9' then Some (Char.code c - Char.code '0')
      else if c >= 'a' && c <= 'f' then Some (10 + Char.code c - Char.code 'a')
      else if c >= 'A' && c <= 'F' then Some (10 + Char.code c - Char.code 'A')
      else None
    in
    let rec loop i =
      if i >= len then ()
      else if s.[i] = '%' && i + 2 < len then (
        match (hex_val s.[i + 1], hex_val s.[i + 2]) with
        | Some h1, Some h2 ->
            Buffer.add_char buf (Char.chr ((h1 lsl 4) lor h2));
            loop (i + 3)
        | _ ->
            Buffer.add_char buf s.[i];
            loop (i + 1))
      else (
        Buffer.add_char buf s.[i];
        loop (i + 1))
    in
    loop 0;
    Buffer.contents buf
  in
  let decoded = url_decode raw in
  let clean_part p =
    let s = normalize_ws p in
    let s =
      if starts_with ~prefix:"license:" s then
        String.trim (String.sub s 8 (String.length s - 8))
      else if starts_with ~prefix:"license " s then
        String.trim (String.sub s 8 (String.length s - 8))
      else s
    in
    s
  in
  let classify_one part =
    let s = clean_part part in
    let has sub = contains_sub ~needle:sub s in
    if has "polyform" && has "strict" then Some PolyForm_Strict_1_0_0
    else if has "polyform" && has "noncommercial" then
      Some PolyForm_Noncommercial_1_0_0
    else if has "polyform" && has "shield" then Some PolyForm_Shield_1_0_0
    else if has "shield 1.0.0" || has "shield-1.0.0" then
      Some PolyForm_Shield_1_0_0
    else if has "apache" && has "2.0" then Some Apache_2_0
    else if has "apache 2" || has "apache-2" then Some Apache_2_0
    else if has "bsd" && (has "3-clause" || has "3 clause") then
      Some Bsd_3_Clause
    else if has "bsd" && (has "2-clause" || has "2 clause") then
      Some Bsd_2_Clause
    else if has "mit-cmu" || has "mit cmu" then Some Mit_cmu
    else if
      has "mitnc-1.1" || has "mitnc 1.1" || has "mitnc1.1"
      || has "no capture"
    then Some Mitnc_1_1
    else if
      has "mitnc-1.0" || has "mitnc 1.0" || has "mitnc1.0"
      || has "no claude" || has "mitnc"
    then Some Mitnc_1_0
    else if s = "mit" || starts_with ~prefix:"mit " s || has " mit" then
      Some Mit
    else if s = "isc" || starts_with ~prefix:"isc " s then Some Isc
    else if s = "0bsd" || has "zero-clause" || has "zero clause" || has "bsd-0" then
      Some Zero_bsd
    else if has "cc0" then Some Cc0_1_0
    else if has "zlib" then Some Zlib
    else if has "unlicense" then Some Unlicense
    else if has "osl" && has "2.1" then Some Osl_2_1
    else if has "agpl" && has "3" then Some Agpl_3_0
    else if has "lgpl" && has "3" then Some Lgpl_3_0
    else if has "lgpl" && has "2.1" then Some Lgpl_2_1
    else if has "gpl" && has "3" then Some Gpl_3_0
    else if has "gpl" && has "2" then Some Gpl_2_0
    else if has "mpl" && has "2.0" then Some Mpl_2_0
    else if has "sspl" then Some Sspl_1_0
    else if
      (has "boost software license")
      || (has "bsl" && has "1.0")
    then Some Bsl_1_0
    else if has "bsl" || has "busl" then Some Bsl_1_1
    else None
  in
  (* Split dual licenses on '|' or " OR " *)
  let by_pipe = String.split_on_char '|' decoded in
  let parts =
    List.concat_map
      (fun seg ->
        let re = Str.regexp_case_fold " or " in
        Str.split re seg)
      by_pipe
  in
  let found = List.filter_map classify_one parts in
  if found <> [] then found
  else
    match classify_one decoded with
    | Some id -> [ id ]
    | None -> []

let extract_query_param query key =
  let needle = String.lowercase_ascii key ^ "=" in
  let parts = String.split_on_char '&' query in
  List.find_map
    (fun part ->
      let lower = String.lowercase_ascii part in
      if starts_with ~prefix:needle lower then
        Some
          (String.trim
             (String.sub part (String.length needle)
                (String.length part - String.length needle)))
      else None)
    parts

let decode_shields_badge_value_and_color url =
  let marker = "/badge/" in
  match index_sub ~needle:marker (String.lowercase_ascii url) with
  | None -> None
  | Some idx ->
      let start = idx + String.length marker in
      let raw_rest = String.sub url start (String.length url - start) in
      let no_query, query_color =
        match String.index_opt raw_rest '?' with
        | Some q ->
            let base = String.sub raw_rest 0 q in
            let qs =
              String.sub raw_rest (q + 1) (String.length raw_rest - q - 1)
            in
            (base, extract_query_param qs "color")
        | None -> (raw_rest, None)
      in
      let no_svg =
        if ends_with ~suffix:".svg" (String.lowercase_ascii no_query) then
          String.sub no_query 0 (String.length no_query - 4)
        else no_query
      in
      (* Shields.io separates label-message-color by single '-'.
         Double '--' escapes a literal '-', '_' escapes a space. *)
      let rec split_single_dash i cur acc =
        let n = String.length no_svg in
        if i >= n then List.rev (Buffer.contents cur :: acc)
        else if no_svg.[i] = '-' then
          if i + 1 < n && no_svg.[i + 1] = '-' then (
            Buffer.add_char cur '-';
            split_single_dash (i + 2) cur acc)
          else
            let part = Buffer.contents cur in
            split_single_dash (i + 1) (Buffer.create 16) (part :: acc)
        else if no_svg.[i] = '_' then (
          if i + 1 < n && no_svg.[i + 1] = '_' then (
            Buffer.add_char cur '_';
            split_single_dash (i + 2) cur acc)
          else (
            Buffer.add_char cur ' ';
            split_single_dash (i + 1) cur acc))
        else (
          Buffer.add_char cur no_svg.[i];
          split_single_dash (i + 1) cur acc)
      in
      let segs = split_single_dash 0 (Buffer.create 16) [] in
      (match segs with
      | label :: rest when List.length rest >= 2 ->
          if String.lowercase_ascii (String.trim label) = "license" then
            let rec split_last = function
              | [] -> ([], None)
              | [ x ] -> ([], Some x)
              | x :: xs ->
                  let init, last = split_last xs in
                  (x :: init, last)
            in
            let msg_parts, path_color = split_last rest in
            let color =
              match query_color with
              | Some c when c <> "" -> Some (String.lowercase_ascii c)
              | _ ->
                  Option.map
                    (fun c -> String.lowercase_ascii (String.trim c))
                    path_color
            in
            Some (String.concat "-" msg_parts, color)
          else None
      | [ label; msg ] ->
          if String.lowercase_ascii (String.trim label) = "license" then
            let color =
              Option.map
                (fun c -> String.lowercase_ascii (String.trim c))
                query_color
            in
            Some (msg, color)
          else None
      | _ -> None)

let decode_shields_badge_value url =
  Option.map fst (decode_shields_badge_value_and_color url)

let extract_html_attr tag attr_name =
  let lower_tag = String.lowercase_ascii tag in
  let needle = String.lowercase_ascii attr_name ^ "=" in
  match index_sub ~needle lower_tag with
  | None -> None
  | Some idx ->
      let vstart = idx + String.length needle in
      let len = String.length tag in
      if vstart >= len then None
      else
        let q = tag.[vstart] in
        if q = '"' || q = '\'' then
          match String.index_from_opt tag (vstart + 1) q with
          | None -> None
          | Some vend -> Some (String.sub tag (vstart + 1) (vend - vstart - 1))
        else None

let decode_local_license_badge_slug url =
  let base = String.lowercase_ascii (Platform.posix_basename url) in
  let no_q =
    match String.index_opt base '?' with
    | Some q -> String.sub base 0 q
    | None -> base
  in
  if starts_with ~prefix:"license-" no_q && ends_with ~suffix:".svg" no_q then
    let slen = String.length no_q - 8 - 4 in
    if slen > 0 then Some (String.sub no_q 8 slen) else None
  else None

let parse_readme_badges_detailed readme_text =
  let readme_text =
    Platform.normalize_newlines (Platform.strip_utf8_bom readme_text)
  in
  let badges = ref [] in
  let badge_colors = ref [] in
  let raw_list = ref [] in
  let add_candidate ~alt ~url =
    let lower_alt = String.lowercase_ascii alt in
    let lower_url = String.lowercase_ascii url in
    let local_slug = decode_local_license_badge_slug url in
    let is_lic_badge =
      contains_sub ~needle:"license" lower_alt
      || contains_sub ~needle:"/badge/license" lower_url
      || contains_sub ~needle:"/github/license/" lower_url
      || local_slug <> None
    in
    if is_lic_badge then (
      let from_url, shields_color =
        match decode_shields_badge_value_and_color url with
        | Some (msg, color) -> (parse_license_label msg, color)
        | None -> (
            match local_slug with
            | Some slug -> (parse_license_label slug, None)
            | None -> ([], None))
      in
      let from_alt = parse_license_label alt in
      let chosen = if from_url <> [] then from_url else from_alt in
      let desc = if alt <> "" then alt else url in
      raw_list := desc :: !raw_list;
      List.iter
        (fun id ->
          if not (List.mem id !badges) then badges := id :: !badges;
          match shields_color with
          | Some col -> badge_colors := (id, col) :: !badge_colors
          | None -> ())
        chosen)
  in
  (* 1. Scan Markdown image syntax: ![alt](url) *)
  let md_re = Str.regexp {|!\[\([^]]*\)\](\([^)]+\))|} in
  let rec scan_md pos =
    match Str.search_forward md_re readme_text pos with
    | idx ->
        let alt = Str.matched_group 1 readme_text in
        let url = Str.matched_group 2 readme_text in
        let next_pos = Str.match_end () in
        add_candidate ~alt ~url;
        scan_md (max (idx + 1) next_pos)
    | exception Not_found -> ()
  in
  scan_md 0;
  (* 2. Scan HTML <img ...> tags *)
  let img_re = Str.regexp_case_fold "<img[ \t\r\n][^>]*>" in
  let rec scan_img pos =
    match Str.search_forward img_re readme_text pos with
    | idx ->
        let tag = Str.matched_string readme_text in
        let next_pos = Str.match_end () in
        let src = Option.value (extract_html_attr tag "src") ~default:"" in
        let alt = Option.value (extract_html_attr tag "alt") ~default:"" in
        add_candidate ~alt ~url:src;
        scan_img (max (idx + 1) next_pos)
    | exception Not_found -> ()
  in
  scan_img 0;
  (List.rev !badges, List.rev !badge_colors, List.rev !raw_list)

let parse_readme_badges readme_text =
  let badges, _colors, raw_list = parse_readme_badges_detailed readme_text in
  (badges, raw_list)

let is_black_badge_color col =
  let c = String.lowercase_ascii (String.trim col) in
  c = "black" || c = "000" || c = "000000" || c = "%23000" || c = "%23000000"

let find_first_existing dir candidates =
  List.find_map
    (fun name ->
      let p = Filename.concat dir name in
      if Sys.file_exists p && not (Sys.is_directory p) then Some p else None)
    candidates

let audit_repo ?(config = Config.default) ~policy repo_dir : license_report =
  let license_file =
    find_first_existing repo_dir
      [
        "LICENSE";
        "LICENSE.md";
        "LICENSE.txt";
        "COPYING";
        "COPYING.md";
        "COPYING.txt";
        "LICENSE-MIT";
        "LICENSE-APACHE";
      ]
  in
  let readme_file =
    find_first_existing repo_dir [ "README.md"; "README.MD"; "README" ]
  in
  let detected_license =
    match license_file with
    | None -> None
    | Some p -> Some (detect_license_from_text (read_file_string p))
  in
  let badge_licenses, badge_colors, raw_badges =
    match readme_file with
    | None -> ([], [], [])
    | Some p -> parse_readme_badges_detailed (read_file_string p)
  in
  let findings = ref [] in
  let add f =
    if Policy.is_rule_enabled_for_policy ~config policy f.rule_id then
      findings := f :: !findings
  in
  (match license_file with
  | None ->
      add
        {
          rule_id = "LIC-001";
          severity = Sev_error;
          category = License;
          message = "Repository root is missing a LICENSE file";
          location =
            { file = repo_dir; line = None; column = None; member = None };
          snippet = None;
        }
  | Some lf -> (
      match detected_license with
      | Some lic ->
          if policy = Permissive && not (is_osi_permissive lic) then
            add
              {
                rule_id = "LIC-004";
                severity = Sev_error;
                category = License;
                message =
                  Printf.sprintf
                    "Repository license %s is not OSI-permissive under \
                     permissive policy"
                    (string_of_license_id lic);
                location =
                  { file = lf; line = Some 1; column = None; member = None };
                snippet = Some (string_of_license_id lic);
              };
          (match readme_file with
          | None -> ()
          | Some rf ->
              if raw_badges = [] && badge_licenses = [] then
                add
                  {
                    rule_id = "LIC-002";
                    severity = Sev_warning;
                    category = License;
                    message =
                      Printf.sprintf
                        "README is missing a license badge matching %s"
                        (string_of_license_id lic);
                    location =
                      { file = rf; line = Some 1; column = None; member = None };
                    snippet = None;
                  }
              else if
                badge_licenses <> [] && not (List.mem lic badge_licenses)
              then
                let badge_str =
                  String.concat ", "
                    (List.map string_of_license_id badge_licenses)
                in
                add
                  {
                    rule_id = "LIC-003";
                    severity = Sev_error;
                    category = License;
                    message =
                      Printf.sprintf
                        "README license badge (%s) does not match LICENSE file \
                         (%s)"
                        badge_str (string_of_license_id lic);
                    location =
                      { file = rf; line = Some 1; column = None; member = None };
                    snippet = Some badge_str;
                  }
              else
                match lic with
                | Mitnc_1_0 | Mitnc_1_1 ->
                    let bad_colors =
                      List.filter_map
                        (fun (id, col) ->
                          if id = lic && not (is_black_badge_color col) then
                            Some col
                          else None)
                        badge_colors
                    in
                    (match bad_colors with
                    | col :: _ ->
                        add
                          {
                            rule_id = "LIC-003";
                            severity = Sev_error;
                            category = License;
                            message =
                              Printf.sprintf
                                "README license badge color (%s) for %s must \
                                 be black"
                                col (string_of_license_id lic);
                            location =
                              {
                                file = rf;
                                line = Some 1;
                                column = None;
                                member = None;
                              };
                            snippet = Some col;
                          }
                    | [] -> ())
                | _ -> ())
      | None -> ()));
  {
    repo_dir;
    license_file;
    detected_license;
    readme_file;
    badge_licenses;
    raw_badges;
    findings = List.rev !findings;
  }
