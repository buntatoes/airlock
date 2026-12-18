open Types

let json_escape s =
  let buf = Buffer.create (String.length s + 16) in
  Buffer.add_char buf '"';
  String.iter
    (fun c ->
      match c with
      | '"' -> Buffer.add_string buf "\\\""
      | '\\' -> Buffer.add_string buf "\\\\"
      | '\b' -> Buffer.add_string buf "\\b"
      | '\012' -> Buffer.add_string buf "\\f"
      | '\n' -> Buffer.add_string buf "\\n"
      | '\r' -> Buffer.add_string buf "\\r"
      | '\t' -> Buffer.add_string buf "\\t"
      | c when Char.code c < 0x20 ->
          Buffer.add_string buf (Printf.sprintf "\\u%04x" (Char.code c))
      | c -> Buffer.add_char buf c)
    s;
  Buffer.add_char buf '"';
  Buffer.contents buf

let json_opt_string = function
  | None -> "null"
  | Some s -> json_escape s

let json_opt_int = function
  | None -> "null"
  | Some n -> string_of_int n

let json_of_finding f =
  Printf.sprintf
    "{\"rule_id\":%s,\"severity\":%s,\"category\":%s,\"message\":%s,\"location\":{\"file\":%s,\"line\":%s,\"column\":%s,\"member\":%s},\"snippet\":%s}"
    (json_escape f.rule_id)
    (json_escape (string_of_severity f.severity))
    (json_escape (string_of_category f.category))
    (json_escape f.message)
    (json_escape f.location.file)
    (json_opt_int f.location.line)
    (json_opt_int f.location.column)
    (json_opt_string f.location.member)
    (json_opt_string f.snippet)

let render_scan_json (res : scan_result) =
  let errs, warns, infos = count_by_severity res.findings in
  let findings_json =
    String.concat "," (List.map json_of_finding res.findings)
  in
  Printf.sprintf
    "{\n\
    \  \"tool\": \"airlock\",\n\
    \  \"version\": %s,\n\
    \  \"policy\": %s,\n\
    \  \"summary\": {\"total\": %d, \"errors\": %d, \"warnings\": %d, \"infos\": %d},\n\
    \  \"stats\": {\"files_scanned\": %d, \"bytes_scanned\": %d, \"binaries_scanned\": %d, \"archives_scanned\": %d, \"domains_used\": %d, \"elapsed_ms\": %.2f},\n\
    \  \"findings\": [%s]\n\
     }\n"
    (json_escape version)
    (json_escape (string_of_policy res.policy))
    (List.length res.findings)
    errs warns infos res.stats.files_scanned res.stats.bytes_scanned
    res.stats.binaries_scanned res.stats.archives_scanned
    res.stats.domains_used res.stats.elapsed_ms findings_json

let sarif_rule_json (r : Rules.rule_meta) =
  Printf.sprintf
    "{\"id\":%s,\"name\":%s,\"shortDescription\":{\"text\":%s},\"defaultConfiguration\":{\"level\":%s}}"
    (json_escape r.id)
    (json_escape r.name)
    (json_escape r.description)
    (json_escape (sarif_level_of_severity r.default_severity))

let sarif_result_json f =
  let region =
    match (f.location.line, f.location.column) with
    | Some l, Some c ->
        Printf.sprintf ",\"region\":{\"startLine\":%d,\"startColumn\":%d}" l c
    | Some l, None -> Printf.sprintf ",\"region\":{\"startLine\":%d}" l
    | None, _ -> ""
  in
  let msg_text =
    match (f.location.member, f.snippet) with
    | Some m, Some sn -> Printf.sprintf "%s [%s] (%s)" f.message m sn
    | Some m, None -> Printf.sprintf "%s [%s]" f.message m
    | None, Some sn -> Printf.sprintf "%s (%s)" f.message sn
    | None, None -> f.message
  in
  Printf.sprintf
    "{\"ruleId\":%s,\"level\":%s,\"message\":{\"text\":%s},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":%s}%s}}]}"
    (json_escape f.rule_id)
    (json_escape (sarif_level_of_severity f.severity))
    (json_escape msg_text)
    (json_escape (Platform.to_sarif_uri f.location.file))
    region

let render_sarif_from_findings ~policy findings =
  let rules_json =
    String.concat "," (List.map sarif_rule_json Rules.all_rules)
  in
  let results_json =
    String.concat "," (List.map sarif_result_json findings)
  in
  Printf.sprintf
    "{\n\
    \  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n\
    \  \"version\": \"2.1.0\",\n\
    \  \"runs\": [\n\
    \    {\n\
    \      \"tool\": {\n\
    \        \"driver\": {\n\
    \          \"name\": \"airlock\",\n\
    \          \"version\": %s,\n\
    \          \"properties\": {\"policy\": %s},\n\
    \          \"rules\": [%s]\n\
    \        }\n\
    \      },\n\
    \      \"results\": [%s]\n\
    \    }\n\
    \  ]\n\
     }\n"
    (json_escape version)
    (json_escape (string_of_policy policy))
    rules_json results_json

let format_location loc =
  let base =
    match (loc.line, loc.column) with
    | Some l, Some c -> Printf.sprintf "%s:%d:%d" loc.file l c
    | Some l, None -> Printf.sprintf "%s:%d" loc.file l
    | None, _ -> loc.file
  in
  match loc.member with
  | Some m -> Printf.sprintf "%s [%s]" base m
  | None -> base

let severity_tag = function
  | Sev_error -> "ERROR"
  | Sev_warning -> "WARN "
  | Sev_info -> "INFO "

let render_finding_text f =
  let loc = format_location f.location in
  match f.snippet with
  | Some sn ->
      Printf.sprintf "  [%s] %s  %s\n          %s (%s)\n"
        (severity_tag f.severity) f.rule_id loc f.message sn
  | None ->
      Printf.sprintf "  [%s] %s  %s\n          %s\n"
        (severity_tag f.severity) f.rule_id loc f.message

let render_scan_text (res : scan_result) =
  let buf = Buffer.create 512 in
  let errs, warns, infos = count_by_severity res.findings in
  if res.findings <> [] then (
    Buffer.add_string buf
      (Printf.sprintf "airlock (%s policy) found %d issue(s):\n"
         (string_of_policy res.policy)
         (List.length res.findings));
    List.iter (fun f -> Buffer.add_string buf (render_finding_text f)) res.findings)
  else
    Buffer.add_string buf
      (Printf.sprintf "airlock (%s policy): clean (0 findings)\n"
         (string_of_policy res.policy));
  Buffer.add_string buf
    (Printf.sprintf
       "Summary: %d file(s), %d binary(ies), %d archive(s), %d byte(s), %d \
        domain(s), %.1f ms | errors=%d warnings=%d infos=%d\n"
       res.stats.files_scanned res.stats.binaries_scanned
       res.stats.archives_scanned res.stats.bytes_scanned res.stats.domains_used
       res.stats.elapsed_ms errs warns infos);
  Buffer.contents buf

let render_scan ~format res =
  match format with
  | Text -> render_scan_text res
  | Json -> render_scan_json res
  | Sarif -> render_sarif_from_findings ~policy:res.policy res.findings

let render_license_text ~policy (rep : license_report) =
  let buf = Buffer.create 256 in
  let lic_str =
    match rep.detected_license with
    | Some id -> string_of_license_id id
    | None -> "(missing)"
  in
  let badge_str =
    if rep.badge_licenses = [] then "(none)"
    else String.concat ", " (List.map string_of_license_id rep.badge_licenses)
  in
  Buffer.add_string buf
    (Printf.sprintf "Repository:       %s\n" rep.repo_dir);
  Buffer.add_string buf
    (Printf.sprintf "Policy:           %s\n" (string_of_policy policy));
  Buffer.add_string buf
    (Printf.sprintf "LICENSE file:     %s\n"
       (Option.value rep.license_file ~default:"(not found)"));
  Buffer.add_string buf
    (Printf.sprintf "Detected SPDX:    %s\n" lic_str);
  Buffer.add_string buf
    (Printf.sprintf "README file:      %s\n"
       (Option.value rep.readme_file ~default:"(not found)"));
  Buffer.add_string buf
    (Printf.sprintf "README badge(s):  %s\n" badge_str);
  if rep.findings = [] then
    Buffer.add_string buf "Status:           OK (0 findings)\n"
  else (
    Buffer.add_string buf
      (Printf.sprintf "Status:           %d finding(s)\n"
         (List.length rep.findings));
    List.iter (fun f -> Buffer.add_string buf (render_finding_text f)) rep.findings);
  Buffer.contents buf

let render_license_json ~policy (rep : license_report) =
  let det_json =
    match rep.detected_license with
    | None -> "null"
    | Some id -> json_escape (string_of_license_id id)
  in
  let badges_json =
    String.concat ","
      (List.map (fun id -> json_escape (string_of_license_id id)) rep.badge_licenses)
  in
  let findings_json =
    String.concat "," (List.map json_of_finding rep.findings)
  in
  Printf.sprintf
    "{\n\
    \  \"tool\": \"airlock\",\n\
    \  \"version\": %s,\n\
    \  \"policy\": %s,\n\
    \  \"repo_dir\": %s,\n\
    \  \"license_file\": %s,\n\
    \  \"detected_license\": %s,\n\
    \  \"readme_file\": %s,\n\
    \  \"badge_licenses\": [%s],\n\
    \  \"findings\": [%s]\n\
     }\n"
    (json_escape version)
    (json_escape (string_of_policy policy))
    (json_escape rep.repo_dir)
    (json_opt_string rep.license_file)
    det_json
    (json_opt_string rep.readme_file)
    badges_json findings_json

let render_license ~format ~policy rep =
  match format with
  | Text -> render_license_text ~policy rep
  | Json -> render_license_json ~policy rep
  | Sarif -> render_sarif_from_findings ~policy rep.findings
