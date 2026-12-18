open Types

let find_git () =
  match Platform.find_in_path "git" with
  | Some p -> Ok p
  | None -> Error "git executable not found in PATH"

let run_git ~git ~repo_dir args =
  let argv = Array.of_list (git :: "-C" :: repo_dir :: args) in
  Platform.run_cmd git argv

let run_git_bytes ~git ~repo_dir args =
  let argv = Array.of_list (git :: "-C" :: repo_dir :: args) in
  match Platform.run_cmd_bytes git argv with
  | Ok (0, b, _) -> Ok b
  | Ok (code, _, err) ->
      Error (Printf.sprintf "git failed (%d): %s" code (String.trim err))
  | Error e -> Error e

let is_noreply_or_example_email ?(config = Config.default) email =
  match String.index_opt (String.trim email) '@' with
  | None -> false
  | Some at ->
      let domain =
        String.lowercase_ascii
          (String.sub email (at + 1) (String.length email - at - 1))
      in
      domain = "users.noreply.github.com"
      || ends_with ~suffix:".noreply.github.com" domain
      || domain = "noreply.github.com"
      || domain = "noreply.gitlab.com"
      || domain = "noreply.codeberg.org"
      || domain = "noreply.bitbucket.org"
      || domain = "example.com"
      || domain = "example.org"
      || domain = "example.net"
      || Config.is_git_email_domain_allowed config domain

let check_git_identity ~config ~policy ~git ~repo_dir =
  if not (Policy.is_rule_enabled_for_policy ~config policy "GIT-001") then []
  else
    let email =
      match run_git ~git ~repo_dir [ "config"; "--get"; "user.email" ] with
      | Ok (0, out, _) -> Some (String.trim out)
      | _ -> None
    in
    match email with
    | None | Some "" -> []
    | Some em ->
        if is_noreply_or_example_email ~config em then []
        else
          [
            {
              rule_id = "GIT-001";
              severity = Sev_warning;
              category = GitHygiene;
              message =
                "Git user.email appears to be a personal non-noreply email \
                 address";
              location =
                {
                  file =
                    Filename.concat (Filename.concat repo_dir ".git") "config";
                  line = None;
                  column = None;
                  member = Some "user.email";
                };
              snippet = Some (redact_email em);
            };
          ]

let parse_nul_tokens s =
  let len = String.length s in
  let rec go start acc =
    if start >= len then List.rev acc
    else
      match String.index_from_opt s start '\x00' with
      | None -> List.rev (String.sub s start (len - start) :: acc)
      | Some idx ->
          let tok = String.sub s start (idx - start) in
          go (idx + 1) (tok :: acc)
  in
  go 0 []

let parse_staged_name_status raw =
  let tokens = parse_nul_tokens raw in
  let rec go acc = function
    | [] -> List.rev acc
    | status :: rest when status = "" -> go acc rest
    | status :: old_p :: new_p :: rest
      when status.[0] = 'R' || status.[0] = 'C' ->
        let _ = old_p in
        go ((status, new_p) :: acc) rest
    | status :: path :: rest -> go ((status, path) :: acc) rest
    | [ _ ] -> List.rev acc
  in
  go [] tokens

let parse_staged_binary_numstat raw =
  let tokens = parse_nul_tokens raw in
  let rec go acc = function
    | [] -> List.rev acc
    | tok :: rest ->
        let parts = String.split_on_char '\t' tok in
        (match parts with
        | [ "-"; "-"; "" ] -> (
            (* Rename binary entry: next two NUL tokens are old and new path *)
            match rest with
            | _old_p :: new_p :: rest2 -> go (new_p :: acc) rest2
            | _ -> List.rev acc)
        | [ "-"; "-"; path ] when path <> "" -> go (path :: acc) rest
        | [ _; _; "" ] -> (
            (* Rename text entry: consume old and new path *)
            match rest with
            | _ :: _ :: rest2 -> go acc rest2
            | _ -> List.rev acc)
        | _ -> go acc rest)
  in
  go [] tokens

let parse_hunk_new_start line =
  (* Format: @@ -a,b +c,d @@ ... *)
  match index_sub ~needle:" +" line with
  | None -> None
  | Some idx ->
      let start = idx + 2 in
      let len = String.length line in
      let rec scan i =
        if i < len && line.[i] >= '0' && line.[i] <= '9' then scan (i + 1)
        else i
      in
      let end_i = scan start in
      if end_i > start then
        Some (int_of_string (String.sub line start (end_i - start)))
      else None

let scan_unified_diff ?(config = Config.default) ~policy ~ignores diff_text =
  let lines = Platform.split_lines diff_text in
  let cur_file = ref None in
  let cur_line = ref 0 in
  let acc = ref [] in
  let scanned_bytes = ref 0 in
  List.iter
    (fun line ->
      if starts_with ~prefix:"+++ b/" line then
        let rel =
          Platform.normalize_rel_path
            (String.sub line 6 (String.length line - 6))
        in
        cur_file := Some rel
      else if starts_with ~prefix:"+++ /dev/null" line then cur_file := None
      else if starts_with ~prefix:"@@ " line then (
        match parse_hunk_new_start line with
        | Some n -> cur_line := n
        | None -> ())
      else if
        String.length line > 0
        && line.[0] = '+'
        && not (starts_with ~prefix:"+++ " line)
      then (
        let content = String.sub line 1 (String.length line - 1) in
        scanned_bytes := !scanned_bytes + String.length content + 1;
        (match !cur_file with
        | Some rel when not (Policy.is_path_ignored ignores rel) ->
            let fs =
              Rules.scan_line ~config ~policy ~ignores ~rel_path:rel
                ~display_path:rel ~line_no:!cur_line content
            in
            acc := List.rev_append fs !acc
        | _ -> ());
        incr cur_line))
    lines;
  (List.rev !acc, !scanned_bytes)

let git_staged_scan ?(config = Config.default) ~policy repo_dir :
    (scan_result, string) result =
  let t0 = Unix.gettimeofday () in
  match find_git () with
  | Error e -> Error e
  | Ok git -> (
      match
        run_git ~git ~repo_dir [ "rev-parse"; "--show-toplevel" ]
      with
      | Error e -> Error e
      | Ok (code, _, err) when code <> 0 ->
          Error
            (Printf.sprintf "Not a git repository (%s): %s" repo_dir
               (String.trim err))
      | Ok (_, top_out, _) ->
          let root = String.trim top_out in
          let ignores =
            Policy.merge_config_ignores (Policy.load_ignore_for_root root) config
          in
          let findings = ref [] in
          let add_all fs = findings := List.rev_append fs !findings in
          (* 1. Author identity hygiene *)
          add_all (check_git_identity ~config ~policy ~git ~repo_dir:root);
          (* 2. Staged filenames *)
          let staged_files =
            match
              run_git ~git ~repo_dir:root
                [ "diff"; "--cached"; "--name-status"; "-z" ]
            with
            | Ok (0, out, _) -> parse_staged_name_status out
            | _ -> []
          in
          let active_staged =
            List.filter_map
              (fun (status, path) ->
                if status <> "" && status.[0] = 'D' then None
                else Some (Platform.normalize_rel_path path))
              staged_files
          in
          List.iter
            (fun rel ->
              if not (Policy.is_path_ignored ignores rel) then
                let pfs =
                  Rules.check_path ~config ~policy ~rel_path:rel
                    ~display_path:rel ()
                in
                let pfs =
                  List.filter
                    (fun f ->
                      not
                        (Policy.is_rule_ignored ignores ~rule_id:f.rule_id rel))
                    pfs
                in
                add_all pfs)
            active_staged;
          (* 3. Untracked sensitive/agent files *)
          let untracked =
            match
              run_git ~git ~repo_dir:root
                [ "ls-files"; "--others"; "--exclude-standard"; "-z" ]
            with
            | Ok (0, out, _) ->
                parse_nul_tokens out
                |> List.filter (fun s -> s <> "")
                |> List.map Platform.normalize_rel_path
            | _ -> []
          in
          if Policy.is_rule_enabled_for_policy ~config policy "GIT-002" then
            List.iter
              (fun rel ->
                if not (Policy.is_path_ignored ignores rel) then
                  let pfs =
                    Rules.check_path ~config ~policy ~rel_path:rel
                      ~display_path:rel ()
                  in
                  List.iter
                    (fun f ->
                      if
                        not
                          (Policy.is_rule_ignored ignores ~rule_id:"GIT-002" rel)
                      then
                        add_all
                          [
                            {
                              rule_id = "GIT-002";
                              severity = Sev_warning;
                              category = GitHygiene;
                              message =
                                Printf.sprintf
                                  "Untracked sensitive file in worktree: %s"
                                  f.message;
                              location = f.location;
                              snippet = f.snippet;
                            };
                          ])
                    pfs)
              untracked;
          (* 4. Staged unified diff lines *)
          let diff_bytes = ref 0 in
          (match
             run_git ~git ~repo_dir:root
               [ "diff"; "--cached"; "--unified=0"; "--no-color" ]
           with
          | Ok (0, diff_out, _) ->
              let dfs, b =
                scan_unified_diff ~config ~policy ~ignores diff_out
              in
              diff_bytes := b;
              add_all dfs
          | _ -> ());
          (* 5. Staged binary blobs *)
          let bin_paths =
            match
              run_git ~git ~repo_dir:root
                [ "diff"; "--cached"; "--numstat"; "-z" ]
            with
            | Ok (0, out, _) ->
                parse_staged_binary_numstat out
                |> List.map Platform.normalize_rel_path
            | _ -> []
          in
          let bin_count = ref 0 in
          let arc_count = ref 0 in
          List.iter
            (fun rel ->
              if
                List.mem rel active_staged
                && not (Policy.is_path_ignored ignores rel)
              then (
                match run_git_bytes ~git ~repo_dir:root [ "show"; ":" ^ rel ] with
                | Ok raw_bytes ->
                    let out =
                      Artifact.scan_bytes ~config ~policy ~ignores ~rel_path:rel
                        ~display_path:rel raw_bytes
                    in
                    diff_bytes := !diff_bytes + out.bytes_scanned;
                    bin_count := !bin_count + out.binaries_scanned;
                    arc_count := !arc_count + out.archives_scanned;
                    add_all out.findings
                | Error _ -> ()))
            bin_paths;
          (* 6. License audit if LICENSE or README is staged *)
          let touches_license_or_readme =
            List.exists
              (fun rel ->
                let b = String.lowercase_ascii (Platform.posix_basename rel) in
                starts_with ~prefix:"license" b
                || starts_with ~prefix:"copying" b
                || starts_with ~prefix:"readme" b)
              active_staged
          in
          if touches_license_or_readme then (
            let rep = License.audit_repo ~config ~policy root in
            add_all rep.findings);
          let elapsed_ms = (Unix.gettimeofday () -. t0) *. 1000.0 in
          Ok
            {
              policy;
              findings = dedup_and_sort_findings !findings;
              stats =
                {
                  files_scanned = List.length active_staged;
                  bytes_scanned = !diff_bytes;
                  binaries_scanned = !bin_count;
                  archives_scanned = !arc_count;
                  domains_used = 1;
                  elapsed_ms;
                };
            })

let check_commit_msg ?(config = Config.default) ~policy msg_file :
    (scan_result, string) result =
  let t0 = Unix.gettimeofday () in
  if not (Sys.file_exists msg_file) then
    Error (Printf.sprintf "Commit message file not found: %s" msg_file)
  else
    let content = License.read_file_string msg_file in
    let raw_lines = Platform.split_lines (Platform.strip_utf8_bom content) in
    let scissor = "# ------------------------ >8 ------------------------" in
    let findings = ref [] in
    let non_empty_lines = ref 0 in
    let rec loop line_no = function
      | [] -> ()
      | line :: rest ->
          if starts_with ~prefix:scissor line then ()
          else if String.length line > 0 && line.[0] = '#' then
            loop (line_no + 1) rest
          else (
            if String.trim line <> "" then incr non_empty_lines;
            let fs =
              Rules.scan_line ~config ~policy ~ignores:Policy.empty_ignore
                ~rel_path:msg_file ~display_path:msg_file ~line_no line
            in
            findings := List.rev_append fs !findings;
            loop (line_no + 1) rest)
    in
    loop 1 raw_lines;
    if
      !non_empty_lines = 0
      && Policy.is_rule_enabled_for_policy ~config policy "GIT-003"
    then
      findings :=
        {
          rule_id = "GIT-003";
          severity = Sev_error;
          category = GitHygiene;
          message = "Commit message is empty after removing comment lines";
          location =
            { file = msg_file; line = Some 1; column = None; member = None };
          snippet = None;
        }
        :: !findings;
    let elapsed_ms = (Unix.gettimeofday () -. t0) *. 1000.0 in
    Ok
      {
        policy;
        findings = dedup_and_sort_findings !findings;
        stats =
          {
            files_scanned = 1;
            bytes_scanned = String.length content;
            binaries_scanned = 0;
            archives_scanned = 0;
            domains_used = 1;
            elapsed_ms;
          };
      }

let pre_commit_hook_script =
  "#!/bin/sh\n\
   # airlock-managed-hook\n\
   set -eu\n\
   if ! command -v airlock >/dev/null 2>&1; then\n\
   \  echo \"airlock: command not found in PATH\" >&2\n\
   \  exit 1\n\
   fi\n\
   exec airlock staged .\n"

let commit_msg_hook_script =
  "#!/bin/sh\n\
   # airlock-managed-hook\n\
   set -eu\n\
   if ! command -v airlock >/dev/null 2>&1; then\n\
   \  echo \"airlock: command not found in PATH\" >&2\n\
   \  exit 1\n\
   fi\n\
   exec airlock commit-msg \"$1\"\n"

let write_hook_file ~hook_path ~content =
  let backup_note = ref None in
  if Sys.file_exists hook_path then (
    let existing = License.read_file_string hook_path in
    if not (contains_sub ~needle:"# airlock-managed-hook" existing) then (
      let bak = hook_path ^ ".pre-airlock.bak" in
      if Sys.file_exists bak then
        (try Unix.unlink bak with Unix.Unix_error _ -> ());
      Sys.rename hook_path bak;
      backup_note := Some bak));
  let oc = open_out_bin hook_path in
  Fun.protect
    ~finally:(fun () -> close_out_noerr oc)
    (fun () -> output_string oc content);
  Platform.chmod_exec hook_path;
  !backup_note

let install_hooks repo_dir : (string list, string) result =
  match find_git () with
  | Error e -> Error e
  | Ok git -> (
      match run_git ~git ~repo_dir [ "rev-parse"; "--git-path"; "hooks" ] with
      | Error e -> Error e
      | Ok (code, _, err) when code <> 0 ->
          Error
            (Printf.sprintf "Not a git repository (%s): %s" repo_dir
               (String.trim err))
      | Ok (_, hooks_rel, _) ->
          let hooks_trimmed = String.trim hooks_rel in
          let hooks_dir =
            if Filename.is_relative hooks_trimmed then
              Filename.concat repo_dir hooks_trimmed
            else hooks_trimmed
          in
          Platform.mkdir_p hooks_dir;
          let pre_path = Filename.concat hooks_dir "pre-commit" in
          let msg_path = Filename.concat hooks_dir "commit-msg" in
          let b1 =
            write_hook_file ~hook_path:pre_path ~content:pre_commit_hook_script
          in
          let b2 =
            write_hook_file ~hook_path:msg_path ~content:commit_msg_hook_script
          in
          let notes = ref [ pre_path; msg_path ] in
          (match b1 with
          | Some b -> notes := !notes @ [ "backed up existing pre-commit to " ^ b ]
          | None -> ());
          (match b2 with
          | Some b -> notes := !notes @ [ "backed up existing commit-msg to " ^ b ]
          | None -> ());
          Ok !notes)
