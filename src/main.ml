open Types

type cli_opts = {
  policy_name : string option;
  jobs : int;
  format : output_format;
  strict : bool option;
  config_path : string option;
  no_config : bool;
  disable_rules : string list;
  enable_rules : string list;
  forbid_terms : string list;
  forbid_files : string list;
  allow_email_domains : string list;
  ignore_paths : string list;
  repo : string option;
  repo_dir : string option;
  patch_path : string option;
  positionals : string list;
}

let usage_text =
  Printf.sprintf
    "airlock %s — multicore pre-commit and release artifact hygiene gate\n\n\
     Usage:\n\
    \  airlock scan <path...> [options]\n\
    \  airlock staged [repo-dir] [options]\n\
    \  airlock pr <num | base..head | --patch file> [options]\n\
    \  airlock commit-msg <msg-file> [options]\n\
    \  airlock artifact <file...> [options]\n\
    \  airlock license <repo-dir> [options]\n\
    \  airlock install-hook <repo-dir>\n\
    \  airlock self-test\n\n\
     Options:\n\
    \  --policy <name>                         Built-in (global|permissive|cleanroom) or [profiles.<name>]\n\
    \  --config <path>                         Config TOML file (or AIRLOCK_CONFIG)\n\
    \  --no-config                             Ignore auto-discovered config files\n\
    \  --disable-rule <RULE-ID>                Disable a rule (repeatable)\n\
    \  --enable-rule <RULE-ID>                 Enable a rule (repeatable)\n\
    \  --forbid-term <text>                    Add forbidden substring (CUST-001)\n\
    \  --forbid-file <pattern>                 Add forbidden path pattern (CUST-002)\n\
    \  --allow-email-domain <domain>           Allowlist email domain (PII-001/GIT-001)\n\
    \  --ignore <glob>                         Ignore matching path glob (repeatable)\n\
    \  --repo <owner/name>                     GitHub repository for 'airlock pr <num>'\n\
    \  --repo-dir <dir>                        Local git directory for 'airlock pr' (default: .)\n\
    \  --patch <file>                          Offline unified diff file for 'airlock pr'\n\
    \  --jobs <N>                              Worker domains (default: %d)\n\
    \  --format <text|json|sarif>              Output format (default: text)\n\
    \  --strict                                Treat warnings as blocking errors\n\
    \  -h, --help                              Show this help\n\
    \  -v, --version                           Show version\n"
    version (Policy.default_domains ())

let split_eq arg =
  match String.index_opt arg '=' with
  | None -> (arg, None)
  | Some idx ->
      ( String.sub arg 0 idx,
        Some (String.sub arg (idx + 1) (String.length arg - idx - 1)) )

let parse_opts args : (cli_opts, string) result =
  let policy_name = ref None in
  let jobs = ref (Policy.default_domains ()) in
  let format = ref Text in
  let strict = ref None in
  let config_path = ref None in
  let no_config = ref false in
  let disable_rules = ref [] in
  let enable_rules = ref [] in
  let forbid_terms = ref [] in
  let forbid_files = ref [] in
  let allow_email_domains = ref [] in
  let ignore_paths = ref [] in
  let repo = ref None in
  let repo_dir = ref None in
  let patch_path = ref None in
  let pos = ref [] in
  let rec loop = function
    | [] ->
        Ok
          {
            policy_name = !policy_name;
            jobs = !jobs;
            format = !format;
            strict = !strict;
            config_path = !config_path;
            no_config = !no_config;
            disable_rules = List.rev !disable_rules;
            enable_rules = List.rev !enable_rules;
            forbid_terms = List.rev !forbid_terms;
            forbid_files = List.rev !forbid_files;
            allow_email_domains = List.rev !allow_email_domains;
            ignore_paths = List.rev !ignore_paths;
            repo = !repo;
            repo_dir = !repo_dir;
            patch_path = !patch_path;
            positionals = List.rev !pos;
          }
    | "--" :: rest ->
        pos := List.rev_append rest !pos;
        loop []
    | "--strict" :: rest ->
        strict := Some true;
        loop rest
    | "--no-config" :: rest ->
        no_config := true;
        loop rest
    | arg :: rest when starts_with ~prefix:"--" arg -> (
        let flag, inline_val = split_eq arg in
        let take_val () =
          match inline_val with
          | Some v -> Ok (v, rest)
          | None -> (
              match rest with
              | v :: tl -> Ok (v, tl)
              | [] -> Error (Printf.sprintf "Missing value for %s" flag))
        in
        match flag with
        | "--policy" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                let name = String.trim v in
                if name = "" then
                  Error "Empty value for --policy"
                else (
                  policy_name := Some name;
                  loop tl))
        | "--config" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                config_path := Some v;
                loop tl)
        | "--disable-rule" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                disable_rules := v :: !disable_rules;
                loop tl)
        | "--enable-rule" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                enable_rules := v :: !enable_rules;
                loop tl)
        | "--forbid-term" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                forbid_terms := v :: !forbid_terms;
                loop tl)
        | "--forbid-file" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                forbid_files := v :: !forbid_files;
                loop tl)
        | "--allow-email-domain" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                allow_email_domains := v :: !allow_email_domains;
                loop tl)
        | "--ignore" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                ignore_paths := v :: !ignore_paths;
                loop tl)
        | "--repo" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                repo := Some v;
                loop tl)
        | "--repo-dir" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                repo_dir := Some v;
                loop tl)
        | "--patch" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) ->
                patch_path := Some v;
                loop tl)
        | "--jobs" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) -> (
                match int_of_string_opt v with
                | Some n when n >= 1 ->
                    jobs := n;
                    loop tl
                | _ ->
                    Error
                      (Printf.sprintf "Invalid --jobs value '%s' (expected >= 1)"
                         v)))
        | "--format" -> (
            match take_val () with
            | Error e -> Error e
            | Ok (v, tl) -> (
                match output_format_of_string v with
                | Some fmt ->
                    format := fmt;
                    loop tl
                | None ->
                    Error
                      (Printf.sprintf
                         "Unknown format '%s' (expected text, json, or sarif)"
                         v)))
        | "--help" ->
            print_string usage_text;
            exit 0
        | "--version" ->
            Printf.printf "airlock %s\n" version;
            exit 0
        | _ -> Error (Printf.sprintf "Unknown option: %s" flag))
    | "-h" :: _ ->
        print_string usage_text;
        exit 0
    | "-v" :: _ ->
        Printf.printf "airlock %s\n" version;
        exit 0
    | "-j" :: v :: rest -> (
        match int_of_string_opt v with
        | Some n when n >= 1 ->
            jobs := n;
            loop rest
        | _ -> Error (Printf.sprintf "Invalid -j value '%s'" v))
    | arg :: rest ->
        pos := arg :: !pos;
        loop rest
  in
  loop args

let fail_cli msg =
  Printf.eprintf "airlock: %s\n%!" msg;
  exit 2

let resolve_effective_config ~opts ?repo_root () =
  match
    Config.load_effective ?explicit_path:opts.config_path
      ~no_config:opts.no_config ?repo_root ()
  with
  | Error e -> Error e
  | Ok base ->
      let profile_res =
        match opts.policy_name with
        | None -> Ok (base, None)
        | Some raw -> (
            match policy_of_string raw with
            | Some p -> Ok (base, Some p)
            | None -> (
                match Config.find_profile base raw with
                | Some prof -> Ok (Config.merge base prof, prof.policy)
                | None ->
                    Error
                      (Printf.sprintf
                         "Unknown policy '%s' (expected global, permissive, \
                          cleanroom, or a configured [profiles.%s])"
                         raw
                         (String.lowercase_ascii (String.trim raw)))))
      in
      match profile_res with
      | Error e -> Error e
      | Ok (merged_base, chosen_policy) ->
          let cli_overlay =
            {
              Config.default with
              policy = chosen_policy;
              strict = opts.strict;
              disable_rules = opts.disable_rules;
              enable_rules = opts.enable_rules;
              ignore_paths = opts.ignore_paths;
              allow_email_domains = opts.allow_email_domains;
              forbidden_terms = opts.forbid_terms;
              forbidden_files = opts.forbid_files;
            }
          in
          let cfg = Config.merge merged_base cli_overlay in
          let eff_policy = Option.value cfg.policy ~default:Global in
          let eff_strict = Option.value cfg.strict ~default:false in
          Ok (cfg, eff_policy, eff_strict)

let repo_root_for_target target =
  if Sys.file_exists target && Sys.is_directory target then Some target
  else if Sys.file_exists target then Some (Filename.dirname target)
  else None

let finish_scan_result ~opts ~strict res =
  print_string (Render.render_scan ~format:opts.format res);
  if has_blocking_findings ~strict res.findings then exit 1 else exit 0

let () =
  let argv = Array.to_list Sys.argv in
  match argv with
  | [] | [ _ ] ->
      print_string usage_text;
      exit 0
  | _ :: ("-h" | "--help" | "help") :: _ ->
      print_string usage_text;
      exit 0
  | _ :: ("-v" | "--version" | "version") :: _ ->
      Printf.printf "airlock %s\n" version;
      exit 0
  | _ :: "self-test" :: _ ->
      if Tests.run_all () then exit 0 else exit 1
  | _ :: "scan" :: rest -> (
      match parse_opts rest with
      | Error e -> fail_cli e
      | Ok opts ->
          let targets =
            if opts.positionals = [] then [ "." ] else opts.positionals
          in
          let repo_root =
            match targets with
            | [ t ] -> repo_root_for_target t
            | _ -> None
          in
          (match resolve_effective_config ~opts ?repo_root () with
          | Error e -> fail_cli e
          | Ok (config, policy, strict) -> (
              match
                Scanner.scan_paths ~config ~policy ~jobs:opts.jobs targets
              with
              | Ok res -> finish_scan_result ~opts ~strict res
              | Error e -> fail_cli e)))
  | _ :: "staged" :: rest -> (
      match parse_opts rest with
      | Error e -> fail_cli e
      | Ok opts ->
          let repo_dir =
            match opts.positionals with
            | [] -> "."
            | [ d ] -> d
            | _ -> fail_cli "staged accepts at most one repository directory"
          in
          (match resolve_effective_config ~opts ~repo_root:repo_dir () with
          | Error e -> fail_cli e
          | Ok (config, policy, strict) -> (
              match Git.git_staged_scan ~config ~policy repo_dir with
              | Ok res -> finish_scan_result ~opts ~strict res
              | Error e -> fail_cli e)))
  | _ :: "pr" :: rest -> (
      match parse_opts rest with
      | Error e -> fail_cli e
      | Ok opts ->
          let repo_dir = Option.value opts.repo_dir ~default:"." in
          let split_range spec =
            match index_sub ~needle:"..." spec with
            | Some idx ->
                Some
                  ( String.sub spec 0 idx,
                    String.sub spec (idx + 3) (String.length spec - idx - 3) )
            | None -> (
                match index_sub ~needle:".." spec with
                | Some idx ->
                    Some
                      ( String.sub spec 0 idx,
                        String.sub spec (idx + 2) (String.length spec - idx - 2)
                      )
                | None -> None)
          in
          (match resolve_effective_config ~opts ~repo_root:repo_dir () with
          | Error e -> fail_cli e
          | Ok (config, policy, strict) ->
              let scan_res =
                match (opts.patch_path, opts.positionals) with
                | Some p, [] ->
                    Pr.scan_patch_file ~config ~policy ~patch_path:p ~repo_dir ()
                | Some _, _ ->
                    Error "pr --patch does not accept positional targets"
                | None, [ target ] -> (
                    match split_range target with
                    | Some (base_ref, head_ref) ->
                        Pr.scan_local_range ~config ~policy ~repo_dir ~base_ref
                          ~head_ref ()
                    | None ->
                        Pr.scan_github_pr ~config ~policy ~pr_number:target
                          ?repo:opts.repo ~repo_dir ())
                | None, [] ->
                    Error
                      "pr requires <pr-number>, <base>..<head>, or --patch <file>"
                | None, _ -> Error "pr accepts at most one target"
              in
              (match scan_res with
              | Ok res -> finish_scan_result ~opts ~strict res
              | Error e -> fail_cli e)))
  | _ :: "commit-msg" :: rest -> (
      match parse_opts rest with
      | Error e -> fail_cli e
      | Ok opts -> (
          match opts.positionals with
          | [ msg_file ] -> (
              let repo_root = Some "." in
              match resolve_effective_config ~opts ?repo_root () with
              | Error e -> fail_cli e
              | Ok (config, policy, strict) -> (
                  match Git.check_commit_msg ~config ~policy msg_file with
                  | Ok res -> finish_scan_result ~opts ~strict res
                  | Error e -> fail_cli e))
          | _ -> fail_cli "commit-msg requires exactly one message file path"))
  | _ :: "artifact" :: rest -> (
      match parse_opts rest with
      | Error e -> fail_cli e
      | Ok opts ->
          if opts.positionals = [] then
            fail_cli "artifact requires at least one file path"
          else
            let repo_root =
              match opts.positionals with
              | [ t ] -> repo_root_for_target t
              | _ -> None
            in
            (match resolve_effective_config ~opts ?repo_root () with
            | Error e -> fail_cli e
            | Ok (config, policy, strict) -> (
                match
                  Scanner.scan_artifacts ~config ~policy ~jobs:opts.jobs
                    opts.positionals
                with
                | Ok res -> finish_scan_result ~opts ~strict res
                | Error e -> fail_cli e)))
  | _ :: "license" :: rest -> (
      match parse_opts rest with
      | Error e -> fail_cli e
      | Ok opts ->
          let repo_dir =
            match opts.positionals with
            | [] -> "."
            | [ d ] -> d
            | _ -> fail_cli "license accepts at most one repository directory"
          in
          if not (Sys.file_exists repo_dir && Sys.is_directory repo_dir) then
            fail_cli (Printf.sprintf "Directory not found: %s" repo_dir)
          else
            (match resolve_effective_config ~opts ~repo_root:repo_dir () with
            | Error e -> fail_cli e
            | Ok (config, policy, strict) ->
                let rep = License.audit_repo ~config ~policy repo_dir in
                print_string
                  (Render.render_license ~format:opts.format ~policy rep);
                if has_blocking_findings ~strict rep.findings then exit 1
                else exit 0))
  | _ :: "install-hook" :: rest -> (
      match parse_opts rest with
      | Error e -> fail_cli e
      | Ok opts ->
          let repo_dir =
            match opts.positionals with
            | [] -> "."
            | [ d ] -> d
            | _ ->
                fail_cli
                  "install-hook accepts at most one repository directory"
          in
          (match Git.install_hooks repo_dir with
          | Ok notes ->
              Printf.printf "Installed airlock git hooks in %s:\n" repo_dir;
              List.iter (fun n -> Printf.printf "  %s\n" n) notes;
              exit 0
          | Error e -> fail_cli e))
  | _ :: cmd :: _ ->
      fail_cli
        (Printf.sprintf "Unknown subcommand '%s' (run 'airlock --help')" cmd)
