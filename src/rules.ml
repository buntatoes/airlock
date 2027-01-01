open Types

type rule_meta = {
  id : string;
  name : string;
  default_severity : severity;
  category : category;
  description : string;
}

let all_rules : rule_meta list =
  [
    {
      id = "PATH-001";
      name = "LocalHomePath";
      default_severity = Sev_error;
      category = LocalPath;
      description =
        "Detects hardcoded local user home directory paths in source, configs, \
         or binaries.";
    };
    {
      id = "PII-001";
      name = "PersonalEmail";
      default_severity = Sev_error;
      category = Pii;
      description =
        "Detects non-allowlisted email addresses that may expose personal \
         contact details.";
    };
    {
      id = "PII-002";
      name = "SocialSecurityNumber";
      default_severity = Sev_error;
      category = Pii;
      description =
        "Detects formatted US Social Security Numbers (AAA-GG-SSSS).";
    };
    {
      id = "PII-003";
      name = "PhoneNumber";
      default_severity = Sev_warning;
      category = Pii;
      description =
        "Detects formatted personal or international phone numbers.";
    };
    {
      id = "PII-004";
      name = "PaymentCardNumber";
      default_severity = Sev_error;
      category = Pii;
      description =
        "Detects Luhn-valid formatted payment card numbers.";
    };
    {
      id = "NET-001";
      name = "HardcodedIPv4";
      default_severity = Sev_error;
      category = Network;
      description =
        "Detects hardcoded private or non-documentation IPv4 addresses.";
    };
    {
      id = "NET-002";
      name = "HardwareMacAddress";
      default_severity = Sev_warning;
      category = Network;
      description =
        "Detects hardcoded unicast hardware MAC addresses.";
    };
    {
      id = "SEC-001";
      name = "PrivateKeyBlock";
      default_severity = Sev_error;
      category = Secret;
      description = "Detects PEM/OpenSSH/PGP private key headers.";
    };
    {
      id = "SEC-002";
      name = "GitHubToken";
      default_severity = Sev_error;
      category = Secret;
      description = "Detects GitHub personal, OAuth, or fine-grained tokens.";
    };
    {
      id = "SEC-003";
      name = "AwsAccessKey";
      default_severity = Sev_error;
      category = Secret;
      description = "Detects AWS access key identifiers.";
    };
    {
      id = "SEC-004";
      name = "ApiToken";
      default_severity = Sev_error;
      category = Secret;
      description = "Detects cloud, payment, chat, or package registry API keys.";
    };
    {
      id = "SEC-005";
      name = "HardcodedCredential";
      default_severity = Sev_error;
      category = Secret;
      description =
        "Detects hardcoded secret, password, or token literal assignments.";
    };
    {
      id = "SEC-006";
      name = "CredentialInUrl";
      default_severity = Sev_error;
      category = Secret;
      description = "Detects embedded username/password credentials in URLs.";
    };
    {
      id = "SEC-007";
      name = "JsonWebToken";
      default_severity = Sev_error;
      category = Secret;
      description = "Detects signed JSON Web Tokens (JWTs).";
    };
    {
      id = "SEC-008";
      name = "WebhookSecretUrl";
      default_severity = Sev_error;
      category = Secret;
      description =
        "Detects Discord, Slack, and similar webhook URLs containing secret \
         tokens.";
    };
    {
      id = "SEC-009";
      name = "AuthHeaderToken";
      default_severity = Sev_error;
      category = Secret;
      description =
        "Detects hardcoded Bearer or Basic Authorization header credentials.";
    };
    {
      id = "SEC-010";
      name = "HighEntropySecret";
      default_severity = Sev_warning;
      category = Secret;
      description =
        "Detects high-entropy literal values assigned to secret-like \
         identifiers.";
    };
    {
      id = "AGENT-001";
      name = "ForbiddenAgentOrSecretFile";
      default_severity = Sev_error;
      category = AgentArtifact;
      description =
        "Detects local agent configuration directories/files, environment \
         secret files, or private key files.";
    };
    {
      id = "AI-001";
      name = "AiMetaCommentary";
      default_severity = Sev_error;
      category = AiMeta;
      description =
        "Detects AI attribution trailers, generated-by notices, or prompt \
         scratchpad markers.";
    };
    {
      id = "SDK-001";
      name = "ProprietarySdkFile";
      default_severity = Sev_error;
      category = ProprietarySdk;
      description =
        "Detects configured proprietary third-party SDK library or header \
         files (sdk_files).";
    };
    {
      id = "SDK-002";
      name = "ProprietarySdkMarker";
      default_severity = Sev_error;
      category = ProprietarySdk;
      description =
        "Detects configured proprietary third-party SDK symbols, headers, or \
         identifiers (sdk_markers).";
    };
    {
      id = "LIC-001";
      name = "MissingLicenseFile";
      default_severity = Sev_error;
      category = License;
      description = "Repository root is missing a LICENSE file.";
    };
    {
      id = "LIC-002";
      name = "MissingLicenseBadge";
      default_severity = Sev_warning;
      category = License;
      description = "README.md is missing a license badge.";
    };
    {
      id = "LIC-003";
      name = "LicenseBadgeMismatch";
      default_severity = Sev_error;
      category = License;
      description =
        "README.md license badge does not match the detected LICENSE file.";
    };
    {
      id = "LIC-004";
      name = "NonPermissiveRepoLicense";
      default_severity = Sev_error;
      category = License;
      description =
        "Repository license is not OSI-permissive under the permissive policy.";
    };
    {
      id = "LIC-PERM-001";
      name = "NonPermissiveLicenseReference";
      default_severity = Sev_error;
      category = License;
      description =
        "Detects references to non-OSI-permissive licenses under the \
         permissive policy.";
    };
    {
      id = "CLEAN-001";
      name = "CleanroomForbiddenHeader";
      default_severity = Sev_error;
      category = LegacyCompat;
      description =
        "Detects configured forbidden headers or boilerplate markers under the \
         cleanroom policy (cleanroom_headers).";
    };
    {
      id = "CLEAN-002";
      name = "CleanroomForbiddenMarker";
      default_severity = Sev_error;
      category = ProprietarySdk;
      description =
        "Detects configured forbidden binary or runtime markers under the \
         cleanroom policy (cleanroom_markers).";
    };
    {
      id = "CUST-001";
      name = "CustomForbiddenTerm";
      default_severity = Sev_error;
      category = Custom;
      description =
        "Detects user- or repository-configured forbidden terms \
         (forbidden_terms / --forbid-term).";
    };
    {
      id = "CUST-002";
      name = "CustomForbiddenFile";
      default_severity = Sev_error;
      category = Custom;
      description =
        "Detects user- or repository-configured forbidden filenames or path \
         fragments (forbidden_files / --forbid-file).";
    };
    {
      id = "GIT-001";
      name = "PersonalGitAuthorEmail";
      default_severity = Sev_warning;
      category = GitHygiene;
      description =
        "Git author email appears to be a personal non-noreply address.";
    };
    {
      id = "GIT-002";
      name = "UntrackedSensitiveFile";
      default_severity = Sev_warning;
      category = GitHygiene;
      description =
        "Untracked sensitive or agent configuration file present in worktree.";
    };
    {
      id = "GIT-003";
      name = "EmptyCommitMessage";
      default_severity = Sev_error;
      category = GitHygiene;
      description = "Commit message is empty after stripping comments.";
    };
    {
      id = "ART-001";
      name = "UnsafeArchiveMemberPath";
      default_severity = Sev_error;
      category = BinaryLeak;
      description =
        "Archive contains path traversal or absolute path entries.";
    };
    {
      id = "PR-001";
      name = "HiddenOrBidiBytes";
      default_severity = Sev_error;
      category = PrSecurity;
      description =
        "Detects Trojan Source bidi overrides, zero-width characters, NUL, \
         or unexpected control bytes in PR diffs.";
    };
    {
      id = "PR-002";
      name = "PrExecOrDynamicLoad";
      default_severity = Sev_warning;
      category = PrSecurity;
      description =
        "Highlights added shell, exec, eval, dynamic-loading, ptrace, or \
         network-client calls for manual review.";
    };
    {
      id = "PR-003";
      name = "PrDownloadExecOrEncodedPayload";
      default_severity = Sev_error;
      category = PrSecurity;
      description =
        "Detects download-and-execute pipelines, encoded-payload execution, \
         reverse-shell idioms, or hex shellcode blobs.";
    };
    {
      id = "PR-004";
      name = "PrSensitiveBuildOrCiFile";
      default_severity = Sev_warning;
      category = PrSecurity;
      description =
        "Flags edits to CI workflows, installers, git hooks, build scripts, \
         or package manifests for manual review.";
    };
    {
      id = "PR-005";
      name = "PrWorkflowPermissionOrInjection";
      default_severity = Sev_error;
      category = PrSecurity;
      description =
        "Detects risky CI workflow triggers, broad token permissions, \
         unpinned actions, or event interpolation inside run steps.";
    };
    {
      id = "PR-006";
      name = "PrBinaryOrExecutableChange";
      default_severity = Sev_warning;
      category = PrSecurity;
      description =
        "Flags added or modified binary blobs, archives, symlinks, or \
         executable file mode changes.";
    };
    {
      id = "PR-007";
      name = "PrObfuscationOrExfilIndicator";
      default_severity = Sev_warning;
      category = PrSecurity;
      description =
        "Flags suspicious paste/tunnel endpoints, risky traversal paths, or \
         long opaque encoded blobs.";
    };
    {
      id = "PR-008";
      name = "PrReplayedIdenticalFile";
      default_severity = Sev_info;
      category = GitHygiene;
      description =
        "Notes files in a PR diff that are byte-for-byte identical to the \
         base ref.";
    };
  ]

let is_alpha c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
let is_digit c = c >= '0' && c <= '9'
let is_alnum c = is_alpha c || is_digit c
let is_word_char c = is_alnum c || c = '_'
let is_token_char c = is_alnum c || c = '_' || c = '-'
let is_user_char c = is_alnum c || c = '.' || c = '_' || c = '-'

let is_email_local_char c =
  is_alnum c || c = '.' || c = '_' || c = '%' || c = '+' || c = '-'

let is_domain_char c = is_alnum c || c = '.' || c = '-'

let make_finding ~rule_id ~severity ~category ~message ~file ?line ?column
    ?member ?snippet () =
  {
    rule_id;
    severity;
    category;
    message;
    location = { file; line; column; member };
    snippet;
  }

(* --- Path / Filename Rules --- *)

let forbidden_dir_segments () =
  [
    lit [ ".gem"; "ini" ];
    lit [ ".ag"; "ent" ];
    lit [ ".ag"; "ents" ];
    lit [ ".cur"; "sor" ];
  ]

let forbidden_basenames () =
  [
    lit [ "gem"; "ini.md" ];
    lit [ "age"; "nts.md" ];
    lit [ "cla"; "ude.md" ];
    lit [ ".cur"; "sorrules" ];
    lit [ ".en"; "v" ];
    lit [ ".en"; "v.local" ];
    lit [ ".en"; "v.production" ];
    lit [ ".en"; "v.development" ];
    lit [ ".en"; "v.secret" ];
    lit [ ".en"; "v.staging" ];
    lit [ ".en"; "v.test.local" ];
    lit [ ".net"; "rc" ];
    lit [ ".pyp"; "irc" ];
    lit [ ".npm"; "rc" ];
    lit [ "id_"; "rsa" ];
    lit [ "id_"; "ed25519" ];
    lit [ "id_"; "ed25519_sk" ];
    lit [ "id_"; "ecdsa" ];
    lit [ "id_"; "ecdsa_sk" ];
    lit [ "id_"; "dsa" ];
  ]

let forbidden_secret_extensions () =
  [ lit [ ".pe"; "m" ]; lit [ ".p1"; "2" ]; lit [ ".pf"; "x" ] ]

let is_env_template base_lower =
  ends_with ~suffix:".example" base_lower
  || ends_with ~suffix:".sample" base_lower
  || ends_with ~suffix:".template" base_lower

let match_path_fragment ~lower_norm ~base_lower raw =
  let frag = String.lowercase_ascii (String.trim raw) in
  frag <> ""
  && (contains_sub ~needle:frag base_lower
     || contains_sub ~needle:frag lower_norm
     || Policy.match_ignore_pattern frag lower_norm)

let check_path ?(config = Config.default) ~policy ~rel_path ~display_path ?member
    () =
  let norm = Policy.normalize_rel_path rel_path in
  let lower_norm = String.lowercase_ascii norm in
  let segments = String.split_on_char '/' lower_norm in
  let base = Platform.posix_basename lower_norm in
  let acc = ref [] in
  let add f =
    if Policy.is_rule_enabled_for_policy ~config policy f.rule_id then
      acc := f :: !acc
  in
  (* Forbidden agent directories *)
  let bad_dirs = forbidden_dir_segments () in
  if List.exists (fun seg -> List.mem seg bad_dirs) segments then
    add
      (make_finding ~rule_id:"AGENT-001" ~severity:Sev_error
         ~category:AgentArtifact
         ~message:"Forbidden local agent or secret directory in repository path"
         ~file:display_path ?member ~snippet:norm ());
  (* Forbidden agent/secret files *)
  let bad_bases = forbidden_basenames () in
  let bad_exts = forbidden_secret_extensions () in
  if
    (not (is_env_template base))
    && (List.mem base bad_bases
       || List.exists (fun ext -> ends_with ~suffix:ext base) bad_exts)
  then
    add
      (make_finding ~rule_id:"AGENT-001" ~severity:Sev_error
         ~category:AgentArtifact
         ~message:
           (Printf.sprintf
              "Forbidden agent configuration or credential file (%s)" base)
         ~file:display_path ?member ~snippet:norm ());
  (* Configured proprietary SDK filenames (SDK-001) *)
  if
    config.sdk_files <> []
    && List.exists
         (match_path_fragment ~lower_norm ~base_lower:base)
         config.sdk_files
  then
    add
      (make_finding ~rule_id:"SDK-001" ~severity:Sev_error
         ~category:ProprietarySdk
         ~message:"Configured proprietary SDK file detected"
         ~file:display_path ?member ~snippet:norm ());
  (* Configured custom forbidden filenames (CUST-002) *)
  if
    config.forbidden_files <> []
    && List.exists
         (match_path_fragment ~lower_norm ~base_lower:base)
         config.forbidden_files
  then
    add
      (make_finding ~rule_id:"CUST-002" ~severity:Sev_error ~category:Custom
         ~message:"Configured forbidden file pattern matched"
         ~file:display_path ?member ~snippet:norm ());
  List.rev !acc

(* --- Local Home Path Scanner (PATH-001) --- *)

let ignored_unix_home_names = [ "shared" ]

let ignored_windows_user_names = [ "public"; "default"; "all users"; "default user" ]

let is_path_boundary_before line idx =
  if idx <= 0 then true
  else
    let prev = line.[idx - 1] in
    not (is_alnum prev || prev = '.' || prev = '_' || prev = '-')

let scan_local_paths ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let lower = String.lowercase_ascii text in
  let u_fbsd_home = lit [ "/"; "usr/"; "ho"; "me/" ] in
  let u_home = lit [ "/"; "ho"; "me/" ] in
  let u_users = lit [ "/"; "Use"; "rs/" ] in
  let w_bs = lit [ ":\\"; "use"; "rs\\" ] in
  let w_fs = lit [ ":/"; "use"; "rs/" ] in
  let acc = ref [] in
  let cat = if binary_mode then BinaryLeak else LocalPath in
  let extract_path start_idx user_start =
    let rec scan_user i =
      if i < len && is_user_char text.[i] then scan_user (i + 1) else i
    in
    let user_end = scan_user user_start in
    if user_end > user_start then
      let user_name = String.sub text user_start (user_end - user_start) in
      let user_lower = String.lowercase_ascii user_name in
      let rec scan_rest i =
        if
          i < len
          && text.[i] <> ' ' && text.[i] <> '\t' && text.[i] <> '\r'
          && text.[i] <> '\n' && text.[i] <> '"'
          && text.[i] <> '\'' && text.[i] <> ')' && text.[i] <> ']'
          && text.[i] <> '>' && text.[i] <> ',' && text.[i] <> ';'
        then scan_rest (i + 1)
        else i
      in
      let path_end = scan_rest user_end in
      let full_path = String.sub text start_idx (path_end - start_idx) in
      Some (user_lower, full_path, path_end)
    else None
  in
  let rec scan_prefix prefix case_sensitive ignored_users pos =
    let hay = if case_sensitive then text else lower in
    let pat = if case_sensitive then prefix else String.lowercase_ascii prefix in
    match index_sub ~start:pos ~needle:pat hay with
    | None -> ()
    | Some idx ->
        let next_pos = ref (idx + String.length pat) in
        if is_path_boundary_before text idx then (
          match extract_path idx (idx + String.length pat) with
          | Some (uname, full_path, path_end) ->
              next_pos := path_end;
              if not (List.mem uname ignored_users) then
                acc :=
                  make_finding ~rule_id:"PATH-001" ~severity:Sev_error ~category:cat
                    ~message:"Hardcoded local home directory path detected"
                    ~file ?line ~column:(idx + 1) ?member
                    ~snippet:(redact_path full_path) ()
                  :: !acc
          | None -> ());
        scan_prefix prefix case_sensitive ignored_users !next_pos
  in
  let rec scan_win_prefix pat pos =
    match index_sub ~start:pos ~needle:pat lower with
    | None -> ()
    | Some idx ->
        let next_pos = ref (idx + String.length pat) in
        if idx >= 1 && is_alpha text.[idx - 1] && is_path_boundary_before text (idx - 1)
        then (
          match extract_path (idx - 1) (idx + String.length pat) with
          | Some (uname, full_path, path_end) ->
              next_pos := path_end;
              if not (List.mem uname ignored_windows_user_names) then
                acc :=
                  make_finding ~rule_id:"PATH-001" ~severity:Sev_error ~category:cat
                    ~message:"Hardcoded local Windows user profile path detected"
                    ~file ?line ~column:idx ?member
                    ~snippet:(redact_path full_path) ()
                  :: !acc
          | None -> ());
        scan_win_prefix pat !next_pos
  in
  scan_prefix u_fbsd_home true [] 0;
  scan_prefix u_home true [] 0;
  scan_prefix u_users true ignored_unix_home_names 0;
  scan_win_prefix w_bs 0;
  scan_win_prefix w_fs 0;
  List.rev !acc

(* --- Email Scanner (PII-001) --- *)

let non_email_extensions =
  [
    "ml"; "mli"; "cmx"; "cmi"; "cmo"; "cma"; "cmxa"; "so"; "dll"; "exe"; "o";
    "a"; "h"; "c"; "cpp"; "hpp"; "hln"; "zig"; "rs"; "py"; "js"; "ts"; "tsx";
    "jsx"; "sh"; "bash"; "zsh"; "md"; "txt"; "json"; "toml"; "yaml"; "yml";
    "xml"; "svg"; "png"; "jpg"; "jpeg"; "gif"; "ico"; "css"; "scss"; "html";
    "htm"; "pdf"; "tar"; "gz"; "xz"; "zip"; "zst"; "bz2"; "lock"; "log"; "bak";
    "tmp"; "elf"; "bin"; "cfg"; "ini"; "conf"; "patch"; "diff"; "sarif"; "wasm";
    "obj"; "pdb"; "lib"; "dylib"; "ko"; "iso"; "img"; "vhd"; "dmg"; "pkg";
    "deb"; "rpm"; "apk"; "ipa"; "jar"; "war"; "class"; "pyc"; "whl"; "local";
    "internal";
  ]

let is_allowlisted_email ~local ~domain ~followed_by_colon =
  let l = String.lowercase_ascii local in
  let d = String.lowercase_ascii domain in
  d = "example.com" || d = "example.org" || d = "example.net"
  || d = "example.edu" || d = "localhost" || d = "localhost.localdomain"
  || ends_with ~suffix:".example.com" d
  || ends_with ~suffix:".example.org" d
  || ends_with ~suffix:".invalid" d
  || ends_with ~suffix:".test" d
  || d = "users.noreply.github.com"
  || ends_with ~suffix:".noreply.github.com" d
  || d = "noreply.github.com"
  || d = "noreply.gitlab.com"
  || d = "noreply.codeberg.org"
  || d = "noreply.bitbucket.org"
  || (l = "git"
     && (followed_by_colon || d = "github.com" || d = "gitlab.com"
       || d = "codeberg.org" || d = "bitbucket.org" || d = "sr.ht"))

let is_valid_domain domain =
  let len = String.length domain in
  if len < 4 || len > 120 then false
  else if domain.[0] = '.' || domain.[0] = '-' || domain.[len - 1] = '.'
          || domain.[len - 1] = '-'
  then false
  else if contains_sub ~needle:".." domain then false
  else
    match String.rindex_opt domain '.' with
    | None -> false
    | Some dot ->
        let tld =
          String.lowercase_ascii
            (String.sub domain (dot + 1) (len - dot - 1))
        in
        let tld_len = String.length tld in
        let tld_alpha =
          tld_len >= 2 && tld_len <= 12
          && String.for_all is_alpha tld
          && not (List.mem tld non_email_extensions)
        in
        if not tld_alpha then false
        else
          let host = String.sub domain 0 dot in
          String.length host >= 1 && String.exists is_alnum host

let scan_emails ?(config = Config.default) ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let acc = ref [] in
  let cat = if binary_mode then BinaryLeak else Pii in
  let rec loop i =
    if i >= len then ()
    else if text.[i] <> '@' then loop (i + 1)
    else (
      let rec walk_left j =
        if j >= 0 && is_email_local_char text.[j] then walk_left (j - 1)
        else j + 1
      in
      let rec walk_right j =
        if j < len && is_domain_char text.[j] then walk_right (j + 1) else j
      in
      let lstart = walk_left (i - 1) in
      let rend = walk_right (i + 1) in
      let local = String.sub text lstart (i - lstart) in
      let domain = String.sub text (i + 1) (rend - i - 1) in
      let prev_ok =
        lstart = 0
        ||
        let p = text.[lstart - 1] in
        p <> '/' && p <> '@' && p <> ':'
      in
      let local_len = String.length local in
      let local_ok =
        local_len >= 1 && local_len <= 64
        && local.[0] <> '.'
        && local.[local_len - 1] <> '.'
        && String.exists is_alnum local
      in
      let followed_by_colon = rend < len && text.[rend] = ':' in
      if
        prev_ok && local_ok && is_valid_domain domain
        && not
             (is_allowlisted_email ~local ~domain ~followed_by_colon
             || Config.is_email_domain_allowed config domain)
      then (
        let email = local ^ "@" ^ domain in
        acc :=
          make_finding ~rule_id:"PII-001" ~severity:Sev_error ~category:cat
            ~message:"Personal or non-allowlisted email address detected" ~file
            ?line ~column:(lstart + 1) ?member ~snippet:(redact_email email) ()
          :: !acc;
        loop rend)
      else loop (i + 1))
  in
  loop 0;
  List.rev !acc

(* --- IPv4 Scanner (NET-001) --- *)

let is_allowlisted_ipv4 a b c d =
  (* 0.0.0.0/8, loopback 127.0.0.0/8 *)
  a = 0 || a = 127
  (* Standard broadcast & netmasks *)
  || (a = 255 && (b = 255 || b = 0) && (c = 255 || c = 0) && (d = 255 || d = 0))
  (* RFC 5737 TEST-NET documentation ranges *)
  || (a = 192 && b = 0 && c = 2)
  || (a = 198 && b = 51 && c = 100)
  || (a = 203 && b = 0 && c = 113)
  (* Common semantic/assembly version quads such as 1.0.0.0 or 2.1.0.0 *)
  || (a <= 9 && c = 0 && d = 0)

let is_private_ipv4 a b =
  a = 10
  || (a = 192 && b = 168)
  || (a = 172 && b >= 16 && b <= 31)
  || (a = 169 && b = 254)
  || (a = 100 && b >= 64 && b <= 127)

let has_version_context text start_idx =
  let lookback = max 0 (start_idx - 16) in
  let prefix =
    String.lowercase_ascii (String.sub text lookback (start_idx - lookback))
  in
  contains_sub ~needle:"version" prefix
  || contains_sub ~needle:"ver " prefix
  || contains_sub ~needle:"release" prefix
  || contains_sub ~needle:"glibc" prefix
  || contains_sub ~needle:"oid" prefix
  || contains_sub ~needle:"schema" prefix
  || (start_idx > 0
     && (text.[start_idx - 1] = 'v' || text.[start_idx - 1] = 'V'))

let parse_ipv4_at text start_idx =
  let len = String.length text in
  let parse_octet idx =
    let rec scan j =
      if j < len && is_digit text.[j] && j - idx < 4 then scan (j + 1) else j
    in
    let end_j = scan idx in
    let dlen = end_j - idx in
    if dlen < 1 || dlen > 3 then None
    else if dlen > 1 && text.[idx] = '0' then None
    else
      let v = int_of_string (String.sub text idx dlen) in
      if v > 255 then None else Some (v, end_j)
  in
  let prev_ok =
    start_idx = 0
    ||
    let p = text.[start_idx - 1] in
    not (is_alnum p || p = '.' || p = '_')
  in
  if not prev_ok then None
  else
    match parse_octet start_idx with
    | None -> None
    | Some (a, i1) ->
        if i1 >= len || text.[i1] <> '.' then None
        else (
          match parse_octet (i1 + 1) with
          | None -> None
          | Some (b, i2) ->
              if i2 >= len || text.[i2] <> '.' then None
              else (
                match parse_octet (i2 + 1) with
                | None -> None
                | Some (c, i3) ->
                    if i3 >= len || text.[i3] <> '.' then None
                    else (
                      match parse_octet (i3 + 1) with
                      | None -> None
                      | Some (d, i4) ->
                          let next_ok =
                            i4 = len
                            ||
                            let nx = text.[i4] in
                            not (is_alnum nx || nx = '.')
                          in
                          if not next_ok then None
                          else Some (a, b, c, d, i4))))

let scan_ipv4 ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let acc = ref [] in
  let cat = if binary_mode then BinaryLeak else Network in
  let rec loop i =
    if i >= len then ()
    else if not (is_digit text.[i]) then loop (i + 1)
    else
      match parse_ipv4_at text i with
      | None -> loop (i + 1)
      | Some (a, b, c, d, end_idx) ->
          if
            (not (is_allowlisted_ipv4 a b c d))
            && a <= 223
            && (is_private_ipv4 a b || not (has_version_context text i))
            (* In binary extraction, only flag private/RFC1918/CGNAT/link-local
               IPs to avoid noisy version numbers embedded in runtime libraries. *)
            && ((not binary_mode) || is_private_ipv4 a b)
          then (
            let sev = if is_private_ipv4 a b then Sev_error else Sev_warning in
            let msg =
              if is_private_ipv4 a b then
                "Hardcoded private IPv4 address detected"
              else "Hardcoded non-documentation IPv4 address detected"
            in
            acc :=
              make_finding ~rule_id:"NET-001" ~severity:sev ~category:cat
                ~message:msg ~file ?line ~column:(i + 1) ?member
                ~snippet:(Printf.sprintf "%d.%d.*.*" a b) ()
              :: !acc);
          loop end_idx
  in
  loop 0;
  List.rev !acc

(* --- Extra General PII & Network Scanners (PII-002..004, NET-002) --- *)

let is_hex c =
  is_digit c || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')

let is_b64url c = is_alnum c || c = '_' || c = '-'

let is_b64_std c = is_alnum c || c = '+' || c = '/' || c = '=' || c = '-' || c = '_'

let hex_val c =
  if c >= '0' && c <= '9' then Char.code c - Char.code '0'
  else if c >= 'a' && c <= 'f' then 10 + Char.code c - Char.code 'a'
  else 10 + Char.code c - Char.code 'A'

let shannon_entropy s =
  let len = String.length s in
  if len = 0 then 0.0
  else
    let counts = Array.make 256 0 in
    for i = 0 to len - 1 do
      let code = Char.code s.[i] in
      counts.(code) <- counts.(code) + 1
    done;
    let flen = float_of_int len in
    let inv_ln2 = 1.0 /. log 2.0 in
    let ent = ref 0.0 in
    for i = 0 to 255 do
      if counts.(i) > 0 then
        let p = float_of_int counts.(i) /. flen in
        ent := !ent -. (p *. log p *. inv_ln2)
    done;
    !ent

let all_same_digit digits =
  let len = String.length digits in
  len > 0 && String.for_all (fun c -> c = digits.[0]) digits

let scan_ssn ~file ?line ?member text =
  let len = String.length text in
  let acc = ref [] in
  let is_digit_at i = i >= 0 && i < len && is_digit text.[i] in
  let rec loop i =
    if i + 11 > len then ()
    else if
      is_digit_at i && is_digit_at (i + 1) && is_digit_at (i + 2)
      && text.[i + 3] = '-'
      && is_digit_at (i + 4) && is_digit_at (i + 5)
      && text.[i + 6] = '-'
      && is_digit_at (i + 7) && is_digit_at (i + 8)
      && is_digit_at (i + 9) && is_digit_at (i + 10)
    then (
      let prev_ok =
        i = 0
        ||
        let p = text.[i - 1] in
        not (is_alnum p || p = '-' || p = '_' || p = '.')
      in
      let next_ok =
        i + 11 = len
        ||
        let nx = text.[i + 11] in
        not (is_alnum nx || nx = '-' || nx = '_' || nx = '.')
      in
      if prev_ok && next_ok then (
        let area = int_of_string (String.sub text i 3) in
        let grp = int_of_string (String.sub text (i + 4) 2) in
        let ser = int_of_string (String.sub text (i + 7) 4) in
        let digits =
          String.sub text i 3 ^ String.sub text (i + 4) 2 ^ String.sub text (i + 7) 4
        in
        let dummy =
          all_same_digit digits
          || digits = "123456789"
          || digits = "987654321"
          || digits = "078051120"
          || digits = "219099999"
        in
        if
          area >= 1 && area <= 899 && area <> 666 && grp >= 1 && ser >= 1
          && not dummy
        then (
          acc :=
            make_finding ~rule_id:"PII-002" ~severity:Sev_error ~category:Pii
              ~message:"Formatted US Social Security Number detected" ~file ?line
              ~column:(i + 1) ?member ~snippet:"***-**-**** [redacted:SSN]" ()
            :: !acc;
          loop (i + 11))
        else loop (i + 1))
      else loop (i + 1))
    else loop (i + 1)
  in
  loop 0;
  List.rev !acc

let is_dummy_nanp area exch sub =
  let digits = area ^ exch ^ sub in
  all_same_digit digits
  || digits = "1234567890"
  || digits = "2345678901"
  || digits = "9876543210"
  || (exch = "555"
     && (sub = "1234" || sub = "5555" || sub = "0000"
        ||
        let s = int_of_string sub in
        s >= 100 && s <= 199))

let scan_phone_numbers ~file ?line ?member text =
  let len = String.length text in
  let acc = ref [] in
  let is_d i = i >= 0 && i < len && is_digit text.[i] in
  let is_nxx i =
    is_d i && is_d (i + 1) && is_d (i + 2) && text.[i] >= '2' && text.[i] <= '9'
  in
  let is_sep c = c = '-' || c = ' ' || c = '.' in
  let prev_boundary idx =
    idx = 0
    ||
    let p = text.[idx - 1] in
    not (is_alnum p || p = '-' || p = '_' || p = '.' || p = '+')
  in
  let next_boundary idx =
    idx >= len
    ||
    let nx = text.[idx] in
    not (is_alnum nx || nx = '-' || nx = '_' || nx = '.')
  in
  let add_phone col =
    acc :=
      make_finding ~rule_id:"PII-003" ~severity:Sev_warning ~category:Pii
        ~message:"Formatted phone number detected" ~file ?line ~column:col
        ?member ~snippet:"***-***-**** [redacted:phone]" ()
      :: !acc
  in
  let rec loop i =
    if i >= len then ()
    (* 1. Parenthesized NANP: (NXX) NXX-XXXX or +1 (NXX) NXX-XXXX *)
    else if
      text.[i] = '(' && i + 13 <= len && is_nxx (i + 1) && text.[i + 4] = ')'
      && prev_boundary i
    then (
      let j =
        if i + 5 < len && (text.[i + 5] = ' ' || text.[i + 5] = '-') then i + 6
        else i + 5
      in
      if
        j + 8 <= len && is_nxx j && text.[j + 3] = '-' && is_d (j + 4)
        && is_d (j + 5) && is_d (j + 6) && is_d (j + 7)
        && next_boundary (j + 8)
      then (
        let area = String.sub text (i + 1) 3 in
        let exch = String.sub text j 3 in
        let sub = String.sub text (j + 4) 4 in
        if not (is_dummy_nanp area exch sub) then add_phone (i + 1);
        loop (j + 8))
      else loop (i + 1))
    (* 2. Hyphenated NANP: NXX-NXX-XXXX *)
    else if
      i + 12 <= len && is_nxx i && text.[i + 3] = '-' && is_nxx (i + 4)
      && text.[i + 7] = '-' && is_d (i + 8) && is_d (i + 9) && is_d (i + 10)
      && is_d (i + 11)
      && prev_boundary i
      && next_boundary (i + 12)
    then (
      let area = String.sub text i 3 in
      let exch = String.sub text (i + 4) 3 in
      let sub = String.sub text (i + 8) 4 in
      if not (is_dummy_nanp area exch sub) then add_phone (i + 1);
      loop (i + 12))
    (* 3. International formatted E.164: +CC GGG GGGG [GGGG] *)
    else if
      text.[i] = '+'
      && i + 11 <= len
      && is_d (i + 1)
      && text.[i + 1] <> '0'
      && (i = 0
         ||
         let p = text.[i - 1] in
         p = ' ' || p = '\t' || p = '"' || p = '\'' || p = ':' || p = '='
         || p = '(' || p = '[' || p = ',' || p = ';')
    then (
      let rec scan_cc j =
        if j < len && j - (i + 1) < 3 && is_d j then scan_cc (j + 1) else j
      in
      let cc_end = scan_cc (i + 1) in
      if cc_end < len && is_sep text.[cc_end] then (
        let sep0 = text.[cc_end] in
        (* If +1 (NXX) ..., let parenthesized branch handle it cleanly. *)
        if cc_end + 1 < len && text.[cc_end + 1] = '(' then loop (i + 1)
        else
          let digits = Buffer.create 16 in
          for k = i + 1 to cc_end - 1 do
            Buffer.add_char digits text.[k]
          done;
          let rec scan_groups pos groups seps =
            if pos >= len || groups >= 4 then (pos, groups, seps)
            else if not (is_d pos) then (pos, groups, seps)
            else
              let rec d_end k =
                if k < len && is_d k && k - pos < 5 then d_end (k + 1) else k
              in
              let g_end = d_end pos in
              let glen = g_end - pos in
              if glen < 2 || glen > 4 then (pos, groups, seps)
              else (
                for k = pos to g_end - 1 do
                  Buffer.add_char digits text.[k]
                done;
                if
                  g_end < len
                  && (text.[g_end] = sep0 || text.[g_end] = '-' || text.[g_end] = ' ')
                  && g_end + 1 < len && is_d (g_end + 1)
                then scan_groups (g_end + 1) (groups + 1) (seps + 1)
                else (g_end, groups + 1, seps))
          in
          let end_pos, groups, seps = scan_groups (cc_end + 1) 0 1 in
          let all_d = Buffer.contents digits in
          let dlen = String.length all_d in
          if
            groups >= 2 && seps >= 2 && dlen >= 10 && dlen <= 15
            && next_boundary end_pos
            && not (all_same_digit all_d)
            && not
                 (dlen = 11 && all_d.[0] = '1'
                 && is_dummy_nanp (String.sub all_d 1 3) (String.sub all_d 4 3)
                      (String.sub all_d 7 4))
          then (
            add_phone (i + 1);
            loop end_pos)
          else loop (i + 1))
      else loop (i + 1))
    else loop (i + 1)
  in
  loop 0;
  List.rev !acc

let luhn_valid digits =
  let len = String.length digits in
  if len < 13 || len > 19 then false
  else
    let sum = ref 0 in
    let dbl = ref false in
    for i = len - 1 downto 0 do
      let d = Char.code digits.[i] - Char.code '0' in
      let v =
        if !dbl then
          let x = d * 2 in
          if x > 9 then x - 9 else x
        else d
      in
      sum := !sum + v;
      dbl := not !dbl
    done;
    !sum mod 10 = 0

let is_known_card_iin digits =
  let len = String.length digits in
  if len = 16 then
    let p2 = int_of_string (String.sub digits 0 2) in
    let p4 = int_of_string (String.sub digits 0 4) in
    digits.[0] = '4'
    || (p2 >= 51 && p2 <= 55)
    || (p4 >= 2221 && p4 <= 2720)
    || p4 = 6011
    || p2 = 65
  else if len = 15 then
    let p2 = String.sub digits 0 2 in
    p2 = "34" || p2 = "37"
  else false

let is_test_card digits =
  all_same_digit digits
  || List.mem digits
       [
         "4242424242424242";
         "4111111111111111";
         "4000000000000002";
         "5555555555554444";
         "5105105105105100";
         "378282246310005";
         "371449635398431";
         "6011111111111117";
         "6011000990139424";
       ]

let scan_payment_cards ~file ?line ?member text =
  let len = String.length text in
  let acc = ref [] in
  let all_digits_range start count =
    start + count <= len
    &&
    let ok = ref true in
    for k = 0 to count - 1 do
      if not (is_digit text.[start + k]) then ok := false
    done;
    !ok
  in
  let prev_ok i =
    i = 0
    ||
    let p = text.[i - 1] in
    not (is_alnum p || p = '-' || p = '_' || p = '.')
  in
  let next_ok i =
    i >= len
    ||
    let nx = text.[i] in
    not (is_alnum nx || nx = '-' || nx = '_' || nx = '.')
  in
  let rec loop i =
    if i + 17 > len then ()
    else if not (is_digit text.[i] && prev_ok i) then loop (i + 1)
    else
      (* Try 4-4-4-4 (19 chars) *)
      let matched_16 =
        if
          i + 19 <= len
          && all_digits_range i 4
          && (text.[i + 4] = '-' || text.[i + 4] = ' ')
        then
          let sep = text.[i + 4] in
          if
            all_digits_range (i + 5) 4 && text.[i + 9] = sep
            && all_digits_range (i + 10) 4 && text.[i + 14] = sep
            && all_digits_range (i + 15) 4
            && next_ok (i + 19)
          then
            let d =
              String.sub text i 4 ^ String.sub text (i + 5) 4
              ^ String.sub text (i + 10) 4 ^ String.sub text (i + 15) 4
            in
            Some (d, i + 19)
          else None
        else None
      in
      (* Try Amex 4-6-5 (17 chars) *)
      let matched =
        match matched_16 with
        | Some _ as m -> m
        | None ->
            if
              i + 17 <= len
              && all_digits_range i 4
              && (text.[i + 4] = '-' || text.[i + 4] = ' ')
            then
              let sep = text.[i + 4] in
              if
                all_digits_range (i + 5) 6 && text.[i + 11] = sep
                && all_digits_range (i + 12) 5
                && next_ok (i + 17)
              then
                let d =
                  String.sub text i 4 ^ String.sub text (i + 5) 6
                  ^ String.sub text (i + 12) 5
                in
                Some (d, i + 17)
              else None
            else None
      in
      match matched with
      | Some (digits, end_i)
        when is_known_card_iin digits && luhn_valid digits
             && not (is_test_card digits) ->
          acc :=
            make_finding ~rule_id:"PII-004" ~severity:Sev_error ~category:Pii
              ~message:"Luhn-valid formatted payment card number detected" ~file
              ?line ~column:(i + 1) ?member
              ~snippet:"****-****-****-**** [redacted:card]" ()
            :: !acc;
          loop end_i
      | _ -> loop (i + 1)
  in
  loop 0;
  List.rev !acc

let is_allowlisted_mac bytes =
  let b0 = bytes.(0) in
  (* Multicast / broadcast MACs (LSB of first octet = 1) *)
  (b0 land 1) <> 0
  (* All-same octet: 00:00:00:00:00:00, ff:ff:..., aa:aa:... *)
  || (bytes.(0) = bytes.(1) && bytes.(1) = bytes.(2) && bytes.(2) = bytes.(3)
     && bytes.(3) = bytes.(4) && bytes.(4) = bytes.(5))
  (* RFC 7042 documentation range 00:00:5e:00:53:xx *)
  || (bytes.(0) = 0x00 && bytes.(1) = 0x00 && bytes.(2) = 0x5e
     && bytes.(3) = 0x00 && bytes.(4) = 0x53)
  (* Common placeholder/test MACs *)
  || (bytes.(0) = 0xde && bytes.(1) = 0xad && bytes.(2) = 0xbe
     && bytes.(3) = 0xef)
  || (bytes.(0) = 0xca && bytes.(1) = 0xfe && bytes.(2) = 0xba
     && bytes.(3) = 0xbe)
  || (bytes.(0) = 0x00 && bytes.(1) = 0x11 && bytes.(2) = 0x22
     && bytes.(3) = 0x33 && bytes.(4) = 0x44 && bytes.(5) = 0x55)
  || (bytes.(0) = 0x01 && bytes.(1) = 0x02 && bytes.(2) = 0x03
     && bytes.(3) = 0x04 && bytes.(4) = 0x05 && bytes.(5) = 0x06)
  || (bytes.(0) = 0x02 && bytes.(1) = 0x00 && bytes.(2) = 0x00
     && bytes.(3) = 0x00 && bytes.(4) = 0x00)
  || (bytes.(0) = 0xaa && bytes.(1) = 0xbb && bytes.(2) = 0xcc
     && bytes.(3) = 0xdd && bytes.(4) = 0xee && bytes.(5) = 0xff)
  || (bytes.(0) = 0x12 && bytes.(1) = 0x34 && bytes.(2) = 0x56
     && bytes.(3) = 0x78 && bytes.(4) = 0x9a && bytes.(5) = 0xbc)

let scan_mac_addresses ~file ?line ?member text =
  let len = String.length text in
  let acc = ref [] in
  let rec loop i =
    if i + 17 > len then ()
    else if
      is_hex text.[i] && is_hex text.[i + 1]
      && (text.[i + 2] = ':' || text.[i + 2] = '-')
    then (
      let sep = text.[i + 2] in
      let prev_ok =
        i = 0
        ||
        let p = text.[i - 1] in
        not (is_alnum p || p = sep || p = '_')
      in
      let next_ok =
        i + 17 = len
        ||
        let nx = text.[i + 17] in
        not (is_alnum nx || nx = sep || nx = '_')
      in
      let shape_ok =
        prev_ok && next_ok
        && is_hex text.[i + 3] && is_hex text.[i + 4] && text.[i + 5] = sep
        && is_hex text.[i + 6] && is_hex text.[i + 7] && text.[i + 8] = sep
        && is_hex text.[i + 9] && is_hex text.[i + 10] && text.[i + 11] = sep
        && is_hex text.[i + 12] && is_hex text.[i + 13] && text.[i + 14] = sep
        && is_hex text.[i + 15] && is_hex text.[i + 16]
      in
      if shape_ok then (
        let bytes =
          Array.init 6 (fun k ->
              let off = i + (k * 3) in
              (hex_val text.[off] lsl 4) lor hex_val text.[off + 1])
        in
        if not (is_allowlisted_mac bytes) then (
          acc :=
            make_finding ~rule_id:"NET-002" ~severity:Sev_warning
              ~category:Network
              ~message:"Hardcoded hardware MAC address detected" ~file ?line
              ~column:(i + 1) ?member ~snippet:"**:**:**:**:**:** [redacted:MAC]"
              ()
            :: !acc;
          loop (i + 17))
        else loop (i + 17))
      else loop (i + 1))
    else loop (i + 1)
  in
  loop 0;
  List.rev !acc

(* --- Secrets & API Keys Scanner (SEC-001..SEC-006) --- *)

let is_placeholder_value v =
  let lv = String.lowercase_ascii (String.trim v) in
  let len = String.length lv in
  len < 12
  || starts_with ~prefix:"$" lv
  || starts_with ~prefix:"<" lv
  || starts_with ~prefix:"your_" lv
  || starts_with ~prefix:"your-" lv
  || contains_sub ~needle:"changeme" lv
  || contains_sub ~needle:"replace_me" lv
  || contains_sub ~needle:"placeholder" lv
  || contains_sub ~needle:"redacted" lv
  || contains_sub ~needle:"example" lv
  || contains_sub ~needle:"dummy" lv
  || contains_sub ~needle:"****" lv
  || contains_sub ~needle:"xxxx" lv
  || String.for_all (fun c -> c = lv.[0]) lv

let scan_prefixed_token ~prefix ~min_body_len ~rule_id ~message ~file ?line
    ?member ~binary_mode text =
  let len = String.length text in
  let plen = String.length prefix in
  let acc = ref [] in
  let cat = if binary_mode then BinaryLeak else Secret in
  let rec loop pos =
    match index_sub ~start:pos ~needle:prefix text with
    | None -> ()
    | Some idx ->
        let prev_ok = idx = 0 || not (is_word_char text.[idx - 1]) in
        let body_start = idx + plen in
        let rec scan_end j =
          if j < len && is_token_char text.[j] then scan_end (j + 1) else j
        in
        let end_idx = scan_end body_start in
        let body_len = end_idx - body_start in
        if prev_ok && body_len >= min_body_len then (
          let tok = String.sub text idx (end_idx - idx) in
          if not (is_placeholder_value tok) then
            acc :=
              make_finding ~rule_id ~severity:Sev_error ~category:cat ~message ~file
                ?line ~column:(idx + 1) ?member ~snippet:(redact_secret tok) ()
              :: !acc);
        loop (max (idx + plen) end_idx)
  in
  loop 0;
  List.rev !acc

let scan_aws_keys ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let acc = ref [] in
  let cat = if binary_mode then BinaryLeak else Secret in
  let is_upper_alnum c = (c >= 'A' && c <= 'Z') || is_digit c in
  let check_prefix pref =
    let rec loop pos =
      match index_sub ~start:pos ~needle:pref text with
      | None -> ()
      | Some idx ->
          let prev_ok = idx = 0 || not (is_word_char text.[idx - 1]) in
          if prev_ok && idx + 20 <= len then (
            let after_ok =
              idx + 20 = len || not (is_alnum text.[idx + 20])
            in
            let body = String.sub text (idx + 4) 16 in
            if after_ok && String.for_all is_upper_alnum body then (
              let tok = String.sub text idx 20 in
              acc :=
                make_finding ~rule_id:"SEC-003" ~severity:Sev_error ~category:cat
                  ~message:"AWS access key identifier detected" ~file ?line
                  ~column:(idx + 1) ?member ~snippet:(redact_secret tok) ()
                :: !acc));
          loop (idx + 4)
    in
    loop 0
  in
  check_prefix (lit [ "AK"; "IA" ]);
  check_prefix (lit [ "AS"; "IA" ]);
  List.rev !acc

let scan_private_key_blocks ~file ?line ?member ~binary_mode text =
  let begin_hdr = lit [ "-----BE"; "GIN " ] in
  let priv_tail = lit [ "PRIV"; "ATE KEY-----" ] in
  let age_hdr = lit [ "AGE-SEC"; "RET-KEY-1" ] in
  let cat = if binary_mode then BinaryLeak else Secret in
  let pem =
    match index_sub ~needle:begin_hdr text with
    | None -> []
    | Some idx -> (
        match index_sub ~start:idx ~needle:priv_tail text with
        | None -> []
        | Some end_idx ->
            let full_end = end_idx + String.length priv_tail in
            let snippet =
              if full_end - idx <= 64 then
                String.sub text idx (full_end - idx)
              else "[private key header redacted]"
            in
            [
              make_finding ~rule_id:"SEC-001" ~severity:Sev_error ~category:cat
                ~message:"Private key material header detected" ~file ?line
                ~column:(idx + 1) ?member ~snippet ();
            ])
  in
  let age =
    scan_prefixed_token ~prefix:age_hdr ~min_body_len:45 ~rule_id:"SEC-001"
      ~message:"age encryption secret key detected" ~file ?line ?member
      ~binary_mode text
  in
  pem @ age

let scan_credential_assignments ~file ?line ?member text =
  let lower = String.lowercase_ascii text in
  let len = String.length text in
  let keywords =
    [
      lit [ "api"; "_key" ];
      lit [ "sec"; "ret_key" ];
      lit [ "access"; "_token" ];
      lit [ "auth"; "_token" ];
      lit [ "client"; "_secret" ];
      lit [ "private"; "_key" ];
      lit [ "pass"; "word" ];
      lit [ "passwd" ];
    ]
  in
  let acc = ref [] in
  let skip_ws i =
    let rec go j =
      if j < len && (text.[j] = ' ' || text.[j] = '\t') then go (j + 1) else j
    in
    go i
  in
  List.iter
    (fun kw ->
      let kwlen = String.length kw in
      let rec loop pos =
        match index_sub ~start:pos ~needle:kw lower with
        | None -> ()
        | Some idx ->
            let prev_ok = idx = 0 || not (is_word_char lower.[idx - 1]) in
            let after_kw = idx + kwlen in
            let next_ok =
              after_kw = len || not (is_word_char lower.[after_kw])
            in
            if prev_ok && next_ok then (
              let j = skip_ws after_kw in
              if j < len && (text.[j] = '=' || text.[j] = ':') then (
                let k = skip_ws (j + 1) in
                if k < len && (text.[k] = '"' || text.[k] = '\'') then (
                  let quote = text.[k] in
                  match String.index_from_opt text (k + 1) quote with
                  | None -> ()
                  | Some qend ->
                      let value = String.sub text (k + 1) (qend - k - 1) in
                      let has_ws =
                        String.contains value ' ' || String.contains value '\t'
                      in
                      if (not has_ws) && not (is_placeholder_value value) then
                        acc :=
                          make_finding ~rule_id:"SEC-005" ~severity:Sev_error
                            ~category:Secret
                            ~message:
                              (Printf.sprintf
                                 "Hardcoded credential literal assigned to %s"
                                 kw)
                            ~file ?line ~column:(idx + 1) ?member
                            ~snippet:(kw ^ "=" ^ redact_secret value) ()
                          :: !acc)));
            loop (idx + kwlen)
      in
      loop 0)
    keywords;
  List.rev !acc

let scan_url_credentials ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let schemes = [ "https://"; "http://"; "postgres://"; "mysql://"; "redis://" ] in
  let acc = ref [] in
  let cat = if binary_mode then BinaryLeak else Secret in
  List.iter
    (fun sch ->
      let slen = String.length sch in
      let rec loop pos =
        match index_sub ~start:pos ~needle:sch text with
        | None -> ()
        | Some idx ->
            let auth_start = idx + slen in
            let rec find_delim i =
              if i >= len then (None, i)
              else
                match text.[i] with
                | '@' -> (Some i, i)
                | '/' | ' ' | '\t' | '"' | '\'' | ')' | '>' -> (None, i)
                | _ -> find_delim (i + 1)
            in
            let at_opt, stop_i = find_delim auth_start in
            (match at_opt with
            | Some at_idx ->
                let userinfo =
                  String.sub text auth_start (at_idx - auth_start)
                in
                (match String.index_opt userinfo ':' with
                | Some colon ->
                    let pass =
                      String.sub userinfo (colon + 1)
                        (String.length userinfo - colon - 1)
                    in
                    let lpass = String.lowercase_ascii pass in
                    if
                      String.length pass >= 4
                      && not (starts_with ~prefix:"$" lpass)
                      && not (starts_with ~prefix:"<" lpass)
                      && not (contains_sub ~needle:"pass" lpass)
                      && not (contains_sub ~needle:"example" lpass)
                      && not (contains_sub ~needle:"redact" lpass)
                      && not (contains_sub ~needle:"****" lpass)
                    then
                      acc :=
                        make_finding ~rule_id:"SEC-006" ~severity:Sev_error
                          ~category:cat
                          ~message:"Embedded credential detected in URL" ~file
                          ?line ~column:(idx + 1) ?member
                          ~snippet:(sch ^ "***:" ^ redact_secret pass ^ "@...")
                          ()
                        :: !acc
                | None -> ())
            | None -> ());
            loop (max (idx + slen) stop_i)
      in
      loop 0)
    schemes;
  List.rev !acc

let scan_sendgrid_keys ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let pref = lit [ "S"; "G." ] in
  let cat = if binary_mode then BinaryLeak else Secret in
  let acc = ref [] in
  let rec loop pos =
    match index_sub ~start:pos ~needle:pref text with
    | None -> ()
    | Some idx ->
        let prev_ok = idx = 0 || not (is_word_char text.[idx - 1]) in
        let s1 = idx + 3 in
        let rec scan_seg j =
          if j < len && is_b64url text.[j] then scan_seg (j + 1) else j
        in
        let e1 = scan_seg s1 in
        let l1 = e1 - s1 in
        if prev_ok && l1 >= 18 && l1 <= 32 && e1 < len && text.[e1] = '.' then (
          let s2 = e1 + 1 in
          let e2 = scan_seg s2 in
          let l2 = e2 - s2 in
          let after_ok = e2 = len || not (is_word_char text.[e2]) in
          if after_ok && l2 >= 35 && l2 <= 64 then (
            let tok = String.sub text idx (e2 - idx) in
            if not (is_placeholder_value tok) then
              acc :=
                make_finding ~rule_id:"SEC-004" ~severity:Sev_error
                  ~category:cat ~message:"SendGrid API key detected" ~file ?line
                  ~column:(idx + 1) ?member ~snippet:(redact_secret tok) ()
                :: !acc;
            loop e2)
          else loop (idx + 3))
        else loop (idx + 3)
  in
  loop 0;
  List.rev !acc

let scan_telegram_tokens ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let marker = lit [ ":A"; "A" ] in
  let cat = if binary_mode then BinaryLeak else Secret in
  let acc = ref [] in
  let rec loop pos =
    match index_sub ~start:pos ~needle:marker text with
    | None -> ()
    | Some idx ->
        let rec walk_digits j =
          if j >= 0 && is_digit text.[j] then walk_digits (j - 1) else j + 1
        in
        let dstart = walk_digits (idx - 1) in
        let dlen = idx - dstart in
        let prev_ok = dstart = 0 || not (is_word_char text.[dstart - 1]) in
        let bstart = idx + 3 in
        let rec scan_body j =
          if j < len && is_b64url text.[j] then scan_body (j + 1) else j
        in
        let bend = scan_body bstart in
        let blen = bend - bstart in
        let after_ok = bend = len || not (is_word_char text.[bend]) in
        if prev_ok && after_ok && dlen >= 8 && dlen <= 10 && blen = 33 then (
          let tok = String.sub text dstart (bend - dstart) in
          if not (is_placeholder_value tok) then
            acc :=
              make_finding ~rule_id:"SEC-004" ~severity:Sev_error ~category:cat
                ~message:"Telegram bot API token detected" ~file ?line
                ~column:(dstart + 1) ?member ~snippet:(redact_secret tok) ()
              :: !acc;
          loop bend)
        else loop (idx + 3)
  in
  loop 0;
  List.rev !acc

let scan_discord_bot_tokens ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let cat = if binary_mode then BinaryLeak else Secret in
  let acc = ref [] in
  let rec scan_seg j =
    if j < len && is_b64url text.[j] then scan_seg (j + 1) else j
  in
  let rec loop i =
    if i + 58 > len then ()
    else if
      (text.[i] = 'M' || text.[i] = 'N' || text.[i] = 'O')
      && (i = 0 || not (is_b64url text.[i - 1] || text.[i - 1] = '.'))
    then (
      let e1 = scan_seg i in
      let l1 = e1 - i in
      if l1 >= 24 && l1 <= 28 && e1 < len && text.[e1] = '.' then (
        let s2 = e1 + 1 in
        let e2 = scan_seg s2 in
        let l2 = e2 - s2 in
        if l2 = 6 && e2 < len && text.[e2] = '.' then (
          let s3 = e2 + 1 in
          let e3 = scan_seg s3 in
          let l3 = e3 - s3 in
          let after_ok =
            e3 = len || not (is_b64url text.[e3] || text.[e3] = '.')
          in
          if after_ok && l3 >= 27 && l3 <= 40 then (
            let tok = String.sub text i (e3 - i) in
            let seg3 = String.sub text s3 l3 in
            if (not (is_placeholder_value tok)) && shannon_entropy seg3 >= 3.5
            then (
              acc :=
                make_finding ~rule_id:"SEC-004" ~severity:Sev_error
                  ~category:cat ~message:"Discord bot token detected" ~file
                  ?line ~column:(i + 1) ?member ~snippet:(redact_secret tok) ()
                :: !acc;
              loop e3)
            else loop (i + 1))
          else loop (i + 1))
        else loop (i + 1))
      else loop (i + 1))
    else loop (i + 1)
  in
  loop 0;
  List.rev !acc

let scan_jwt ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let hdr = lit [ "ey"; "J" ] in
  let cat = if binary_mode then BinaryLeak else Secret in
  let acc = ref [] in
  let rec scan_seg j =
    if j < len && is_b64url text.[j] then scan_seg (j + 1) else j
  in
  let rec loop pos =
    match index_sub ~start:pos ~needle:hdr text with
    | None -> ()
    | Some idx ->
        let prev_ok = idx = 0 || not (is_b64url text.[idx - 1]) in
        let e1 = scan_seg idx in
        let l1 = e1 - idx in
        if prev_ok && l1 >= 12 && e1 + 4 < len && text.[e1] = '.' then (
          let s2 = e1 + 1 in
          if starts_with ~prefix:hdr (String.sub text s2 (len - s2)) then (
            let e2 = scan_seg s2 in
            let l2 = e2 - s2 in
            if l2 >= 12 && e2 < len && text.[e2] = '.' then (
              let s3 = e2 + 1 in
              let e3 = scan_seg s3 in
              let l3 = e3 - s3 in
              let after_ok = e3 = len || not (is_b64url text.[e3]) in
              if after_ok && l3 >= 16 then (
                let tok = String.sub text idx (e3 - idx) in
                let sig_part = String.sub text s3 l3 in
                if
                  (not (is_placeholder_value sig_part))
                  && shannon_entropy sig_part >= 3.2
                then
                  acc :=
                    make_finding ~rule_id:"SEC-007" ~severity:Sev_error
                      ~category:cat ~message:"Signed JSON Web Token (JWT) detected"
                      ~file ?line ~column:(idx + 1) ?member
                      ~snippet:(redact_secret tok) ()
                    :: !acc;
                loop e3)
              else loop (idx + 3))
            else loop (idx + 3))
          else loop (idx + 3))
        else loop (idx + 3)
  in
  loop 0;
  List.rev !acc

let scan_webhook_urls ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let lower = String.lowercase_ascii text in
  let cat = if binary_mode then BinaryLeak else Secret in
  let acc = ref [] in
  let is_url_char c =
    is_alnum c || c = '_' || c = '-' || c = '.' || c = '/'
  in
  let discord_hooks =
    [
      lit [ "https://dis"; "cord.com/api/webhooks/" ];
      lit [ "https://dis"; "cordapp.com/api/webhooks/" ];
      lit [ "https://canary.dis"; "cord.com/api/webhooks/" ];
      lit [ "https://ptb.dis"; "cord.com/api/webhooks/" ];
    ]
  in
  List.iter
    (fun pref ->
      let plen = String.length pref in
      let rec loop pos =
        match index_sub ~start:pos ~needle:pref lower with
        | None -> ()
        | Some idx ->
            let id_start = idx + plen in
            let rec scan_digits j =
              if j < len && is_digit text.[j] then scan_digits (j + 1) else j
            in
            let id_end = scan_digits id_start in
            if id_end - id_start >= 12 && id_end < len && text.[id_end] = '/'
            then (
              let tok_start = id_end + 1 in
              let rec scan_tok j =
                if j < len && is_b64url text.[j] then scan_tok (j + 1) else j
              in
              let tok_end = scan_tok tok_start in
              let tok_len = tok_end - tok_start in
              if tok_len >= 16 then (
                let tok = String.sub text tok_start tok_len in
                if not (is_placeholder_value tok) then
                  acc :=
                    make_finding ~rule_id:"SEC-008" ~severity:Sev_error
                      ~category:cat
                      ~message:"Discord webhook secret URL detected" ~file ?line
                      ~column:(idx + 1) ?member
                      ~snippet:(pref ^ "***/[redacted]") ()
                    :: !acc;
                loop tok_end)
              else loop (idx + plen))
            else loop (idx + plen)
      in
      loop 0)
    discord_hooks;
  let slack_pref = lit [ "https://hooks.sla"; "ck.com/services/" ] in
  let splen = String.length slack_pref in
  let rec loop_slack pos =
    match index_sub ~start:pos ~needle:slack_pref lower with
    | None -> ()
    | Some idx ->
        let tail_start = idx + splen in
        let rec scan_tail j =
          if j < len && is_url_char text.[j] then scan_tail (j + 1) else j
        in
        let tail_end = scan_tail tail_start in
        let tail = String.sub text tail_start (tail_end - tail_start) in
        let parts = String.split_on_char '/' tail in
        (match parts with
        | t_seg :: b_seg :: sec_seg :: _
          when String.length t_seg >= 8
               && String.length b_seg >= 8
               && String.length sec_seg >= 16
               && (t_seg.[0] = 'T' || t_seg.[0] = 't')
               && (b_seg.[0] = 'B' || b_seg.[0] = 'b')
               && not (is_placeholder_value sec_seg) ->
            acc :=
              make_finding ~rule_id:"SEC-008" ~severity:Sev_error ~category:cat
                ~message:"Slack incoming webhook secret URL detected" ~file
                ?line ~column:(idx + 1) ?member
                ~snippet:(slack_pref ^ "T***/B***/[redacted]") ()
              :: !acc
        | _ -> ());
        loop_slack (max (idx + splen) tail_end)
  in
  loop_slack 0;
  List.rev !acc

let scan_auth_headers ~file ?line ?member ~binary_mode text =
  let len = String.length text in
  let lower = String.lowercase_ascii text in
  let cat = if binary_mode then BinaryLeak else Secret in
  let acc = ref [] in
  let schemes =
    [
      (lit [ "authori"; "zation: bea"; "rer " ], "Bearer", 20, 3.2);
      (lit [ "authori"; "zation: ba"; "sic " ], "Basic", 16, 3.0);
    ]
  in
  let skip_ws i =
    let rec go j =
      if j < len && (text.[j] = ' ' || text.[j] = '\t') then go (j + 1) else j
    in
    go i
  in
  List.iter
    (fun (pref, label, min_len, min_ent) ->
      let plen = String.length pref in
      let rec loop pos =
        match index_sub ~start:pos ~needle:pref lower with
        | None -> ()
        | Some idx ->
            let tstart = skip_ws (idx + plen) in
            let rec scan_tok j =
              if j < len && (is_b64_std text.[j] || text.[j] = '.') then
                scan_tok (j + 1)
              else j
            in
            let tend = scan_tok tstart in
            let tlen = tend - tstart in
            let tok = if tlen > 0 then String.sub text tstart tlen else "" in
            let has_template =
              tstart < len
              && (text.[tstart] = '$' || text.[tstart] = '<'
                 || text.[tstart] = '{' || text.[tstart] = '%')
            in
            if
              (not has_template) && tlen >= min_len
              && (not (is_placeholder_value tok))
              && shannon_entropy tok >= min_ent
            then (
              acc :=
                make_finding ~rule_id:"SEC-009" ~severity:Sev_error
                  ~category:cat
                  ~message:
                    (Printf.sprintf
                       "Hardcoded Authorization %s token detected" label)
                  ~file ?line ~column:(idx + 1) ?member
                  ~snippet:(label ^ " " ^ redact_secret tok) ()
                :: !acc;
              loop tend)
            else loop (idx + plen)
      in
      loop 0)
    schemes;
  List.rev !acc

let is_hash_context_line lower =
  contains_sub ~needle:"sha256" lower
  || contains_sub ~needle:"sha512" lower
  || contains_sub ~needle:"sha1" lower
  || contains_sub ~needle:"checksum" lower
  || contains_sub ~needle:"digest" lower
  || contains_sub ~needle:"integrity" lower
  || contains_sub ~needle:"merkle" lower

let is_secret_identifier_name id_lower =
  let exact_names =
    [
      lit [ "api"; "_key" ];
      lit [ "sec"; "ret_key" ];
      lit [ "access"; "_token" ];
      lit [ "auth"; "_token" ];
      lit [ "client"; "_secret" ];
      lit [ "private"; "_key" ];
      lit [ "pass"; "word" ];
      lit [ "passwd" ];
    ]
  in
  let compound_suffixes =
    [
      lit [ "_to"; "ken" ];
      lit [ "_sec"; "ret" ];
      lit [ "_api"; "_key" ];
      lit [ "_sec"; "ret_key" ];
      lit [ "_access"; "_key" ];
      lit [ "_private"; "_key" ];
      lit [ "_signing"; "_key" ];
      lit [ "_encryption"; "_key" ];
      lit [ "_pass"; "word" ];
      lit [ "_pass"; "wd" ];
      lit [ "api"; "key" ];
      lit [ "sec"; "retkey" ];
      lit [ "access"; "token" ];
      lit [ "auth"; "token" ];
      lit [ "bot"; "token" ];
      lit [ "bearer"; "token" ];
      lit [ "client"; "secret" ];
      lit [ "private"; "key" ];
      lit [ "signing"; "key" ];
      lit [ "webhook"; "secret" ];
      lit [ "db"; "password" ];
    ]
  in
  if List.mem id_lower exact_names then `Exact
  else if
    String.length id_lower >= 6
    && (not (contains_sub ~needle:"public" id_lower))
    && (not (contains_sub ~needle:"pub_" id_lower))
    && (not (contains_sub ~needle:"pubkey" id_lower))
    && (not (contains_sub ~needle:"_env" id_lower))
    && (not (contains_sub ~needle:"_var" id_lower))
    && (not (contains_sub ~needle:"_name" id_lower))
    && (not (contains_sub ~needle:"_path" id_lower))
    && (not (contains_sub ~needle:"_file" id_lower))
    && (not (contains_sub ~needle:"_dir" id_lower))
    && (not (contains_sub ~needle:"_len" id_lower))
    && (not (contains_sub ~needle:"_type" id_lower))
    && (not (contains_sub ~needle:"_kind" id_lower))
    && (not (contains_sub ~needle:"_url" id_lower))
    && (not (contains_sub ~needle:"_header" id_lower))
    && List.exists (fun suf -> ends_with ~suffix:suf id_lower) compound_suffixes
  then `Compound
  else `None

let is_high_entropy_secret_value v =
  let len = String.length v in
  if len < 16 || len > 256 then false
  else if is_placeholder_value v then false
  else if
    String.contains v ' ' || String.contains v '\t' || String.contains v '/'
    || String.contains v '\\' || contains_sub ~needle:"://" v
    || String.contains v '$' || String.contains v '{' || String.contains v '<'
  then false
  else
    let has_upper = ref false in
    let has_lower = ref false in
    let has_digit = ref false in
    String.iter
      (fun c ->
        if c >= 'A' && c <= 'Z' then has_upper := true
        else if c >= 'a' && c <= 'z' then has_lower := true
        else if is_digit c then has_digit := true)
      v;
    let classes =
      (if !has_upper then 1 else 0)
      + (if !has_lower then 1 else 0)
      + (if !has_digit then 1 else 0)
    in
    classes >= 2 && shannon_entropy v >= 3.5

let scan_high_entropy_assignments ~file ?line ?member text =
  let lower = String.lowercase_ascii text in
  if is_hash_context_line lower then []
  else
    let len = String.length text in
    let acc = ref [] in
    let skip_ws i =
      let rec go j =
        if j < len && (text.[j] = ' ' || text.[j] = '\t') then go (j + 1)
        else j
      in
      go i
    in
    let rec loop i =
      if i >= len then ()
      else if not (is_alpha text.[i] || text.[i] = '_') then loop (i + 1)
      else (
        let rec scan_id j =
          if j < len && is_word_char text.[j] then scan_id (j + 1) else j
        in
        let id_end = scan_id i in
        let id_raw = String.sub text i (id_end - i) in
        let id_lower = String.lowercase_ascii id_raw in
        (match is_secret_identifier_name id_lower with
        | `Compound ->
            let after_q =
              if id_end < len && (text.[id_end] = '"' || text.[id_end] = '\'')
              then id_end + 1
              else id_end
            in
            let j = skip_ws after_q in
            if j < len && (text.[j] = '=' || text.[j] = ':') then (
              let next_is_eq = j + 1 < len && text.[j + 1] = '=' in
              if not next_is_eq then (
                let k = skip_ws (j + 1) in
                let val_opt =
                  if k < len && (text.[k] = '"' || text.[k] = '\'') then (
                    let q = text.[k] in
                    match String.index_from_opt text (k + 1) q with
                    | Some qend -> Some (String.sub text (k + 1) (qend - k - 1))
                    | None -> None)
                  else if
                    text.[j] = '=' && k < len && is_b64_std text.[k]
                  then
                    let rec scan_unq m =
                      if m < len && (is_b64_std text.[m] || text.[m] = '.') then
                        scan_unq (m + 1)
                      else m
                    in
                    let uend = scan_unq k in
                    if
                      uend = len
                      || text.[uend] = ' ' || text.[uend] = '\t'
                      || text.[uend] = '#' || text.[uend] = ';'
                    then Some (String.sub text k (uend - k))
                    else None
                  else None
                in
                match val_opt with
                | Some v when is_high_entropy_secret_value v ->
                    acc :=
                      make_finding ~rule_id:"SEC-010" ~severity:Sev_warning
                        ~category:Secret
                        ~message:
                          (Printf.sprintf
                             "High-entropy secret literal assigned to %s"
                             id_raw)
                        ~file ?line ~column:(i + 1) ?member
                        ~snippet:(id_raw ^ "=" ^ redact_secret v) ()
                      :: !acc
                | _ -> ()))
        | `Exact | `None -> ());
        loop id_end)
    in
    loop 0;
    List.rev !acc

let scan_secrets ~file ?line ?member ~binary_mode text =
  let gh_prefixes =
    [
      (lit [ "gh"; "p_" ], 20, "GitHub personal access token detected");
      (lit [ "gh"; "o_" ], 20, "GitHub OAuth token detected");
      (lit [ "gh"; "u_" ], 20, "GitHub user-to-server token detected");
      (lit [ "gh"; "s_" ], 20, "GitHub server-to-server token detected");
      (lit [ "gh"; "r_" ], 20, "GitHub refresh token detected");
      ( lit [ "github"; "_pat_" ],
        20,
        "GitHub fine-grained personal access token detected" );
    ]
  in
  let api_prefixes =
    [
      (lit [ "AI"; "za" ], 30, "Google API key detected");
      (lit [ "sk_"; "live_" ], 16, "Live Stripe secret key detected");
      (lit [ "rk_"; "live_" ], 16, "Live Stripe restricted key detected");
      (lit [ "xox"; "b-" ], 12, "Slack bot token detected");
      (lit [ "xox"; "p-" ], 12, "Slack user token detected");
      (lit [ "xox"; "a-" ], 12, "Slack app token detected");
      (lit [ "xox"; "r-" ], 12, "Slack refresh token detected");
      (lit [ "sk-"; "ant-" ], 16, "Anthropic API key detected");
      (lit [ "sk-"; "proj-" ], 20, "OpenAI project API key detected");
      (lit [ "np"; "m_" ], 20, "npm access token detected");
      (lit [ "py"; "pi-" ], 20, "PyPI API token detected");
      (lit [ "h"; "f_" ], 24, "Hugging Face API token detected");
      (lit [ "gl"; "pat-" ], 20, "GitLab personal access token detected");
      (lit [ "gl"; "dt-" ], 20, "GitLab deploy token detected");
      (lit [ "gl"; "rt-" ], 20, "GitLab runner token detected");
      (lit [ "dop"; "_v1_" ], 40, "DigitalOcean personal access token detected");
      (lit [ "doo"; "_v1_" ], 40, "DigitalOcean OAuth token detected");
      (lit [ "dor"; "_v1_" ], 40, "DigitalOcean refresh token detected");
      (lit [ "sh"; "pat_" ], 32, "Shopify Admin API access token detected");
      (lit [ "sh"; "pca_" ], 32, "Shopify custom app access token detected");
      (lit [ "sh"; "ppa_" ], 32, "Shopify private app access token detected");
      (lit [ "sh"; "pss_" ], 32, "Shopify shared secret detected");
      (lit [ "sq0"; "atp-" ], 20, "Square access token detected");
      (lit [ "sq0"; "csp-" ], 32, "Square OAuth secret detected");
      (lit [ "lin"; "_api_" ], 30, "Linear API key detected");
      (lit [ "dp."; "pt." ], 30, "Doppler personal token detected");
      (lit [ "dp."; "st." ], 30, "Doppler service token detected");
      (lit [ "dp."; "sa." ], 30, "Doppler service account token detected");
      (lit [ "hv"; "s." ], 20, "HashiCorp Vault service token detected");
      (lit [ "hv"; "b." ], 20, "HashiCorp Vault batch token detected");
      (lit [ "gl"; "sa_" ], 30, "Grafana service account token detected");
      (lit [ "gl"; "c_" ], 30, "Grafana Cloud API token detected");
      (lit [ "gs"; "k_" ], 40, "Groq API key detected");
      (lit [ "pp"; "lx-" ], 40, "Perplexity API key detected");
      (lit [ "xa"; "i-" ], 40, "xAI API key detected");
      (lit [ "PM"; "AK-" ], 24, "Postman API key detected");
      (lit [ "dckr"; "_pat_" ], 24, "Docker Hub personal access token detected");
    ]
  in
  let f1 = scan_private_key_blocks ~file ?line ?member ~binary_mode text in
  let f2 =
    List.concat_map
      (fun (prefix, min_body_len, message) ->
        scan_prefixed_token ~prefix ~min_body_len ~rule_id:"SEC-002" ~message
          ~file ?line ?member ~binary_mode text)
      gh_prefixes
  in
  let f3 = scan_aws_keys ~file ?line ?member ~binary_mode text in
  let f4 =
    List.concat_map
      (fun (prefix, min_body_len, message) ->
        scan_prefixed_token ~prefix ~min_body_len ~rule_id:"SEC-004" ~message
          ~file ?line ?member ~binary_mode text)
      api_prefixes
    @ scan_sendgrid_keys ~file ?line ?member ~binary_mode text
    @ scan_telegram_tokens ~file ?line ?member ~binary_mode text
    @ scan_discord_bot_tokens ~file ?line ?member ~binary_mode text
  in
  let f5 =
    if binary_mode then []
    else scan_credential_assignments ~file ?line ?member text
  in
  let f6 = scan_url_credentials ~file ?line ?member ~binary_mode text in
  let f7 = scan_jwt ~file ?line ?member ~binary_mode text in
  let f8 = scan_webhook_urls ~file ?line ?member ~binary_mode text in
  let f9 = scan_auth_headers ~file ?line ?member ~binary_mode text in
  let f10 =
    if binary_mode then []
    else scan_high_entropy_assignments ~file ?line ?member text
  in
  f1 @ f2 @ f3 @ f4 @ f5 @ f6 @ f7 @ f8 @ f9 @ f10

(* --- AI Meta-Commentary Scanner (AI-001) --- *)

let scan_ai_markers ~file ?line ?member text =
  let lower = String.lowercase_ascii text in
  let acc = ref [] in
  let coauth = lit [ "co-auth"; "ored-by:" ] in
  let ai_names =
    [
      lit [ "cla"; "ude" ];
      lit [ "gem"; "ini" ];
      lit [ "chat"; "gpt" ];
      lit [ "cop"; "ilot" ];
      lit [ "open"; "ai" ];
      lit [ "anth"; "ropic" ];
      lit [ "anti"; "gravity" ];
      lit [ "cur"; "sor" ];
    ]
  in
  (match index_sub ~needle:coauth lower with
  | Some idx ->
      if List.exists (fun n -> contains_sub ~needle:n lower) ai_names then
        acc :=
          make_finding ~rule_id:"AI-001" ~severity:Sev_error ~category:AiMeta
            ~message:"AI Co-Authored-By attribution trailer detected" ~file
            ?line ~column:(idx + 1) ?member ~snippet:"[AI attribution trailer]"
            ()
          :: !acc
  | None -> ());
  let phrases =
    [
      ( lit [ "genera"; "ted by gem"; "ini" ],
        "AI generation attribution marker detected" );
      ( lit [ "genera"; "ted by cl"; "aude" ],
        "AI generation attribution marker detected" );
      ( lit [ "genera"; "ted with cl"; "aude" ],
        "AI generation attribution marker detected" );
      ( lit [ "genera"; "ted by chat"; "gpt" ],
        "AI generation attribution marker detected" );
      ( lit [ "genera"; "ted by anti"; "gravity" ],
        "AI generation attribution marker detected" );
      ( lit [ "created by anti"; "gravity" ],
        "AI generation attribution marker detected" );
      ( lit [ "genera"; "ted by a"; "i" ],
        "AI generation attribution marker detected" );
      ( lit [ "as an ai lan"; "guage model" ],
        "LLM conversational output artifact detected" );
      ( lit [ "thinking scr"; "atchpad" ],
        "AI reasoning scratchpad marker detected" );
      ( lit [ "ai think"; "ing note" ],
        "AI reasoning note marker detected" );
    ]
  in
  List.iter
    (fun (phrase, msg) ->
      match index_sub ~needle:phrase lower with
      | None -> ()
      | Some idx ->
          let after = idx + String.length phrase in
          let boundary_ok =
            after >= String.length lower || not (is_alpha lower.[after])
          in
          if boundary_ok then
            acc :=
              make_finding ~rule_id:"AI-001" ~severity:Sev_error ~category:AiMeta
                ~message:msg ~file ?line ~column:(idx + 1) ?member
                ~snippet:"[AI meta marker]" ()
              :: !acc)
    phrases;
  List.rev !acc

(* --- Configurable Substring Marker Scanners --- *)

let scan_configured_markers ~rule_id ~category ~message ~snippet_label ~file
    ?line ?member terms text =
  if terms = [] then []
  else
    let lower = String.lowercase_ascii text in
    let acc = ref [] in
    List.iter
      (fun raw ->
        let needle = String.lowercase_ascii (String.trim raw) in
        if needle <> "" then
          match index_sub ~needle lower with
          | None -> ()
          | Some idx ->
              acc :=
                make_finding ~rule_id ~severity:Sev_error ~category ~message
                  ~file ?line ~column:(idx + 1) ?member ~snippet:snippet_label
                  ()
                :: !acc)
      terms;
    List.rev !acc

let scan_proprietary_sdk ~config ~file ?line ?member ~binary_mode text =
  let cat = if binary_mode then BinaryLeak else ProprietarySdk in
  scan_configured_markers ~rule_id:"SDK-002" ~category:cat
    ~message:"Configured proprietary SDK marker detected"
    ~snippet_label:"[configured SDK marker]" ~file ?line ?member
    config.Config.sdk_markers text

let scan_custom_terms ~config ~file ?line ?member ~binary_mode text =
  let cat = if binary_mode then BinaryLeak else Custom in
  scan_configured_markers ~rule_id:"CUST-001" ~category:cat
    ~message:"Configured forbidden term detected"
    ~snippet_label:"[configured forbidden term]" ~file ?line ?member
    config.Config.forbidden_terms text

(* --- Permissive Policy Corporate-License Checks (LIC-PERM-001) --- *)

let is_license_or_manifest_file ?(config = Config.default) path =
  let base = String.lowercase_ascii (Platform.posix_basename path) in
  base = "license" || base = "license.md" || base = "license.txt"
  || base = "notice" || base = "notice.txt" || base = "notice.md"
  || base = "third_party_notices" || base = "third_party_notices.txt"
  || base = "third_party_notices.md"
  || base = "copying"
  || base = "cargo.toml" || base = "package.json" || base = "pyproject.toml"
  || base = "build.zig" || base = "build.zig.zon" || base = "makefile"
  || base = "cmakelists.txt" || base = "go.mod" || base = "dune-project"
  || base = "readme.md"
  || ends_with ~suffix:".opam" base
  || ends_with ~suffix:".toml" base
  || ends_with ~suffix:".json" base
  || Config.is_extra_manifest config base

let has_word_boundary hay idx len =
  let hlen = String.length hay in
  let left_ok = idx = 0 || not (is_alnum hay.[idx - 1]) in
  let right_ok = idx + len >= hlen || not (is_alnum hay.[idx + len]) in
  left_ok && right_ok

let is_llvm_exception_header lower =
  contains_sub ~needle:"llvm exceptions to the apache 2.0 license" lower
  || contains_sub ~needle:"llvm exception to the apache" lower

let is_llvm_exception_divider s =
  let t = String.trim s in
  String.length t >= 4
  && (String.for_all (fun c -> c = '=') t
     || String.for_all (fun c -> c = '-') t)

let is_gpl2_exception_marker msg =
  contains_sub ~needle:"GPLv2" msg || contains_sub ~needle:"GPL-2" msg

let scan_permissive_policy ?(allow_gpl2_exception = false) ?span_range ~file
    ?line ?member text =
  let lower = String.lowercase_ascii text in
  let markers =
    [
      (lit [ "poly"; "form" ], "Non-OSI-permissive PolyForm license reference");
      (lit [ "agpl"; "-3" ], "Non-OSI-permissive AGPL license reference");
      (lit [ "agpl"; "v3" ], "Non-OSI-permissive AGPL license reference");
      ( lit [ "affero general pub"; "lic license" ],
        "Non-OSI-permissive AGPL license text" );
      (lit [ "gpl"; "-2" ], "Non-OSI-permissive GPL-2 license reference");
      (lit [ "gpl"; "-3" ], "Non-OSI-permissive GPL-3 license reference");
      (lit [ "gpl"; "v2" ], "Non-OSI-permissive GPLv2 license reference");
      (lit [ "gpl"; "v3" ], "Non-OSI-permissive GPLv3 license reference");
      ( lit [ "gnu general pub"; "lic license" ],
        "Non-OSI-permissive GPL license text" );
      (lit [ "sspl"; "-1" ], "Non-OSI-permissive SSPL license reference");
      ( lit [ "server side pub"; "lic license" ],
        "Non-OSI-permissive SSPL license text" );
      (lit [ "bsl"; "-1.1" ], "Non-OSI-permissive BSL license reference");
      ( lit [ "business sou"; "rce license" ],
        "Non-OSI-permissive BSL license text" );
      (lit [ "mit"; "nc" ], "Non-OSI-permissive MITNC license reference");
      ( lit [ "no capt"; "ure license" ],
        "Non-OSI-permissive MITNC-1.1 license text" );
      ( lit [ "no clau"; "de license" ],
        "Non-OSI-permissive MITNC-1.0 license text" );
    ]
  in
  let acc = ref [] in
  List.iter
    (fun (needle, message) ->
      if not (allow_gpl2_exception && is_gpl2_exception_marker message) then
        match index_sub ~needle lower with
        | None -> ()
        | Some idx ->
            let nlen = String.length needle in
            let spans_seam =
              match span_range with
              | None -> true
              | Some (lo, hi) -> idx < lo && idx + nlen > hi
            in
            if spans_seam && has_word_boundary lower idx nlen then
              acc :=
                make_finding ~rule_id:"LIC-PERM-001" ~severity:Sev_error
                  ~category:License ~message ~file ?line ~column:(idx + 1)
                  ?member ~snippet:"[non-permissive license reference]" ()
                :: !acc)
    markers;
  List.rev !acc

(* --- Strict Header & Marker Policy Checks (CLEAN-001, CLEAN-002) --- *)

let scan_cleanroom_policy ~config ~file ?line ?member ~binary_mode text =
  let cat_compat = if binary_mode then BinaryLeak else LegacyCompat in
  let cat_sdk = if binary_mode then BinaryLeak else ProprietarySdk in
  let headers =
    scan_configured_markers ~rule_id:"CLEAN-001" ~category:cat_compat
      ~message:"Configured forbidden header or boilerplate detected"
      ~snippet_label:"[cleanroom header marker]" ~file ?line ?member
      config.Config.cleanroom_headers text
  in
  let markers =
    scan_configured_markers ~rule_id:"CLEAN-002" ~category:cat_sdk
      ~message:"Configured forbidden binary or runtime marker detected"
      ~snippet_label:"[cleanroom runtime marker]" ~file ?line ?member
      config.Config.cleanroom_markers text
  in
  headers @ markers

(* --- Unified Line & Binary-String Entry Points --- *)

let filter_findings ~config ~policy ~ignores ~rel_path ~line_text findings =
  List.filter
    (fun f ->
      Policy.is_rule_enabled_for_policy ~config policy f.rule_id
      && (not (Policy.is_rule_ignored ignores ~rule_id:f.rule_id rel_path))
      && not (Policy.has_inline_ignore ~rule_id:f.rule_id ~line:line_text))
    findings

let scan_line_ex ?(config = Config.default) ?(allow_gpl2_exception = false)
    ~policy ~ignores ~rel_path ~display_path ~line_no ?member line =
  let line = Platform.strip_cr line in
  if line = "" then []
  else
    let base =
      scan_local_paths ~file:display_path ~line:line_no ?member
        ~binary_mode:false line
      @ scan_emails ~config ~file:display_path ~line:line_no ?member
          ~binary_mode:false line
      @ scan_ssn ~file:display_path ~line:line_no ?member line
      @ scan_phone_numbers ~file:display_path ~line:line_no ?member line
      @ scan_payment_cards ~file:display_path ~line:line_no ?member line
      @ scan_ipv4 ~file:display_path ~line:line_no ?member ~binary_mode:false
          line
      @ scan_mac_addresses ~file:display_path ~line:line_no ?member line
      @ scan_secrets ~file:display_path ~line:line_no ?member ~binary_mode:false
          line
      @ scan_ai_markers ~file:display_path ~line:line_no ?member line
      @ scan_proprietary_sdk ~config ~file:display_path ~line:line_no ?member
          ~binary_mode:false line
      @ scan_custom_terms ~config ~file:display_path ~line:line_no ?member
          ~binary_mode:false line
    in
    let perm =
      if
        Policy.is_rule_enabled_for_policy ~config policy "LIC-PERM-001"
        && (is_license_or_manifest_file ~config rel_path
           || contains_sub_ci ~needle:"license" line)
      then
        let spdx_exc =
          contains_sub_ci ~needle:"apache-2.0 with llvm-exception" line
        in
        scan_permissive_policy
          ~allow_gpl2_exception:(allow_gpl2_exception || spdx_exc)
          ~file:display_path ~line:line_no ?member line
      else []
    in
    let cleanroom =
      if
        Policy.is_rule_enabled_for_policy ~config policy "CLEAN-001"
        || Policy.is_rule_enabled_for_policy ~config policy "CLEAN-002"
      then
        scan_cleanroom_policy ~config ~file:display_path ~line:line_no ?member
          ~binary_mode:false line
      else []
    in
    filter_findings ~config ~policy ~ignores ~rel_path ~line_text:line
      (base @ perm @ cleanroom)

let scan_line ?(config = Config.default) ~policy ~ignores ~rel_path
    ~display_path ~line_no ?member line =
  scan_line_ex ~config ~allow_gpl2_exception:false ~policy ~ignores ~rel_path
    ~display_path ~line_no ?member line

let scan_text ?(config = Config.default) ~policy ~ignores ~rel_path
    ~display_path ?member content =
  let lines = Platform.split_lines (Platform.strip_utf8_bom content) in
  let check_perm_wrap =
    Policy.is_rule_enabled_for_policy ~config policy "LIC-PERM-001"
    && is_license_or_manifest_file ~config rel_path
  in
  let rec go line_no llvm_exc_rem prev_line prev_exc acc = function
    | [] -> List.rev acc
    | raw_line :: rest ->
        let line = Platform.strip_cr raw_line in
        let lower = String.lowercase_ascii line in
        let next_exc_start =
          if is_llvm_exception_header lower then 25
          else if llvm_exc_rem > 0 && is_llvm_exception_divider line then 0
          else llvm_exc_rem
        in
        let in_exc = next_exc_start > 0 in
        let found =
          scan_line_ex ~config ~allow_gpl2_exception:in_exc ~policy ~ignores
            ~rel_path ~display_path ~line_no ?member line
        in
        let wrap_found =
          if
            check_perm_wrap && prev_line <> "" && line <> ""
            && (not (is_llvm_exception_divider prev_line))
            && not (is_llvm_exception_divider line)
          then
            let prev_len = String.length prev_line in
            let w_exc = in_exc && prev_exc in
            let joined_space = prev_line ^ " " ^ line in
            let space_hits =
              scan_permissive_policy ~allow_gpl2_exception:w_exc
                ~span_range:(prev_len, prev_len + 1)
                ~file:display_path ~line:(line_no - 1) ?member joined_space
              |> filter_findings ~config ~policy ~ignores ~rel_path
                   ~line_text:joined_space
            in
            let prev_end = prev_line.[prev_len - 1] in
            let line_start = line.[0] in
            let tight_hits =
              if
                prev_end = ' ' || prev_end = '\t' || line_start = ' '
                || line_start = '\t'
              then []
              else
                let joined_tight = prev_line ^ line in
                scan_permissive_policy ~allow_gpl2_exception:w_exc
                  ~span_range:(prev_len, prev_len)
                  ~file:display_path ~line:(line_no - 1) ?member joined_tight
                |> filter_findings ~config ~policy ~ignores ~rel_path
                     ~line_text:joined_tight
                |> List.filter (fun f ->
                       not
                         (List.exists
                            (fun g -> g.message = f.message)
                            space_hits))
            in
            space_hits @ tight_hits
          else []
        in
        let next_rem =
          if next_exc_start > 0 then next_exc_start - 1 else 0
        in
        go (line_no + 1) next_rem line in_exc
          (List.rev_append (found @ wrap_found) acc)
          rest
  in
  go 1 0 "" false [] lines

let scan_binary_string ?(config = Config.default) ~policy ~ignores ~rel_path
    ~display_path ~member text =
  if String.length text < 6 then []
  else
    let base =
      scan_local_paths ~file:display_path ~member ~binary_mode:true text
      @ scan_emails ~config ~file:display_path ~member ~binary_mode:true text
      @ scan_ipv4 ~file:display_path ~member ~binary_mode:true text
      @ scan_secrets ~file:display_path ~member ~binary_mode:true text
      @ scan_ai_markers ~file:display_path ~member text
      @ scan_proprietary_sdk ~config ~file:display_path ~member
          ~binary_mode:true text
      @ scan_custom_terms ~config ~file:display_path ~member ~binary_mode:true
          text
    in
    let cleanroom =
      if
        Policy.is_rule_enabled_for_policy ~config policy "CLEAN-001"
        || Policy.is_rule_enabled_for_policy ~config policy "CLEAN-002"
      then
        scan_cleanroom_policy ~config ~file:display_path ~member
          ~binary_mode:true text
      else []
    in
    List.filter
      (fun f ->
        Policy.is_rule_enabled_for_policy ~config policy f.rule_id
        && not (Policy.is_rule_ignored ignores ~rule_id:f.rule_id rel_path))
      (base @ cleanroom)
