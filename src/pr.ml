open Types

let find_exe name =
  match Platform.find_in_path name with
  | Some p -> Ok p
  | None -> Error (Printf.sprintf "%s executable not found in PATH" name)

let is_digits_only s =
  let len = String.length s in
  if len = 0 then false
  else
    let rec loop i =
      if i = len then true
      else if s.[i] >= '0' && s.[i] <= '9' then loop (i + 1)
      else false
    in
    loop 0

let is_valid_slug_char c =
  (c >= 'a' && c <= 'z')
  || (c >= 'A' && c <= 'Z')
  || (c >= '0' && c <= '9')
  || c = '_' || c = '.' || c = '-'

let is_valid_repo_slug s =
  match String.split_on_char '/' s with
  | [ owner; repo ] ->
      owner <> "" && repo <> ""
      && owner.[0] <> '-'
      && repo.[0] <> '-'
      && (not (contains_sub ~needle:".." owner))
      && (not (contains_sub ~needle:".." repo))
      && String.for_all is_valid_slug_char owner
      && String.for_all is_valid_slug_char repo
  | _ -> false

let is_valid_git_ref r =
  let len = String.length r in
  len > 0
  && r.[0] <> '-'
  && (not (String.contains r '\x00'))
  && (not (String.contains r ' '))
  && (not (String.contains r '\t'))
  && (not (String.contains r '\n'))
  && (not (String.contains r '\r'))

let is_prose_file rel =
  let lower = String.lowercase_ascii rel in
  ends_with ~suffix:".md" lower
  || ends_with ~suffix:".markdown" lower
  || ends_with ~suffix:".txt" lower
  || ends_with ~suffix:".rst" lower
  || ends_with ~suffix:".adoc" lower

let is_workflow_file rel =
  let lower = String.lowercase_ascii (Platform.normalize_rel_path rel) in
  (starts_with ~prefix:".github/workflows/" lower
   || contains_sub ~needle:"/.github/workflows/" lower
   || starts_with ~prefix:".tangled/" lower
   || contains_sub ~needle:"/.tangled/" lower)
  && (ends_with ~suffix:".yml" lower || ends_with ~suffix:".yaml" lower)

let is_sensitive_build_or_ci_file rel =
  let norm = String.lowercase_ascii (Platform.normalize_rel_path rel) in
  let base = Platform.posix_basename norm in
  is_workflow_file norm
  || starts_with ~prefix:".githooks/" norm
  || contains_sub ~needle:"/.githooks/" norm
  || starts_with ~prefix:".github/actions/" norm
  || base = "install.sh" || base = "install.ps1" || base = "bootstrap.sh"
  || base = "makefile" || base = "gnumakefile" || base = "cmakelists.txt"
  || base = "build.rs" || base = "setup.py" || base = "pyproject.toml"
  || base = "package.json" || base = "cargo.toml" || base = "go.mod"
  || base = "h.toml" || base = "dockerfile"
  || ends_with ~suffix:".spec" base

let is_binary_or_archive_path rel =
  let lower = String.lowercase_ascii (Platform.posix_basename rel) in
  let exts =
    [
      ".exe"; ".dll"; ".so"; ".dylib"; ".a"; ".lib"; ".o"; ".obj"; ".wasm";
      ".jar"; ".class"; ".pyc"; ".pyo"; ".whl"; ".zip"; ".7z"; ".tar"; ".gz";
      ".tgz"; ".xz"; ".zst"; ".rar"; ".bin"; ".elf"; ".pdb";
    ]
  in
  List.exists (fun ext -> ends_with ~suffix:ext lower) exts

let is_blob_exempt_file rel =
  let lower = String.lowercase_ascii (Platform.normalize_rel_path rel) in
  let base = Platform.posix_basename lower in
  ends_with ~suffix:".svg" lower
  || ends_with ~suffix:".lock" lower
  || base = "package-lock.json"
  || base = "yarn.lock"
  || base = "pnpm-lock.yaml"
  || base = "cargo.lock"
  || base = "sha256sums.txt"
  || ends_with ~suffix:".sha256" lower
  || ends_with ~suffix:".sig" lower
  || ends_with ~suffix:".pub" lower
  || ends_with ~suffix:".pem" lower

let is_comment_line ~rel line =
  let t = String.trim line in
  if t = "" then true
  else if is_workflow_file rel then t.[0] = '#'
  else
    let lower = String.lowercase_ascii rel in
    let hash_lang =
      ends_with ~suffix:".sh" lower
      || ends_with ~suffix:".ps1" lower
      || ends_with ~suffix:".py" lower
      || ends_with ~suffix:".rb" lower
      || ends_with ~suffix:".hln" lower
      || ends_with ~suffix:".hlv" lower
      || ends_with ~suffix:".yml" lower
      || ends_with ~suffix:".yaml" lower
      || ends_with ~suffix:".toml" lower
      || Platform.posix_basename lower = "makefile"
    in
    (hash_lang && t.[0] = '#')
    || starts_with ~prefix:"//" t
    || starts_with ~prefix:"/*" t
    || starts_with ~prefix:"* " t
    || starts_with ~prefix:"(*" t

let make_pr_finding ~config ~policy ~ignores ~rel ~rule_id ~severity ~category
    ~message ?line ?column ?member ?snippet ~line_text () =
  if
    (not (Policy.is_rule_enabled_for_policy ~config policy rule_id))
    || Policy.is_rule_ignored ignores ~rule_id rel
    || Policy.has_inline_ignore ~rule_id ~line:line_text
  then []
  else
    [
      {
        rule_id;
        severity;
        category;
        message;
        location = { file = rel; line; column; member };
        snippet;
      };
    ]

let check_hidden_and_bidi_bytes ~config ~policy ~ignores ~rel ~line_no line =
  let len = String.length line in
  let acc = ref [] in
  let emit ~severity ~col ~msg =
    let fs =
      make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-001" ~severity
        ~category:PrSecurity ~message:msg ~line:line_no ~column:col
        ~line_text:line ()
    in
    acc := List.rev_append fs !acc
  in
  let rec loop i =
    if i >= len then ()
    else
      let b0 = Char.code line.[i] in
      if b0 = 0 then (
        emit ~severity:Sev_error ~col:(i + 1)
          ~msg:"NUL byte (0x00) detected in added line";
        loop (i + 1))
      else if b0 < 0x20 && b0 <> 0x09 && b0 <> 0x0A && b0 <> 0x0D then (
        emit ~severity:Sev_error ~col:(i + 1)
          ~msg:(Printf.sprintf "Control byte (0x%02x) detected in added line" b0);
        loop (i + 1))
      else if b0 = 0x7F then (
        emit ~severity:Sev_error ~col:(i + 1)
          ~msg:"DEL control byte (0x7f) detected in added line";
        loop (i + 1))
      else if b0 = 0xD8 && i + 1 < len && Char.code line.[i + 1] = 0x9C then (
        emit ~severity:Sev_error ~col:(i + 1)
          ~msg:"Unicode Arabic Letter Mark (U+061C) bidi control detected";
        loop (i + 2))
      else if b0 = 0xE2 && i + 2 < len then (
        let b1 = Char.code line.[i + 1] in
        let b2 = Char.code line.[i + 2] in
        if b1 = 0x80 && b2 >= 0xAA && b2 <= 0xAE then (
          let cp = 0x202A + (b2 - 0xAA) in
          emit ~severity:Sev_error ~col:(i + 1)
            ~msg:
              (Printf.sprintf
                 "Trojan Source bidi override/embedding (U+%04X) detected" cp);
          loop (i + 3))
        else if b1 = 0x81 && b2 >= 0xA6 && b2 <= 0xA9 then (
          let cp = 0x2066 + (b2 - 0xA6) in
          emit ~severity:Sev_error ~col:(i + 1)
            ~msg:(Printf.sprintf "Trojan Source bidi isolate (U+%04X) detected" cp);
          loop (i + 3))
        else if b1 = 0x80 && (b2 = 0x8E || b2 = 0x8F) then (
          let cp = if b2 = 0x8E then 0x200E else 0x200F in
          emit ~severity:Sev_error ~col:(i + 1)
            ~msg:(Printf.sprintf "Bidi direction mark (U+%04X) detected" cp);
          loop (i + 3))
        else if b1 = 0x80 && b2 >= 0x8B && b2 <= 0x8D then (
          let cp = 0x200B + (b2 - 0x8B) in
          emit ~severity:Sev_warning ~col:(i + 1)
            ~msg:
              (Printf.sprintf "Zero-width invisible character (U+%04X) detected"
                 cp);
          loop (i + 3))
        else if b1 = 0x81 && b2 = 0xA0 then (
          emit ~severity:Sev_warning ~col:(i + 1)
            ~msg:"Word joiner invisible character (U+2060) detected";
          loop (i + 3))
        else loop (i + 1))
      else if
        b0 = 0xEF && i + 2 < len
        && Char.code line.[i + 1] = 0xBB
        && Char.code line.[i + 2] = 0xBF
        && i > 0
      then (
        emit ~severity:Sev_warning ~col:(i + 1)
          ~msg:"Unexpected mid-line UTF-8 BOM / zero-width no-break space (U+FEFF)";
        loop (i + 3))
      else loop (i + 1)
  in
  loop 0;
  List.rev !acc

let has_long_opaque_blob line =
  let len = String.length line in
  if len < 180 then false
  else
    let is_b64 c =
      (c >= 'A' && c <= 'Z')
      || (c >= 'a' && c <= 'z')
      || (c >= '0' && c <= '9')
      || c = '+' || c = '/' || c = '='
    in
    let has_upper = ref false in
    let has_lower = ref false in
    let has_digit = ref false in
    let run = ref 0 in
    let found = ref false in
    for i = 0 to len - 1 do
      if not !found then
        let c = line.[i] in
        if is_b64 c then (
          incr run;
          if c >= 'A' && c <= 'Z' then has_upper := true
          else if c >= 'a' && c <= 'z' then has_lower := true
          else if c >= '0' && c <= '9' then has_digit := true;
          if !run >= 180 && !has_upper && !has_lower && !has_digit then
            found := true)
        else (
          run := 0;
          has_upper := false;
          has_lower := false;
          has_digit := false)
    done;
    !found

let is_hex_digit c =
  (c >= '0' && c <= '9')
  || (c >= 'a' && c <= 'f')
  || (c >= 'A' && c <= 'F')

let has_hex_shellcode_blob line =
  let len = String.length line in
  let rec go i run =
    if run >= 16 then true
    else if i + 3 < len
            && line.[i] = '\\'
            && (line.[i + 1] = 'x' || line.[i + 1] = 'X')
            && is_hex_digit line.[i + 2]
            && is_hex_digit line.[i + 3]
    then go (i + 4) (run + 1)
    else if i < len then go (i + 1) 0
    else false
  in
  go 0 0

let pipe_to_shell_re =
  Str.regexp_case_fold
    "\\(curl\\|wget\\|fetch\\).*|[ \t]*\\(sudo[ \t]+\\)?\\(env[ \t]+\\)?\\(/bin/\\|/usr/bin/\\)?\\(sh\\|bash\\|dash\\|zsh\\|python[0-9.]*\\|perl\\|ruby\\|node\\|iex\\)"

let base64_to_shell_re =
  Str.regexp_case_fold
    "base64[ \t]+\\(-d\\|--decode\\).*|[ \t]*\\(sh\\|bash\\|dash\\|zsh\\|python[0-9.]*\\|perl\\|eval\\)"

let encoded_exec_re =
  Str.regexp_case_fold
    "\\(powershell\\|pwsh\\).*\\(-enc\\|-encodedcommand\\|frombase64string\\)"

let eval_encoded_re =
  Str.regexp_case_fold
    "\\(eval\\|exec\\)[ \t]*(.*\\(base64\\|b64decode\\|atob(\\|fromhex\\|zlib\\.decompress\\)"

let rev_shell_re = Str.regexp "/dev/tcp/[^ \t'\"]+"

let matches_re re s =
  try
    let _ = Str.search_forward re s 0 in
    true
  with Not_found -> false

let exec_review_patterns =
  [
    (lit [ "ev"; "al(" ], "eval() call");
    (lit [ "ex"; "ec(" ], "exec() call");
    (lit [ "os.sys"; "tem(" ], "os.system() shell call");
    (lit [ "po"; "pen(" ], "popen() subprocess call");
    (lit [ "sys"; "tem(" ], "system() shell call");
    (lit [ "dlo"; "pen(" ], "dlopen() dynamic library load");
    (lit [ "dl"; "sym(" ], "dlsym() dynamic symbol lookup");
    (lit [ "LoadLib"; "rary" ], "LoadLibrary() dynamic library load");
    (lit [ "GetProcAdd"; "ress" ], "GetProcAddress() dynamic lookup");
    (lit [ "ShellExe"; "cute" ], "ShellExecute() invocation");
    (lit [ "Win"; "Exec" ], "WinExec() invocation");
    (lit [ "CreateProc"; "ess" ], "CreateProcess() invocation");
    (lit [ "ptr"; "ace(" ], "ptrace() call");
    (lit [ "Invoke-Expr"; "ession" ], "Invoke-Expression dynamic execution");
    (lit [ "bash "; "-c" ], "bash -c shell execution");
    (lit [ "sh "; "-c" ], "sh -c shell execution");
    (lit [ "cu"; "rl " ], "curl network command");
    (lit [ "wg"; "et " ], "wget network command");
    (lit [ "Invoke-Web"; "Request" ], "Invoke-WebRequest download");
    (lit [ "requests."; "post(" ], "HTTP POST call");
    (lit [ "urllib."; "request" ], "urllib.request network call");
    (lit [ "Runtime.getRuntime()."; "exec" ], "Java Runtime.exec call");
    (lit [ "Process."; "Start" ], ".NET Process.Start call");
  ]

let exfil_hosts =
  [
    lit [ "ng"; "rok" ];
    lit [ "trycloud"; "flare.com" ];
    lit [ "paste"; "bin.com" ];
    lit [ "trans"; "fer.sh" ];
    lit [ "webhook."; "site" ];
    lit [ "request"; "bin" ];
    lit [ "pipedream."; "net" ];
    lit [ "oast"; "ify.com" ];
    lit [ "interact."; "sh" ];
    lit [ "burpcollab"; "orator" ];
  ]

let unpinned_action_re = Str.regexp_case_fold "uses:[ \t]*[^#]+@\\(main\\|master\\|head\\)[ \t]*$"

let matches_with_left_boundary ~needle line =
  let lower_line = String.lowercase_ascii line in
  let lower_needle = String.lowercase_ascii needle in
  let nlen = String.length lower_needle in
  if nlen = 0 then false
  else
    let need_boundary =
      let c = lower_needle.[0] in
      (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
    in
    let is_word c =
      (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c = '_'
    in
    let rec go pos =
      match index_sub ~start:pos ~needle:lower_needle lower_line with
      | None -> false
      | Some idx ->
          if (not need_boundary) || idx = 0 || not (is_word lower_line.[idx - 1])
          then true
          else go (idx + 1)
    in
    go 0

let check_line_pr_rules ~config ~policy ~ignores ~rel ~line_no ~in_run_block line =
  let acc = ref [] in
  let add fs = acc := List.rev_append fs !acc in
  (* PR-001 always runs, even in docs/comments (Trojan Source works anywhere). *)
  add (check_hidden_and_bidi_bytes ~config ~policy ~ignores ~rel ~line_no line);
  let prose = is_prose_file rel in
  let comment = (not prose) && is_comment_line ~rel line in
  let lower = String.lowercase_ascii line in
  (* PR-003: high-risk download-and-exec / encoded payload / shellcode *)
  if (not prose) && not comment then (
    if matches_re pipe_to_shell_re line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-003"
           ~severity:Sev_error ~category:PrSecurity
           ~message:"Download-and-execute pipeline detected" ~line:line_no
           ~snippet:(String.trim line) ~line_text:line ());
    if matches_re base64_to_shell_re line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-003"
           ~severity:Sev_error ~category:PrSecurity
           ~message:"Base64-decoded payload piped to shell/interpreter"
           ~line:line_no ~snippet:(String.trim line) ~line_text:line ());
    if matches_re encoded_exec_re line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-003"
           ~severity:Sev_error ~category:PrSecurity
           ~message:"Encoded PowerShell execution pattern detected"
           ~line:line_no ~snippet:(String.trim line) ~line_text:line ());
    if matches_re eval_encoded_re line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-003"
           ~severity:Sev_error ~category:PrSecurity
           ~message:"eval/exec over decoded or decompressed payload detected"
           ~line:line_no ~snippet:(String.trim line) ~line_text:line ());
    if has_hex_shellcode_blob line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-003"
           ~severity:Sev_error ~category:PrSecurity
           ~message:"Long hex-escaped byte sequence (possible shellcode) detected"
           ~line:line_no ~line_text:line ());
    if matches_re rev_shell_re line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-003"
           ~severity:Sev_error ~category:PrSecurity
           ~message:"Reverse-shell /dev/tcp redirection detected" ~line:line_no
           ~snippet:(String.trim line) ~line_text:line ()));
  (* PR-002: review-worthy exec/dlopen/eval/network calls *)
  if (not prose) && not comment then (
    List.iter
      (fun (pat, label) ->
        if matches_with_left_boundary ~needle:pat line then
          add
            (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-002"
               ~severity:Sev_warning ~category:PrSecurity
               ~message:(Printf.sprintf "Review %s added in PR" label)
               ~line:line_no ~snippet:pat ~line_text:line ()))
      exec_review_patterns;
    if contains_sub_ci ~needle:"shell=true" line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-002"
           ~severity:Sev_warning ~category:PrSecurity
           ~message:"Review subprocess shell=True added in PR" ~line:line_no
           ~line_text:line ()));
  (* PR-005: GitHub Actions workflow hazards *)
  if is_workflow_file rel && not comment then (
    if contains_sub_ci ~needle:"pull_request_target" line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-005"
           ~severity:Sev_error ~category:PrSecurity
           ~message:
             "pull_request_target runs with write/secret privileges against PR context"
           ~line:line_no ~snippet:"pull_request_target" ~line_text:line ());
    if contains_sub_ci ~needle:"write-all" line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-005"
           ~severity:Sev_error ~category:PrSecurity
           ~message:"Workflow grants permissions: write-all" ~line:line_no
           ~snippet:"write-all" ~line_text:line ());
    if in_run_block && contains_sub_ci ~needle:"${{ github.event." line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-005"
           ~severity:Sev_error ~category:PrSecurity
           ~message:
             "Untrusted ${{ github.event.* }} expression interpolated in run block"
           ~line:line_no ~line_text:line ());
    if
      contains_sub_ci ~needle:"contents: write" line
      || contains_sub_ci ~needle:"packages: write" line
      || contains_sub_ci ~needle:"id-token: write" line
      || contains_sub_ci ~needle:"actions: write" line
    then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-005"
           ~severity:Sev_warning ~category:PrSecurity
           ~message:"Workflow requests elevated write/id-token permission"
           ~line:line_no ~snippet:(String.trim line) ~line_text:line ());
    if matches_re unpinned_action_re line then
      add
        (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-005"
           ~severity:Sev_warning ~category:PrSecurity
           ~message:"GitHub Action is pinned to a mutable branch (@main/@master/@HEAD)"
           ~line:line_no ~snippet:(String.trim line) ~line_text:line ()));
  (* PR-007: exfiltration/tunnel hosts or long opaque encoded blobs *)
  if not comment then
    List.iter
      (fun host ->
        if contains_sub ~needle:host lower then
          add
            (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-007"
               ~severity:Sev_warning ~category:PrSecurity
               ~message:
                 (Printf.sprintf
                    "Suspicious paste/tunnel/webhook endpoint indicator (%s)"
                    host)
               ~line:line_no ~snippet:host ~line_text:line ()))
      exfil_hosts;
  if (not prose) && (not (is_blob_exempt_file rel)) && has_long_opaque_blob line
  then
    add
      (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-007"
         ~severity:Sev_warning ~category:PrSecurity
         ~message:"Long opaque base64-like blob (>= 180 chars) added in PR"
         ~line:line_no ~line_text:line ());
  List.rev !acc

let parse_diff_file_header line =
  if starts_with ~prefix:"diff --git a/" line then
    match index_sub ~needle:" b/" line with
    | Some idx ->
        Some
          (Platform.normalize_rel_path
             (String.sub line (idx + 3) (String.length line - idx - 3)))
    | None -> None
  else None

let count_leading_spaces s =
  let len = String.length s in
  let rec loop i = if i < len && s.[i] = ' ' then loop (i + 1) else i in
  loop 0

let scan_pr_diff ?(config = Config.default) ~policy ~ignores
    ?(identical_files = []) diff_text =
  let lines = Platform.split_lines diff_text in
  let cur_file = ref None in
  let cur_line = ref 0 in
  let in_run_block = ref false in
  let run_indent = ref 0 in
  let touched = ref [] in
  let add_touched p =
    if not (List.mem p !touched) then touched := p :: !touched
  in
  let findings = ref [] in
  let add_all fs = findings := List.rev_append fs !findings in
  let scanned_bytes = ref 0 in
  let check_file_header_meta rel line =
    if
      not (List.mem rel identical_files)
      && not (Policy.is_path_ignored ignores rel)
    then (
      if contains_sub ~needle:"120000" line then
        add_all
          (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-006"
             ~severity:Sev_warning ~category:PrSecurity
             ~message:"Symlink entry (mode 120000) added or modified in PR"
             ~line_text:line ())
      else if
        starts_with ~prefix:"new file mode 100755" line
        || (starts_with ~prefix:"new mode 100755" line)
      then
        add_all
          (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-006"
             ~severity:Sev_warning ~category:PrSecurity
             ~message:"Executable file mode (100755) set in PR"
             ~line_text:line ())
      else if
        starts_with ~prefix:"GIT binary patch" line
        || (starts_with ~prefix:"Binary files " line
            && ends_with ~suffix:" differ" line
            && not (contains_sub ~needle:" and /dev/null differ" line))
      then
        add_all
          (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-006"
             ~severity:Sev_warning ~category:PrSecurity
             ~message:"Binary file added or modified in PR diff"
             ~line_text:line ()))
  in
  List.iter
    (fun line ->
      if starts_with ~prefix:"diff --git " line then (
        in_run_block := false;
        run_indent := 0;
        match parse_diff_file_header line with
        | Some rel ->
            cur_file := Some rel;
            add_touched rel
        | None -> cur_file := None)
      else if starts_with ~prefix:"+++ b/" line then (
        let rel =
          Platform.normalize_rel_path
            (String.sub line 6 (String.length line - 6))
        in
        cur_file := Some rel;
        add_touched rel)
      else if starts_with ~prefix:"+++ /dev/null" line then cur_file := None
      else if starts_with ~prefix:"@@ " line then (
        in_run_block := false;
        match Git.parse_hunk_new_start line with
        | Some n -> cur_line := n
        | None -> ())
      else if
        starts_with ~prefix:"new file mode " line
        || starts_with ~prefix:"new mode " line
        || starts_with ~prefix:"GIT binary patch" line
        || starts_with ~prefix:"Binary files " line
      then (
        match !cur_file with
        | Some rel -> check_file_header_meta rel line
        | None -> ())
      else if
        String.length line > 0
        && (line.[0] = '+' || line.[0] = ' ')
        && not (starts_with ~prefix:"+++ " line)
      then (
        let is_added = line.[0] = '+' in
        let content = String.sub line 1 (String.length line - 1) in
        (match !cur_file with
        | Some rel ->
            if is_workflow_file rel then (
              let trimmed = String.trim content in
              let ind = count_leading_spaces content in
              if trimmed <> "" && not (starts_with ~prefix:"#" trimmed) then
                if !in_run_block && ind <= !run_indent then
                  in_run_block := false;
              if
                starts_with ~prefix:"run:" trimmed
                || starts_with ~prefix:"- run:" trimmed
              then (
                in_run_block := true;
                run_indent := ind));
            if
              is_added
              && not (List.mem rel identical_files)
              && not (Policy.is_path_ignored ignores rel)
            then (
              scanned_bytes := !scanned_bytes + String.length content + 1;
              let base_fs =
                Rules.scan_line ~config ~policy ~ignores ~rel_path:rel
                  ~display_path:rel ~line_no:!cur_line content
              in
              let pr_fs =
                check_line_pr_rules ~config ~policy ~ignores ~rel
                  ~line_no:!cur_line ~in_run_block:!in_run_block content
              in
              add_all base_fs;
              add_all pr_fs)
        | None -> ());
        incr cur_line))
    lines;
  let files = List.rev !touched in
  List.iter
    (fun rel ->
      if List.mem rel identical_files then
        add_all
          (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-008"
             ~severity:Sev_info ~category:GitHygiene
             ~message:
               "File matches base ref byte-for-byte (likely replayed commit in PR branch)"
             ~line_text:"" ())
      else if not (Policy.is_path_ignored ignores rel) then (
        let pfs =
          Rules.check_path ~config ~policy ~rel_path:rel ~display_path:rel ()
          |> List.filter (fun f ->
                 not (Policy.is_rule_ignored ignores ~rule_id:f.rule_id rel))
        in
        add_all pfs;
        if is_sensitive_build_or_ci_file rel then
          add_all
            (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-004"
               ~severity:Sev_warning ~category:PrSecurity
               ~message:
                 "Sensitive CI, installer, hook, build, or manifest file modified in PR"
               ~line_text:"" ());
        if is_binary_or_archive_path rel then
          add_all
            (make_pr_finding ~config ~policy ~ignores ~rel ~rule_id:"PR-006"
               ~severity:Sev_warning ~category:PrSecurity
               ~message:
                 "Binary, compiled artifact, or archive path touched in PR"
               ~line_text:"" ())))
    files;
  (files, dedup_and_sort_findings !findings, !scanned_bytes)

(* Minimal JSON string extractor for `gh pr view --json` output without extra deps. *)
let extract_json_strings_for_key ~key json =
  let needle = "\"" ^ key ^ "\":" in
  let len = String.length json in
  let parse_json_str start =
    if start >= len || json.[start] <> '"' then None
    else
      let buf = Buffer.create 64 in
      let rec go i =
        if i >= len then None
        else
          match json.[i] with
          | '"' -> Some (Buffer.contents buf, i + 1)
          | '\\' when i + 1 < len -> (
              match json.[i + 1] with
              | '"' -> Buffer.add_char buf '"'; go (i + 2)
              | '\\' -> Buffer.add_char buf '\\'; go (i + 2)
              | 'n' -> Buffer.add_char buf '\n'; go (i + 2)
              | 'r' -> Buffer.add_char buf '\r'; go (i + 2)
              | 't' -> Buffer.add_char buf '\t'; go (i + 2)
              | '/' -> Buffer.add_char buf '/'; go (i + 2)
              | c -> Buffer.add_char buf c; go (i + 2))
          | c -> Buffer.add_char buf c; go (i + 1)
      in
      go (start + 1)
  in
  let rec skip_ws i =
    if i < len && (json.[i] = ' ' || json.[i] = '\t' || json.[i] = '\n' || json.[i] = '\r')
    then skip_ws (i + 1)
    else i
  in
  let rec go pos acc =
    match index_sub ~start:pos ~needle json with
    | None -> List.rev acc
    | Some idx ->
        let val_pos = skip_ws (idx + String.length needle) in
        (match parse_json_str val_pos with
        | Some (s, next_pos) -> go next_pos (s :: acc)
        | None -> go (idx + String.length needle) acc)
  in
  go 0 []

let scan_text_blob ~config ~policy ~ignores ~label text =
  let lines = Platform.split_lines text in
  let acc = ref [] in
  List.iteri
    (fun i line ->
      let line_no = i + 1 in
      let fs =
        Rules.scan_line ~config ~policy ~ignores ~rel_path:label
          ~display_path:label ~line_no line
      in
      let hfs =
        check_hidden_and_bidi_bytes ~config ~policy ~ignores ~rel:label ~line_no
          line
      in
      acc := List.rev_append (fs @ hfs) !acc)
    lines;
  List.rev !acc

let compare_local_identical_files ~git ~repo_dir ~base_ref ~head_ref files =
  List.filter
    (fun rel ->
      match
        ( Git.run_git_bytes ~git ~repo_dir [ "show"; base_ref ^ ":" ^ rel ],
          Git.run_git_bytes ~git ~repo_dir [ "show"; head_ref ^ ":" ^ rel ] )
      with
      | Ok b1, Ok b2 -> Bytes.equal b1 b2
      | _ -> false)
    files

let scan_local_range ?(config = Config.default) ~policy ~repo_dir ~base_ref
    ~head_ref () : (scan_result, string) result =
  if not (is_valid_git_ref base_ref) then
    Error (Printf.sprintf "Invalid base ref: %s" base_ref)
  else if not (is_valid_git_ref head_ref) then
    Error (Printf.sprintf "Invalid head ref: %s" head_ref)
  else
    let t0 = Unix.gettimeofday () in
    match Git.find_git () with
    | Error e -> Error e
    | Ok git -> (
        match Git.run_git ~git ~repo_dir [ "rev-parse"; "--show-toplevel" ] with
        | Error e -> Error e
        | Ok (code, _, err) when code <> 0 ->
            Error
              (Printf.sprintf "Not a git repository (%s): %s" repo_dir
                 (String.trim err))
        | Ok (_, top_out, _) ->
            let root = String.trim top_out in
            let ignores =
              Policy.merge_config_ignores
                (Policy.load_ignore_for_root root)
                config
            in
            let range = base_ref ^ ".." ^ head_ref in
            let names =
              match
                Git.run_git ~git ~repo_dir:root
                  [ "diff"; "--name-status"; "-z"; base_ref; head_ref ]
              with
              | Ok (0, out, _) ->
                  Git.parse_staged_name_status out
                  |> List.filter_map (fun (st, p) ->
                         if st <> "" && st.[0] = 'D' then None
                         else Some (Platform.normalize_rel_path p))
              | _ -> []
            in
            let identical =
              compare_local_identical_files ~git ~repo_dir:root ~base_ref
                ~head_ref names
            in
            let diff_out =
              match
                Git.run_git ~git ~repo_dir:root
                  [ "diff"; "--unified=3"; "--no-color"; base_ref; head_ref ]
              with
              | Ok (0, out, _) -> Ok out
              | Ok (code, _, err) ->
                  Error
                    (Printf.sprintf "git diff failed (%d): %s" code
                       (String.trim err))
              | Error e -> Error e
            in
            (match diff_out with
            | Error e -> Error e
            | Ok raw_diff ->
                let files, diff_findings, diff_bytes =
                  scan_pr_diff ~config ~policy ~ignores
                    ~identical_files:identical raw_diff
                in
                let all_findings = ref diff_findings in
                let add_all fs = all_findings := List.rev_append fs !all_findings in
                let bin_paths =
                  match
                    Git.run_git ~git ~repo_dir:root
                      [ "diff"; "--numstat"; "-z"; base_ref; head_ref ]
                  with
                  | Ok (0, out, _) ->
                      Git.parse_staged_binary_numstat out
                      |> List.map Platform.normalize_rel_path
                  | _ -> []
                in
                let total_bytes = ref diff_bytes in
                let bin_count = ref 0 in
                let arc_count = ref 0 in
                List.iter
                  (fun rel ->
                    if
                      (not (List.mem rel identical))
                      && not (Policy.is_path_ignored ignores rel)
                    then
                      match
                        Git.run_git_bytes ~git ~repo_dir:root
                          [ "show"; head_ref ^ ":" ^ rel ]
                      with
                      | Ok raw ->
                          let out =
                            Artifact.scan_bytes ~config ~policy ~ignores
                              ~rel_path:rel ~display_path:rel raw
                          in
                          total_bytes := !total_bytes + out.bytes_scanned;
                          bin_count := !bin_count + out.binaries_scanned;
                          arc_count := !arc_count + out.archives_scanned;
                          add_all out.findings
                      | Error _ -> ())
                  bin_paths;
                (match
                   Git.run_git ~git ~repo_dir:root
                     [ "log"; "--format=%B%n---"; range ]
                 with
                | Ok (0, log_out, _) ->
                    add_all
                      (scan_text_blob ~config ~policy ~ignores
                         ~label:"<pr-commits>" log_out)
                | _ -> ());
                let elapsed_ms = (Unix.gettimeofday () -. t0) *. 1000.0 in
                Ok
                  {
                    policy;
                    findings = dedup_and_sort_findings !all_findings;
                    stats =
                      {
                        files_scanned = List.length files;
                        bytes_scanned = !total_bytes;
                        binaries_scanned = !bin_count;
                        archives_scanned = !arc_count;
                        domains_used = 1;
                        elapsed_ms;
                      };
                  }))

let scan_patch_file ?(config = Config.default) ~policy ~patch_path
    ?(repo_dir = ".") () : (scan_result, string) result =
  if not (Sys.file_exists patch_path) then
    Error (Printf.sprintf "Patch file not found: %s" patch_path)
  else
    let t0 = Unix.gettimeofday () in
    let ignores =
      Policy.merge_config_ignores
        (Policy.load_ignore_for_root repo_dir)
        config
    in
    let content = License.read_file_string patch_path in
    let files, findings, bytes_scanned =
      scan_pr_diff ~config ~policy ~ignores content
    in
    let elapsed_ms = (Unix.gettimeofday () -. t0) *. 1000.0 in
    Ok
      {
        policy;
        findings;
        stats =
          {
            files_scanned = List.length files;
            bytes_scanned;
            binaries_scanned = 0;
            archives_scanned = 0;
            domains_used = 1;
            elapsed_ms;
          };
      }

let scan_github_pr ?(config = Config.default) ~policy ~pr_number ?repo
    ?(repo_dir = ".") () : (scan_result, string) result =
  if not (is_digits_only pr_number) then
    Error (Printf.sprintf "Invalid PR number '%s' (expected digits)" pr_number)
  else
    match repo with
    | Some slug when not (is_valid_repo_slug slug) ->
        Error
          (Printf.sprintf "Invalid --repo '%s' (expected owner/name)" slug)
    | _ -> (
        let t0 = Unix.gettimeofday () in
        match find_exe "gh" with
        | Error e -> Error e
        | Ok gh -> (
            let repo_args =
              match repo with Some r -> [ "-R"; r ] | None -> []
            in
            let view_args =
              [ "pr"; "view"; pr_number ]
              @ repo_args
              @ [ "--json"; "number,title,baseRefName,headRefName,commits" ]
            in
            let diff_args = [ "pr"; "diff"; pr_number ] @ repo_args in
            let meta_findings =
              match
                Platform.run_cmd gh (Array.of_list (gh :: view_args))
              with
              | Ok (0, json_out, _) ->
                  let ignores =
                    Policy.merge_config_ignores
                      (Policy.load_ignore_for_root repo_dir)
                      config
                  in
                  let msgs =
                    extract_json_strings_for_key ~key:"messageHeadline" json_out
                    @ extract_json_strings_for_key ~key:"messageBody" json_out
                  in
                  List.concat_map
                    (fun m ->
                      scan_text_blob ~config ~policy ~ignores
                        ~label:(Printf.sprintf "<pr#%s-commit-msg>" pr_number)
                        m)
                    msgs
              | _ -> []
            in
            match Platform.run_cmd gh (Array.of_list (gh :: diff_args)) with
            | Error e -> Error e
            | Ok (code, _, err) when code <> 0 ->
                Error
                  (Printf.sprintf "gh pr diff failed (%d): %s" code
                     (String.trim err))
            | Ok (_, diff_out, _) ->
                let ignores =
                  Policy.merge_config_ignores
                    (Policy.load_ignore_for_root repo_dir)
                    config
                in
                let files, diff_findings, bytes_scanned =
                  scan_pr_diff ~config ~policy ~ignores diff_out
                in
                let elapsed_ms = (Unix.gettimeofday () -. t0) *. 1000.0 in
                Ok
                  {
                    policy;
                    findings =
                      dedup_and_sort_findings (meta_findings @ diff_findings);
                    stats =
                      {
                        files_scanned = List.length files;
                        bytes_scanned;
                        binaries_scanned = 0;
                        archives_scanned = 0;
                        domains_used = 1;
                        elapsed_ms;
                      };
                  }))
