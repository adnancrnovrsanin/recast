# PuTTYgen clean-room migration playbook

This playbook runs a `clean-room` migration of pinned PuTTYgen `0.83` under `desktop:native` and `trusted` execution policy. Keep the fetched binary and your migration workspace outside the `recast` git repository.

## 1. Fetch the pinned Target outside the repository

Download the official `0.83` Windows 64-bit `puttygen.exe` binary into an external directory and verify its SHA-256 checksum against `pilots/puttygen/acceptance_checklist.json`.

```powershell
python pilots/puttygen/fetch_target.py --dest C:\work\targets\puttygen-0.83
```

Expected SHA-256 for `w64/puttygen.exe`: `b7d3b317e623948a735e01a495be16df20badeab62d7bf3cf1ba61367a92da86`. Passing any destination inside the `recast` repository exits with code `2`.

## 2. Verify toolchain and initialize the workspace

Check desktop tooling first, then initialize a clean external workspace.

```powershell
recast doctor --profile desktop --json
recast setup --profile desktop
mkdir C:\work\migrations\puttygen-recast
cd C:\work\migrations\puttygen-recast
recast init `
  --target C:\work\targets\puttygen-0.83\puttygen.exe `
  --kind binary `
  --mode migration `
  --isolation clean-room `
  --trust trusted `
  --profile desktop `
  --subprofile desktop:native
```

## 3. Run Recon and clear the opening Milestone

Without `--input`, `recast recon` creates only a single placeholder `s1` `Slice`. Write `recon-draft.json` in your external workspace to seed `crown_jewels` and the `Slice Queue` from `pilots/puttygen/acceptance_checklist.json`, then run `Recon` with `--input`.

```json
{
  "schema_version": 1,
  "crown_jewels": [
    {
      "id": "cj-ppk",
      "name": "PPK v2/v3 serialization and MAC",
      "location": "ppk-format",
      "risk": "Exact byte layout, Argon2id parameters, and HMAC-SHA-256 verification must match PuTTYgen 0.83"
    }
  ],
  "slices": [
    { "id": "ppk-format", "title": "PPK v2 and v3 Crown Jewel serialization", "group": "crown-jewel", "order": 1, "depends_on": [] },
    { "id": "keygen-rsa", "title": "RSA keypair generation", "group": "crypto", "order": 2, "depends_on": ["ppk-format"] },
    { "id": "keygen-ed25519", "title": "Ed25519 keypair generation", "group": "crypto", "order": 3, "depends_on": ["ppk-format"] },
    { "id": "keygen-ecdsa", "title": "ECDSA keypair generation", "group": "crypto", "order": 4, "depends_on": ["ppk-format"] },
    { "id": "fingerprints", "title": "Key fingerprint formatting", "group": "crypto", "order": 5, "depends_on": ["keygen-rsa", "keygen-ed25519", "keygen-ecdsa"] },
    { "id": "passphrase-crypto", "title": "Passphrase protection and KDF", "group": "crypto", "order": 6, "depends_on": ["ppk-format"] },
    { "id": "openssh-interop", "title": "OpenSSH and ssh.com import and export", "group": "interop", "order": 7, "depends_on": ["ppk-format", "passphrase-crypto"] },
    { "id": "gui-workbench", "title": "GUI controls and visual parity", "group": "ui", "order": 8, "depends_on": ["ppk-format"] }
  ]
}
```

```powershell
recast recon --input .\recon-draft.json
recast pause status --json
```

Inspect `.recast/recon.md` to confirm `subprofile` is `desktop:native`, dependencies and entry points are mapped, and `ppk-format` is marked as the `Crown Jewel`. When ready to proceed, clear the `after_recon` `Milestone` pause.

```powershell
recast pause resume
```

## 4. Execute required Slices

Work through the `Slice Queue` in order:

1. `ppk-format`: PPK v2 and v3 header structure, HMAC-SHA-256 MAC calculation, and golden input-output vectors.
2. `keygen-rsa`: RSA keypair generation, bit-length selection, and MPInt encoding.
3. `keygen-ed25519`: Ed25519 keypair generation and SSH wire encoding.
4. `keygen-ecdsa`: ECDSA nistp256, nistp384, and nistp521 keypair generation.
5. `fingerprints`: SSH-2 SHA-256 and MD5 fingerprint formatting.
6. `passphrase-crypto`: AES-256-CBC passphrase encryption and Argon2id KDF for PPK v3.
7. `openssh-interop`: OpenSSH PEM, OpenSSH new-format, and ssh.com import and export.
8. `gui-workbench`: Win32 dialog controls and layout screenshots.

For each `Slice`, run the five-phase loop. Keep `.recast/vault/` off limits to Builder in `clean-room` `Isolation Mode` so Builder reads only `.recast/slices/<id>/spec.md` and golden fixtures.

### Example Slice flow for the PPK Crown Jewel

```powershell
recast slice start ppk-format
recast ghidra start
recast ghidra query list_functions --params '{"limit":100}'
recast tool desktop:native frida_runner --params '{"target":"C:\\work\\targets\\puttygen-0.83\\puttygen.exe"}'
recast evidence add --id ev-ppk-vectors --kind fixture --file .\ppk_golden.json --summary "PPK v2 and v3 golden vectors from PuTTYgen 0.83"
recast claim add --id c-ppk-mac --slice ppk-format --statement "PPK v3 computes HMAC-SHA-256 over cipher, kdf, comment, public blob, and encrypted private blob" --status unknown
recast claim prove c-ppk-mac --evidence ev-ppk-vectors
recast slice decide ppk-format --behavior "PPK v2 and v3 serialization and MAC parity" --kind parity --claim c-ppk-mac
# Author clean-room .recast/slices/ppk-format/spec.md (no .recast/vault/ paths or disassembly identifiers)
recast slice build ppk-format
recast slice check-add ppk-format --id chk-ppk --kind parity --fixtures-dir . -- cargo test --manifest-path .\candidate\Cargo.toml
recast slice check ppk-format
recast slice verify ppk-format
```

For `gui-workbench`, capture UI tree controls and screenshots during Study and Check. Snapshots are stored under `.recast/vault/ui_trees/` and screenshots are stored under `.recast/vault/screenshots/`.

```powershell
recast tool desktop:native ui_tree_snapshot --params '{"window_title":"PuTTY Key Generator"}'
recast tool desktop:native ui_tree_screenshot --params '{"window_title":"PuTTY Key Generator"}'
```

## 5. Fault injection: live Claim refutation cascade

Test refutation recovery after `ppk-format` and at least one dependent `Slice` such as `passphrase-crypto` reach `verified`.

1. Record a counterexample `Evidence` item showing an edge case missed by the earlier `Claim`.

```powershell
recast evidence add --id ev-ppk-counter --kind trace --file .\ppk_v3_argon2_edge.txt --summary "Counterexample showing Argon2id salt length edge case in PPK v3"
```

2. Refute the `proven` `Claim` from a later `Slice`.

```powershell
recast claim refute c-ppk-mac --by-slice openssh-interop --evidence ev-ppk-counter --reason "PPK v3 Argon2id memory parameter differs for custom passphrases"
```

Use the actual `Slice` ID in your queue, for example `openssh-interop`. Recast reopens dependent `verified` `Slices`, locks their existing regression checks with `checks_locked: true`, and raises a `claim_refuted` `Escalation` pause.

3. Confirm the pause and reopened `Slices`, then resume with `reopened-first` strategy.

```powershell
recast pause status --json
recast status --json
recast pause resume --strategy reopened-first
recast slice reopen ppk-format --to study
```

4. Re-study the `Claim`, update `.recast/slices/ppk-format/spec.md`, rebuild, pass the locked regression checks plus the new counterexample check, and re-verify.
