# HostCheck

Detect evidence that the **host** of an Arm CCA system (the Linux/KVM hypervisor and its VMM) has been tampered with or is misbehaving toward a Realm, using only the Arm CCA FVP and a trusted "outside" machine.

---

## 0. What has been verified

| Item | Result |
|---|---|
| Python package, CLI, C sampler, shell scripts | **61 automated tests pass**, stable over repeated runs (x86-64 Ubuntu, Python 3.12). |
| Layer 1 against **synthetic** tokens (real ECDSA P-384 signatures, real CBOR/COSE structure) | Tested, including tampering, replay, wrong key, broken binding. |
| Layer 1 against a **real token from the Arm CCA FVP** | T1 and T2 pass (all claims named, realm signature PASS, binding PASS, lifecycle secured). A second token from the same session matches all 13 golden lines. Changing the Realm's `-m` changes the RIM and nothing else (T6). Procedure in section 6.2; findings in section 10.1. |
| Layer 2 against stand-in folders | Automated tests plus a dry run of the section 6.3 commands on stand-in files with the same names as the real `cca-3world` folder. |
| Layer 3 against the **real C sampler** frozen by the **real injector script** | Tested on x86 (the sampler falls back to `CLOCK_MONOTONIC` off aarch64). |
| Quick demos (`demo/quick_demo.py`) | All three layers run end to end, as expected, on generated data, stand-in files and recorded logs. The Layer 3 live freeze is verified on Linux with `SIGSTOP`. |
| Claim labels | Checked against `draft-ffm-rats-cca-token-04` (IETF, Sept 2026). |

Section 10 ("Assumptions to verify") lists each place where this tool relies on a convention, with the test that confirms it.

---

## 1. What it is, and what it is not

**CCA does not attest the host.** CCA attestation proves the firmware (TF-A, RMM) and the Realm's initial contents. The host kernel and VMM are untrusted and unmeasured. A backdoored KVM that follows the RMM interface produces a perfectly valid token.

HostCheck closes part of that gap with three independent layers, each anchored somewhere the host cannot reach:

| Layer | Question it answers | Trust anchor | Catches | Misses |
|---|---|---|---|---|
| **1. Attestation** | Is the firmware and Realm image what I expect, and is this token fresh and genuine? | Firmware/RMM signing keys | Modified TF-A/RMM, changed Realm image, replayed tokens, forged tokens, debug lifecycle | Anything about the host kernel/VMM |
| **2. Host image manifest** | Are the files the host boots from unchanged? | Your outside machine | Modified kernel, trojaned VMM, altered init, injected files | Runtime-only memory corruption; changes made after the check |
| **3. Realm canaries** | Is the host starving, delaying or cutting off my Realm? | The Realm's own execution + the verifier's own clock | Frozen vCPUs, late timer wakeups, dropped/replayed/forged heartbeats, total silence | A host that is compromised but behaves perfectly toward the Realm |

**It cannot prove a host is clean.** The strongest possible output is "no evidence of tampering found by the layers that ran". The tool prints that caveat on every passing report.

Layer 3 detects *unavailability*, not *intent*. A heavily loaded honest host looks like a mild attack.

---

## 2. How it works

```
 TRUSTED OUTSIDE (container shell / your workstation)           UNTRUSTED
 +---------------------------------------------------+   +--------------------------+
 | hostcheck nonce        -> fresh 64-byte challenge |   | HOST (KVM + lkvm)        |
 | hostcheck token-check  -> Layer 1                 |   |  +--------------------+  |
 | hostcheck manifest-*   -> Layer 2                 |<--+--+ REALM              |  |
 | hostcheck gaps-*       -> Layer 3 (console log)   |   |  |  get_token.sh      |  |
 | hostcheck heartbeat    -> Layer 3 (live, optional)|   |  |  gap_sampler       |  |
 | hostcheck report       -> all layers + verdict    |   |  |  heartbeat_agent   |  |
 +---------------------------------------------------+   |  +--------------------+  |
                                                           +--------------------------+
                                                            RMM + TF-A (signs tokens)
```

**Layer 1 flow**
1. Outside: `hostcheck nonce` makes a random 64-byte challenge.
2. Realm: request a token with that challenge (`get_token.sh <nonce>` or your own tool).
3. Outside: `hostcheck extract-token` pulls it from the console log, then `token-check`:
   - verifies the **realm token signature** using the realm key embedded in the token (RAK);
   - checks the **binding**: the platform token must commit to the hash of that realm key;
   - verifies the **platform token signature** if you give it the platform public key (`--cpak`); otherwise it prints `UNVERIFIED` rather than pretending;
   - checks **freshness**: the realm challenge must equal your nonce;
   - checks **lifecycle** is "secured";
   - compares stable claims to a **golden file** saved from a known-clean run.

**Layer 2 flow:** SHA-256 every host artifact on a pristine copy, optionally sign the manifest with an Ed25519 key you keep off the host, and re-verify later. Reports `MODIFIED`, `MISSING`, `NEW`.

**Layer 3 flow:** `gap_sampler` runs in the Realm, spins reading the counter and records the largest jump between consecutive reads (`max_gap`: the vCPU was not running) and how late it woke from sleep (`wake_late`: timer/interrupt delivery was delayed). `gaps-check` compares each window to a baseline taken on a clean run of the same configuration. The optional heartbeat adds an HMAC-authenticated, sequence-numbered signal judged by the **verifier's** clock, so a Realm that is killed or starved is noticed even though it can report nothing.

---

## 3. Repository layout (every file)

```
hostcheck/
  README.md                  this file
  requirements.txt           cbor2, cryptography, pytest
  Makefile                   install / test / sampler / sampler-arm64 / clean
  hostcheck/                 the Python package (runs on the OUTSIDE machine)
    __init__.py              version
    __main__.py              enables `python3 -m hostcheck`
    common.py                Check / LayerResult types (PASS, FAIL, WARN, SKIP) and rendering
    cca_token.py             Layer 1: parse CMW/COSE token, verify signatures, binding, nonce, lifecycle; claim labels
    golden.py                Layer 1: save/load/compare golden measurements
    manifest.py              Layer 2: hash manifest, Ed25519 signing, MODIFIED/MISSING/NEW detection
    gaps.py                  Layer 3a: parse sampler output, build baseline, flag spikes
    heartbeat.py             Layer 3b: HMAC heartbeat tracker + UDP listener (verifier clock decides deadlines)
    cli.py                   all commands, including `report`, which combines layers
  realm/                     runs INSIDE the Realm
    gap_sampler.c            counter-gap + late-wakeup sampler (CNTVCT_EL0 on aarch64)
    gap_sampler.py           Python twin of gap_sampler.c (same options, same output); also used by the quick demo
    get_token.sh             fetch a token for a given nonce, wrapped in markers for extraction
    heartbeat_agent.py       optional UDP heartbeat sender (needs Python 3 in the Realm image)
  host/                      runs on the FVP HOST (test adversary only)
    starve_realm.sh          freezes the Realm's VMM with SIGSTOP/SIGCONT and logs ground truth
  scripts/                   convenience wrappers (outside machine / container)
    baseline.sh              create/verify a Layer 2 manifest
    run_fvp_logged.sh        start the FVP and keep a console log
  demo/                      quick demos (DEMO.md)
    quick_demo.py            the runner for layers 1, 2, 3 and `all`
    freeze.py                freeze/resume a process (SIGSTOP on Linux, NtSuspendProcess on Windows)
    recorded/                logs recorded with the real C sampler and real injector (fallback for the Layer 3 demo)
    lab/                     put your real FVP tokens, nonce and golden file here for the Layer 1 demo
  DEMO.md                    project overview and quick demo guide
  tests/                     automated tests (section 9)
    conftest.py              import paths
    synth.py                 builds synthetic, correctly signed CCA tokens
    test_token.py            Layer 1 (16)
    test_manifest.py         Layer 2 (6)
    test_gaps.py             Layer 3a (10)
    test_heartbeat.py        Layer 3b (7)
    test_e2e.py              CLI scenario matrix, shell scripts, real sampler + real injector (15)
    test_demo.py             tests that the quick demos behave as they describe
```

### File-by-file notes

**`hostcheck/cca_token.py`**: the core of Layer 1.
- Accepts raw CBOR, base64 (with whitespace/newlines) or hex.
- Understands the top-level CMW wrapper (tag 907) with platform token at key 44234 and realm token at 44241, in both the plain-bstr form and the newer `[content-format, bstr]` form.
- Handles `cbor2` returning `frozendict` for maps inside tags (a bug found during testing: a plain `isinstance(x, dict)` silently fails on real structures).
- Verified claim labels: platform `lifecycle 2395`, `implementation_id 2396`, `sw_components 2399`, `verification_service 2400`, `config 2401`, `hash_algo 2402`, `client_id 2394`, `workload_binding 2408`; realm `personalization 44235`, `hash_algo 44236`, `public_key 44237`, `rim 44238`, `rem 44239`, `pk_hash_algo 44240`, `mec_policy 44243`; shared `nonce 10`, `instance_id 256`, `profile 265`.
- Never raises on garbage input; returns a `FAIL` result.

**`hostcheck/golden.py`**: stores only claims that should be identical across runs of the same stack and the same Realm launch configuration. It deliberately excludes the nonce, signatures and the realm key. The platform instance ID is a warning unless you pass `--pin-instance`.

**`hostcheck/manifest.py`**: scopes (`paths`), exclusions (`--exclude`) and signatures are stored in the manifest, so `verify` reproduces the same view. `NEW` files are warnings by default and failures with `--strict-new`. Signing is optional; without `--pubkey` a verification prints `UNVERIFIED`.

**`hostcheck/gaps.py`**: thresholds are `max(factor x baseline_p99, floor)` per metric, in ticks. Defaults: `factor=5`, `floor=0`, `min_flagged=1`. Missing sequence numbers are a warning (console lines can be lost); a counter going backwards is a failure; an empty log is a failure.

**`hostcheck/heartbeat.py`**: classifies each packet as `ok`, `missed N`, `delayed`, `replay`, `bad_mac`, `malformed`. Deadline is measured with the verifier's monotonic clock. Delay is a warning, not a failure, because honest network jitter exists.

**`realm/gap_sampler.c`**: output lines start with `HCJ ` so they can be grepped out of a noisy serial console. Options: `-n` windows (0 = forever), `-s` spin ms, `-p` period ms, `-C` pin to CPU. Builds with `-Wall -Wextra -Werror` cleanly.

**`realm/gap_sampler.py`**: stdlib-only equivalent of `gap_sampler.c`. Values are nanosecond ticks of the monotonic clock. Use it inside a Realm that has `python3`, or on any laptop.

**`realm/get_token.sh`**: method 1 uses the Linux `configfs-tsm` report interface; method 2 (`TOKEN_CMD=...`) runs your own command, which receives the nonce in `$HC_NONCE_HEX`. Output is wrapped in `-----BEGIN HC TOKEN-----` / `-----END HC TOKEN-----`.

**`host/starve_realm.sh`**: environment variables `PROC` (default `lkvm`), `PID`, `STALL`, `RUN`, `CYCLES`, `LOG`, plus `WAIT` (poll up to this many seconds for the process to appear, so the script can be started before `lkvm`) and `DELAY` (wait this long after it appears before the first freeze). Writes `inject=SIGSTOP cycle=... start=... end=...` lines as ground truth.

**`demo/quick_demo.py`**: runs short demos of each layer using your saved real FVP files, stand-in files, or recorded logs. Each step states its expectation, prints `as expected` or `UNEXPECTED`, and the exit code is 1 on any surprise. Options: `--pause`, `--verbose`, `--synthetic`, `--recorded`, `--artifacts DIR`, `--include-rootfs`, `--tokens DIR`, `--no-color`.

**`demo/freeze.py`**: the laptop stand-in for a hypervisor that stops scheduling a VM.

---

## 4. Requirements

**Outside machine (container shell is fine):** Python 3.9+, `pip install -r requirements.txt`. For the sampler build: a C compiler, and for the Realm an `aarch64-linux-gnu-gcc` cross compiler (or compile inside a guest that has one).

**Inside the Realm:** a way to run `gap_sampler` (static aarch64 binary), `sh`, `base64`, `fold`; plus `xxd` or `python3` for method 1 of `get_token.sh`. `python3` only if you want the heartbeat agent.

**On the FVP host:** `sh`/`bash`, `pidof`, `kill`, `sleep` (fractional sleep optional; use integer `STALL`/`RUN` if your busybox lacks it).

---

## 5. FVP forms and configurations you need

You asked for every form of the FVP the project requires. They fall into **required**, **needed for specific tests**, and **optional**.

### 5.1 Required

**F1. The pre-built Arm CCA container (what you already have).**
Provides `run-cca-fvp.sh`, the 3-world stack (TF-A in root world, RMM in realm world, EDK2 + Linux in normal world) and, inside the FVP host, `/cca` with `lkvm`, `KVMTOOL_EFI.fd` and `guest-disk.img`. Arm's learning path uses the image `armlimited/cca-learning-path:cca-simulation-v4`; yours may be a different tag, which is fine. This form is enough for: Layer 1 (clean runs, replay, freshness, stability), Layer 2 (hash the pre-built artifacts, append-a-byte tamper tests), and Layer 3 (sampler + injector), **provided you can get the sampler binary into the Realm** (see hurdle below).

The container's `~/cca-3world/` folder holds the pre-built boot artifacts: `FVP_AARCH64_EFI.fd`, `Image`, `bl1.bin`, `bl2.bin`, `bl31.bin`, `dt_bootargs.dtb`, `fip.bin`, `host-rootfs.ext2`, `kselftests.tgz`, `modules.tgz` and `rmm.img` (section 6.3 explains each).

**F2. A console-capture run.**
Start the FVP through `scripts/run_fvp_logged.sh fvp-console.log` so everything printed (including tokens and `HCJ` lines) is saved. All of `extract-token`, `gaps-baseline`, `gaps-check` read that file.

### 5.2 Needed for specific tests

**F3. Shrinkwrap-built `cca-3world` stack.**
Needed for tests T7 (firmware tamper) and for baking `gap_sampler` / `get_token.sh` into the Realm or host images. Arm's Shrinkwrap docs describe `cca-3world.yaml` with a Buildroot overlay: `shrinkwrap build cca-3world.yaml --overlay buildroot.yaml --btvar GUEST_ROOTFS='${artifact:BUILDROOT}'`, then `shrinkwrap run cca-3world.yaml --rtvar ROOTFS=rootfs.ext2`. Expect a long build and a lot of disk. That config also builds `kvm-unit-tests` and ships a Realm test runner, useful for general sanity.

**F4. A tampered-firmware variant (for T7).** Two ways:
- *Proper:* in F3, change a byte of source in TF-RMM or TF-A (for example a version string) and rebuild. Boots cleanly, measurement changes.
- *Cheap but risky:* the container ships `rmm.img`, `bl1.bin`, `bl2.bin`, `bl31.bin` and `fip.bin` as separate files. Append one byte to a copy of one of them (section 6.3, step 7 shows the technique) and boot. Whether the FVP loads that file directly or takes the same code from `fip.bin` depends on what `run-cca-fvp.sh` passes to the FVP, and an image that is hash-checked at boot may refuse to start.

**F5. Realm launch variants.** The Realm Initial Measurement (RIM) depends on how the Realm is launched. Keep **one golden file per launch configuration** and record the command in `token-save --note`. Variants worth testing:

| Variable | Example flags | Expected effect |
|---|---|---|
| vCPUs | `-c 1`, `-c 2` | `-c 2` needs one sampler per CPU (`-C 0`, `-C 1`) |
| Memory | `-m 512`, `-m 256` | May change RIM; T6 measures this |
| Guest firmware | `--firmware KVMTOOL_EFI.fd` vs direct kernel | Changes RIM |
| Disk image | `--disk guest-disk.img` vs a modified copy | Changes what runs in the Realm |
| Other flags seen in Arm's docs | `--no-pvtime`, `--pmu`, `--disable-sve`, `--irqchip=gicv3-its`, `--force-pci` | Use exactly what your container's page says; stay consistent between baseline and check |

**F6. Networked FVP** (only for the optional heartbeat, test T19). Requires the Realm to reach the outside machine over UDP. Arm's Trustee learning path puts the verifier and the FVP in separate containers on one Docker network (`docker network create cca-trustee`, then `--network cca-trustee`). Whether the Realm can reach your listener depends on your FVP network mode; test T19 tells you. Without networking, use the console-log path for Layer 3 and skip heartbeats.

### 5.3 Optional

**F7. File-sharing form.** Shrinkwrap's `--rtvar SHARE=.` shares a directory into the host over 9p (device-tree boots only). Useful for getting `starve_realm.sh` onto the host. Arm's docs warn that kvmtool cannot reliably map the guest disk directly over 9p, so copy `guest-disk.img` to local storage first.

**F8. Boot-mode variants.** Device-tree vs ACPI host boot (`--rtvar CMDLINE="... acpi=force"`). Not needed for correctness; keep it identical between baseline and check.

**F9. Multiple FVP instances.** Not needed here. Only relevant to failover experiments (out of scope).

### 5.4 Timing on the FVP

The FVP is functional, not cycle-accurate, and slow. All Layer 3 values are **counter ticks**, never seconds. Always baseline on the same configuration you test. RMM v2.0 disables PMU in Realms, so nothing here uses the PMU.

### 5.5 The biggest practical hurdle: getting tools into the Realm

The Realm disk image may not contain the tools. You need `gap_sampler` (a static aarch64 binary, roughly several hundred KB with glibc; much smaller with musl and `-Os`) inside the Realm. Options, roughly in order of effort:
1. Loop-mount `guest-disk.img` in a privileged container (it likely has partitions; `root=/dev/vda2` appears in Arm's Shrinkwrap config) and copy the files in before launching.
2. Rebuild with the Buildroot overlay (F3) so the tools are in the image.
3. If the Realm has working network, fetch the files from the outside machine.
Pasting a large binary through a serial console is not practical. `get_token.sh` is small enough to paste.

---

## 6. Setup and procedures

### 6.1 Install

```
pip install -r requirements.txt
```

**Windows note:** wherever this README (outside section 6) says `python3`, use `python` (or `py`) instead. Section 6.2 already uses `python`. Windows is untested for the automated tests: the shell-script tests (`sh`, `bash`, `cc`) need Linux, WSL or Git Bash, so run `make test` in your Linux container or WSL. The `hostcheck` commands themselves are plain Python and are what section 6.2 uses.

### 6.2 Layer 1 step by step (the exact procedure, verified on a real FVP token)

This is the complete sequence that was run against a real token from the Arm CCA container, in order, with what each command does and what you should see. Commands are marked **[Realm]** (the Linux shell inside the Realm guest) or **[Outside]** (your Windows machine, in PowerShell, inside the `hostcheck` folder). The Realm commands are Linux; the Outside commands are Windows-friendly and use `python` (use `py` if that is what your install provides).

Result of steps 1 to 7: 5 PASS on the token checks, then all 13 `golden ...` lines PASS on a second token from the same session. Steps 9 and 10 add the freshness and launch-sensitivity results.

#### Step 1. Get the first token out of the Realm

**[Realm]** The Linux `configfs-tsm` interface works by creating a directory; the kernel then provides files in it.

```
mkdir /sys/kernel/config/tsm/report/cca_report
```
Creates one "report" object. The kernel populates it with `inblob` (your input), `outblob` (the result), `provider` and other files. If this fails with "No such file or directory", the kernel lacks the CCA guest driver or `configfs-tsm`; see `get_token.sh` and its `TOKEN_CMD` fallback.

```
head -c 64 /dev/urandom > /sys/kernel/config/tsm/report/cca_report/inblob
```
Writes the **challenge** (up to 64 bytes for CCA). The RMM puts it in the realm token's nonce claim. Here it is random bytes generated inside the Realm, which is fine for stability testing but **cannot prove freshness**, because the verifier does not know the value (the `freshness` line in step 4 reports this as a warning). Step 9 shows the fresh-nonce version.

```
cat /sys/kernel/config/tsm/report/cca_report/outblob > /tmp/token.cbor
```
Reading `outblob` makes the RMM generate and sign the token. The file is raw binary CBOR (a few KB). Use `/tmp/token.cbor` explicitly, so this step and the next one read and write the same file.

```
base64 /tmp/token.cbor
```
Prints the token as text so it can be copied through the terminal. Binary cannot be copied through a serial console.

#### Step 2. Copy it to the outside machine

**[Outside]** Copy the entire block of base64 text that step 1 printed (and nothing else: no prompt, no kernel messages, no command echo) into a new file `token.txt` using Notepad, and save it as **UTF-8** (Notepad's default). Do not create the file with PowerShell's `>` redirection: it writes UTF-16, which the parser cannot read.

Check the file (PowerShell):
```
(Get-Item token.txt).Length
(Get-Content token.txt -Raw).Substring(0,80)
```
The first should show a few KB. The second should show only base64 characters (`A-Z a-z 0-9 + / =`). Line breaks inside the text are fine; the parser strips whitespace. If a later command says `input is not a CBOR map`, the usual causes are stray text in the file or a UTF-16 encoding; re-save from Notepad as UTF-8. If you captured the console with `run_fvp_logged.sh`, the alternative is to wrap the output in `-----BEGIN HC TOKEN-----` / `-----END HC TOKEN-----` markers and use `extract-token` (section 7).

#### Step 3. Decode it and read every claim (test T1)

```
python -m hostcheck dump token.txt
```
Prints both halves of the token as JSON with claim names, bytes shown as hex. Check:
- Every key has a name, for example `lifecycle (2395)`, `sw_components (2399)`, `rim (44238)`. An `unknown (NNNN)` means a label this tool has not mapped; note the number.
- `profile (265)` tells you the token format version. On the real token: platform `tag:arm.com,2023:cca_platform#1.0.0`, realm `tag:arm.com,2023:realm#1.0.0`.
- `sw_components` lists the firmware measured (on the real token: RSE_BL1_2, RSE_BL2, RSE_S, AP_BL1, AP_BL2, SCP_BL1, SCP_BL2, AP_BL31, RMM, and several config blobs).
- `nonce (10)` appears twice. In the **platform** token it is the hash of the realm key (the binding). In the **realm** token it is your challenge (64 bytes = 128 hex characters).
- `rim (44238)` is the Realm Initial Measurement: a hash of what the Realm started with. `rem (44239)` are four extensible measurements, all zero until the Realm extends them.

#### Step 4. Check the token (test T2)

```
python -m hostcheck token-check token.txt
```
What each line means:

| Line | Meaning | Real result |
|---|---|---|
| `parse` | Valid CBOR/COSE structure with both tokens | PASS |
| `realm signature (RAK)` | The realm token is signed by the realm key carried inside it | PASS |
| `platform<->realm binding` | The platform token commits to the hash of that realm key, tying the two tokens together | PASS |
| `platform signature (CPAK)` | Verifies the platform token against a trusted platform public key | WARN: needs `--cpak`; without it the tool says `UNVERIFIED` rather than passing |
| `freshness` | The realm challenge equals a nonce you issued | WARN: needs `--nonce` |
| `platform lifecycle` | Platform is in the secured state (`0x30xx`) | PASS (`0x3003`) |
| `golden measurements` | Compares claims with a saved golden file | WARN: none given yet |

**The binding line is the important one.** It showed that the tool's assumption about what gets hashed is correct for this stack. If it ever FAILs on a token you know is clean, stop and check section 10 (assumptions A1 and A2).

The three warnings are not failures. They list the checks you have not enabled yet, so a PASS is never mistaken for more than it is.

#### Step 5. Save the golden values

```
python -m hostcheck token-save token.txt golden.json --note "<paste the exact lkvm run command you used to start this Realm>"
```
Writes `golden.json` (a JSON file, despite any `.txt` name you might have had in mind). It stores only claims that should be identical every time for the same stack and the same Realm launch:
- platform: `profile`, `implementation_id`, `lifecycle`, `sw_components`, `config`, `hash_algo`, `client_id`
- realm: `rim`, `rem`, `hash_algo`, `personalization`, `pk_hash_algo`, `mec_policy`
- the platform instance ID, recorded but only enforced with `--pin-instance`

It deliberately excludes the challenge, the signatures and the realm key, because those legitimately change. `--note` records how the Realm was launched, because the RIM depends on the launch configuration; a golden file is only valid for that one configuration. Inspect it with `type golden.json`.

**Only save golden values from a token you trust.** Whatever is in the first token becomes "known good".

#### Step 6. Get a second token in the same Realm session

**[Realm]** Use a new report name. The old directory still exists, and reusing it would not make a new report.

```
mkdir /sys/kernel/config/tsm/report/cca_report2
head -c 64 /dev/urandom > /sys/kernel/config/tsm/report/cca_report2/inblob
cat /sys/kernel/config/tsm/report/cca_report2/outblob > /tmp/token2.cbor
base64 /tmp/token2.cbor
```
Same four commands as step 1. Optional cleanup afterwards: `rmdir /sys/kernel/config/tsm/report/cca_report /sys/kernel/config/tsm/report/cca_report2`.

#### Step 7. Copy it out and check it against the golden file (test T3)

**[Outside]** Paste the base64 into `token2.txt` with Notepad as in step 2, then:

```
python -m hostcheck token-check token2.txt --golden golden.json
```
Expected, and what was observed: the same PASS lines as step 4, now with every `golden ...` line PASS: `platform.client_id`, `config`, `hash_algo`, `implementation_id`, `lifecycle`, `profile`, `sw_components`, and `realm.hash_algo`, `mec_policy`, `personalization`, `pk_hash_algo`, `rem`, `rim`. Only 2 warnings remain (CPAK and freshness).

What this establishes: the claims chosen for the golden file are stable between two tokens in one session, while the challenge and signature changed, so the golden comparison is not noise. Step 10 shows that it also catches a change.

#### Step 8. (Optional) Compare the realm keys

**[Outside]**
```
python -m hostcheck dump token.txt  | findstr public_key
python -m hostcheck dump token2.txt | findstr public_key
```
If the two values are identical, the realm attestation key is fixed rather than freshly generated. On the FVP that is consistent with the keys being hard-coded test data (section 10.1). Record what you see.

#### Step 9. Freshness: use a nonce that the outside machine chose (test T4)

This is the step that makes a replayed token detectable. The nonce comes from the outside, so the Realm cannot choose it.

**[Outside]**
```
python -m hostcheck nonce --out nonce.hex
type nonce.hex
```
Prints and saves 128 hex characters (64 random bytes). Copy them. (Always create the file with `--out`, not with `>`, for the UTF-16 reason in step 2.)

**[Realm]** The nonce is hex text but `inblob` needs raw bytes. Define a small converter, then use it (replace the placeholder with your 128 characters):
```
hex2bin() { i=0; while [ $i -lt ${#1} ]; do printf "\\$(printf %03o 0x$(echo "$1" | cut -c$((i+1))-$((i+2))))"; i=$((i+2)); done; }
NONCE=<paste the 128 hex characters>
mkdir /sys/kernel/config/tsm/report/cca_report3
hex2bin "$NONCE" > /sys/kernel/config/tsm/report/cca_report3/inblob
cat /sys/kernel/config/tsm/report/cca_report3/outblob > /tmp/token3.cbor
base64 /tmp/token3.cbor
```
`hex2bin` was checked against Python in `dash` and `bash`, including `00` and `ff` bytes: byte-identical output, exactly 64 bytes. If your Realm has `xxd`, `echo "$NONCE" | xxd -r -p > .../inblob` is simpler.

**[Outside]** Paste into `token3.txt` with Notepad, then run these three checks in **PowerShell** (the parentheses run a command and pass its output as the argument; plain `cmd.exe` cannot do this, so use PowerShell or paste the hex in directly):
```
python -m hostcheck token-check token3.txt --golden golden.json --nonce (Get-Content nonce.hex)
python -m hostcheck token-check token2.txt --golden golden.json --nonce (Get-Content nonce.hex)
python -m hostcheck token-check token3.txt --golden golden.json --nonce (python -m hostcheck nonce)
```
Expected:
1. `freshness` PASS (the Realm echoed your nonce).
2. `freshness` **FAIL**: an old token presented against a new nonce, i.e. a replay.
3. `freshness` **FAIL**: the right token, but a nonce you did not issue for it.

If check 2 passes, the token tool is ignoring the challenge written to `inblob`.

#### Step 10. Realm launch sensitivity (test T6)

Goal: find out whether the golden file notices a Realm that was started differently. This matters because the host (not you) starts the Realm, so a host that launches it with other parameters should be detectable.

**[Realm side, via the FVP host]** Stop the Realm and launch it again with **exactly the same command as before, changing only `-m`** to 500. (Your baseline `-m` value is in the `--note` you saved with the golden file.) Then take a token exactly as in step 6, using a fresh report directory name, and copy it to `token_m500.txt`.

**[Outside]**
```
python -m hostcheck token-check token_m500.txt --golden golden.json
```

**Observed result on the real FVP:**
```
== Layer 1: firmware + realm attestation: FAIL (2 warning(s))
  [PASS] realm signature (RAK)
  [PASS] platform<->realm binding: platform token is bound to the realm key (sha-256)
  ...every golden platform.* line PASS...
  [PASS] golden realm.rem
  [FAIL] golden realm.rim: expected "b57bb3fd..."; got "8eccf311..."
```
Reading it:
- Only `golden realm.rim` failed. All platform claims, the REMs, the signatures and the binding still passed. So changing the memory size changed *what the RMM measured when the Realm was created*, and nothing else.
- This is the first real detection on the FVP: a Realm started with different parameters is flagged by the golden comparison, with a clear pointer to the cause.
- The RIM measures the Realm's initial state, so a launch parameter that alters that state alters the RIM. Which component of the measured state carries the memory size was not isolated.
- Consequence for the golden file: it is valid for exactly one launch configuration. Keep the launch command in `--note`, and keep one golden file per configuration (for example `golden-m512.json`, `golden-m500.json`).
- Consequence for the threat model: the host chooses launch parameters, so a verifier must know the expected RIM for the configuration it expects. The RIM is what lets it notice a deviation.

**Controls that confirm the result is caused by `-m` and is repeatable:**

| Control | Do | Expected |
|---|---|---|
| C1 reversibility | Relaunch with the **original** `-m`, take a token, check against `golden.json` | All PASS. Proves the change came from `-m`, not from "any reboot" |
| C2 determinism | Relaunch with `-m 500` again, take a token, then compare the two `-m 500` RIMs: `python -m hostcheck dump token_m500.txt \| findstr rim` and the same for the second file | Identical RIM. Proves a given configuration always measures the same |
| C3 one parameter at a time | Change only `-c`, then only the disk image, then only the guest firmware flag | Record which of them change the RIM, one row each |

### 6.3 Layer 2 step by step (host image integrity)

Layer 2 answers: *are the files the host boots from the same ones I started with?* It hashes them on a trusted machine and compares later. It catches a modified host kernel or firmware file, which Layer 1 cannot see.

All commands run on **your Windows machine in PowerShell**, inside the `hostcheck` folder, except the `docker` commands. Sample outputs come from a dry run on stand-in files that use the same names as the real `cca-3world` folder, so your hashes will differ.

#### Step 1. Identify the container and the artifacts

```
docker ps -a
docker exec <container> ls -la /home/cca/cca-3world
```
`docker ps -a` gives the container's name or ID (it is the host name in your shell prompt). The folder contains:

| File | What it is | Treatment |
|---|---|---|
| `Image` | Host Linux kernel (about 46 MB) | Hash. The headline tamper target (step 9). |
| `FVP_AARCH64_EFI.fd` | UEFI firmware for the normal world | Hash |
| `bl1.bin`, `bl2.bin`, `bl31.bin` | TF-A boot stages (BL31 is the runtime that stays resident at EL3) | Hash |
| `rmm.img` | The Realm Management Monitor | Hash |
| `fip.bin` | Firmware Image Package | Hash |
| `dt_bootargs.dtb` | Device tree with the boot arguments | Hash |
| `host-rootfs.ext2` | Host root filesystem (512 MiB) | Hash, then check whether a boot changes it (step 6) |
| `kselftests.tgz`, `modules.tgz` | Both are empty (0 bytes) in this image | Hash anyway, so a file appearing where an empty one was is noticed |

`lkvm` is not a separate file in this folder, so the only file that can cover it is `host-rootfs.ext2`.

#### Step 2. Copy a pristine set of files out of Docker

The baseline must come from files that have never been booted, otherwise you are approving whatever state they are in now. `docker create` makes a container from the image **without starting it**:

```
docker images
docker create --name cca-pristine <image-name:tag>
docker image inspect <image-name:tag> --format "{{.Id}}"
docker cp cca-pristine:/home/cca/cca-3world .\cca-3world
```
`docker images` gives the image name and tag. The `inspect` command prints the image ID: write it down, since it identifies exactly which Arm image the baseline came from. The copy is about 560 MiB. Never boot anything from `cca-pristine`; it is your clean source. (`~/cca-3world` in your prompt is `/home/cca/cca-3world`; `docker exec <container> pwd` confirms the home directory.)

#### Step 3. Make a signing key

```
python -m hostcheck keygen keys\manifest
```
Creates `keys\manifest.key` (private) and `keys\manifest.pub` (public), Ed25519, and creates the `keys` folder if needed. The manifest is signed so that nobody can quietly edit it to approve a modified file. **Keep the private key on your Windows machine; never copy it into a container or the FVP.**
```
wrote keys/manifest.key (KEEP OFF THE HOST) and keys/manifest.pub
```

#### Step 4. Create the manifest

```
python -m hostcheck manifest-create --root .\cca-3world --out manifest.json --sign-key keys\manifest.key
```
Hashes every file under `cca-3world` with SHA-256 and writes `manifest.json`, signed:
```
11 files hashed -> manifest.json (signed)
```
`type manifest.json` shows `format`, `created`, `paths` (what was scanned), `excludes`, `files` (each file's `sha256` and `size`) and `signature`.

#### Step 5. Verify immediately (it must pass)

```
python -m hostcheck manifest-verify manifest.json --root .\cca-3world --pubkey keys\manifest.pub
```
```
== Layer 2: host image integrity: PASS
  [PASS] manifest signature
  [PASS] file FVP_AARCH64_EFI.fd
  [PASS] file Image
  [PASS] file bl1.bin
  [PASS] file bl2.bin
  [PASS] file bl31.bin
  [PASS] file dt_bootargs.dtb
  [PASS] file fip.bin
  [PASS] file host-rootfs.ext2
  [PASS] file kselftests.tgz
  [PASS] file modules.tgz
  [PASS] file rmm.img
```
`--pubkey` is what makes `manifest signature` a real check. Without it you get a `WARN ... UNVERIFIED`, because the manifest itself could have been edited.

#### Step 6. Find which files change on their own (test T12)

Start your working container (not `cca-pristine`), boot the FVP and the Realm as usual, shut everything down, copy the folder out again and verify it against the manifest:
```
docker cp <container>:/home/cca/cca-3world .\cca-3world-afterboot
python -m hostcheck manifest-verify manifest.json --root .\cca-3world-afterboot --pubkey keys\manifest.pub
```
A file reported `MODIFIED` changed just by running the system. Sample of that result when the root filesystem is written to during a boot:
```
== Layer 2: host image integrity: FAIL
  [PASS] manifest signature
  [FAIL] file host-rootfs.ext2: MODIFIED (expected 29de652a924332e4..., got 54e14bdb006955ae...)
```
Such a file cannot be integrity-checked this way after a boot. Exclude it and rebuild the manifest from the **pristine** copy:
```
python -m hostcheck manifest-create --root .\cca-3world --out manifest.json --exclude "host-rootfs*" --sign-key keys\manifest.key
```
```
10 files hashed -> manifest.json (signed)
```
Use one `--exclude` per pattern, in quotes. Patterns are matched against the file name and the relative path, and the exclusions are stored (and signed) inside the manifest. Excluding the root filesystem removes coverage of everything inside it, including `lkvm`; the alternative is to hash it only before a boot, from the pristine copy, and never after.

If nothing was reported as modified, no exclusion is needed and the first manifest stands.

#### Step 7. Prove it detects tampering (test T10, part a)

Work on a **copy**, so the pristine files stay clean:
```
Copy-Item .\cca-3world .\cca-3world-tampered -Recurse
python -c "open(r'.\cca-3world-tampered\Image','ab').write(b'\x00')"
python -m hostcheck manifest-verify manifest.json --root .\cca-3world-tampered --pubkey keys\manifest.pub
$LASTEXITCODE
```
The second line appends **one zero byte** to the kernel, which normally does not stop a kernel from booting. Result:
```
== Layer 2: host image integrity: FAIL
  [PASS] manifest signature
  [FAIL] file Image: MODIFIED (expected 3eb86f46d6bb4f4a..., got b5173a78e46ae1f3...)
  ...every other file PASS...
```
`$LASTEXITCODE` prints `1`. One appended byte is enough to be caught, and only the changed file is named.

#### Step 8. Other kinds of tampering

**A file was added** (the typical backdoor), on a fresh copy:
```
Copy-Item .\cca-3world .\cca-3world-extra -Recurse
python -c "open(r'.\cca-3world-extra\backdoor.sh','w').write('x')"
python -m hostcheck manifest-verify manifest.json --root .\cca-3world-extra --pubkey keys\manifest.pub
python -m hostcheck manifest-verify manifest.json --root .\cca-3world-extra --pubkey keys\manifest.pub --strict-new
```
By default the new file is `[WARN] file backdoor.sh: NEW (not in manifest)` and the layer still passes; with `--strict-new` it is a `FAIL`.

**A file was deleted:**
```
Copy-Item .\cca-3world .\cca-3world-missing -Recurse
Remove-Item .\cca-3world-missing\bl31.bin
python -m hostcheck manifest-verify manifest.json --root .\cca-3world-missing --pubkey keys\manifest.pub
```
Expect `[FAIL] file bl31.bin: MISSING`.

**The manifest itself was edited** (an attacker "blesses" a modified file by changing its recorded hash):
```
Copy-Item manifest.json manifest-edited.json
notepad manifest-edited.json
```
In Notepad change **one hex character** of any `sha256` value and save as UTF-8, then:
```
python -m hostcheck manifest-verify manifest-edited.json --root .\cca-3world --pubkey keys\manifest.pub
```
Expect `[FAIL] manifest signature: does not verify`. This is what the signature is for.

#### Step 9. The headline test: attestation cannot see it (test T10, part b)

This shows the gap that motivated the project: a modified host kernel **passes Layer 1 and fails Layer 2**. The kernel is the separate file `Image`, so it can be replaced directly.

1. Use a spare container, never `cca-pristine`. Back up the original **outside** the artifacts folder (a backup inside it would show up as a new file), then replace the kernel with the tampered copy:
   ```
   docker exec <container> cp /home/cca/cca-3world/Image /home/cca/Image.orig
   docker cp .\cca-3world-tampered\Image <container>:/home/cca/cca-3world/Image
   ```
2. Boot the FVP and launch the Realm with the **same command as your golden file**. If the FVP does not boot with the modified kernel, tamper with another static file instead (step 8) and say so.
3. Take a token (section 6.2, steps 6 and 7) into `token_tampered.txt` and check it:
   ```
   python -m hostcheck token-check token_tampered.txt --golden golden.json
   ```
   Expected: **every `golden ...` line PASS.** Attestation has no idea the kernel changed.
4. Shut down, copy the folder out and verify it:
   ```
   docker cp <container>:/home/cca/cca-3world .\cca-3world-after-tamper
   python -m hostcheck manifest-verify manifest.json --root .\cca-3world-after-tamper --pubkey keys\manifest.pub
   ```
   Expected: `[FAIL] file Image: MODIFIED`.
5. Combined view:
   ```
   python -m hostcheck report --token token_tampered.txt --golden golden.json --manifest manifest.json --root .\cca-3world-after-tamper --pubkey keys\manifest.pub
   ```
   Expected: Layer 1 PASS, Layer 2 FAIL, Layer 3 SKIP, and a verdict of FAIL with the note *"host artifacts on disk differ from the manifest. CCA attestation alone would NOT have caught this."*
6. Restore the original: `docker exec <container> cp /home/cca/Image.orig /home/cca/cca-3world/Image`.

#### What Layer 2 does and does not give you

| It tells you | It does not tell you |
|---|---|
| The listed files are bit-for-bit what you baselined, or exactly which ones differ | Whether the host is clean *now*: a runtime-only change that never touches a file is invisible |
| That the manifest was not edited (with `--pubkey`) | Anything about excluded, mutable files |
| It works on any host artifact, with no CCA hardware | That the machine doing the hashing is trustworthy: it is your trust anchor |

Troubleshooting: `docker cp ... no such file` means the path is wrong (recheck step 1). `MODIFIED` on `host-rootfs.ext2` after a boot is expected if the FVP writes to it (step 6). `error: ...` with exit code 2 means a path or file name was wrong, not a security verdict.

---

### 6.4 Layer 3 step by step (Realm-side starvation detection)

Layer 3 answers: *is the host starving, delaying or cutting off my Realm?* A small sampler runs **inside the Realm** and records how much its own clock jumps between reads, and how late it wakes from sleep. A heartbeat checked by a clock **outside** the Realm notices silence. All times are counter **ticks**, never seconds, because the FVP is not cycle accurate.

Commands marked **[Realm]** run in the Realm shell, **[FVP host]** on the simulated host Linux, **[Outside]** in PowerShell on your Windows machine inside the `hostcheck` folder. Sample outputs come from runs on an ordinary x86 Linux machine with the same tools; the numbers on the FVP will differ.

#### Where each piece runs

| Piece | Runs | Job |
|---|---|---|
| `realm/gap_sampler.py` (or `gap_sampler.c`) | Realm | Records `max_gap` (the vCPU was not running) and `wake_late` (timer or interrupt delivery was late) |
| `host/starve_realm.sh` | FVP host | The test adversary: freezes the Realm's `lkvm` process and logs ground truth |
| `gaps-baseline`, `gaps-check` | Outside | Learn normal behaviour, then flag deviations |
| `heartbeat_agent.py` and `hostcheck heartbeat` | Realm and outside | Signed heartbeats judged by the outside clock (optional, needs networking) |

**Important constraint.** While `lkvm` runs in the foreground, the Realm console and the FVP host shell are the same terminal, so you cannot type a host command while the Realm is up. The injector is therefore started **before** the Realm, in the background, with a delay (step 6).

#### Step 1. See what the Realm has

**[Realm]**
```
which python3 && python3 --version
```
If Python 3 is present, use the Python sampler (route A). If not, use the C sampler (route B).

#### Step 2. Get the sampler into the Realm

**Route A: Python sampler, pasted as one line.** `gap_sampler.py` is about 1.5 KB, so its base64 form (about 2 KB) fits in one console line (a Linux terminal line limit is 4096 characters).

**[Outside]**
```
[Convert]::ToBase64String([IO.File]::ReadAllBytes("realm\gap_sampler.py")) | Set-Clipboard
```
**[Realm]** (paste the clipboard between the quotes):
```
echo '<PASTE>' | base64 -d > gap_sampler.py
wc -c gap_sampler.py
python3 gap_sampler.py -n 3 -s 5 -p 100
```
`wc -c` should print about 1553. The last command should print one `HCJ {"type": "hdr", ...}` line and three `HCJ {"type": "win", ...}` lines. If a file is larger than about 3 KB, split the base64 text into pieces under 3000 characters and append: `echo '<piece1>' > g.b64`, `echo '<piece2>' >> g.b64`, then `base64 -d g.b64 > file`.

**Route B: C sampler.** Build a static aarch64 binary in Linux or WSL (`sudo apt install gcc-aarch64-linux-gnu`, then `make sampler-arm64`), and place `realm/gap_sampler_arm64` inside the Realm image by one of the methods in section 5.5 (loop-mount the Realm disk image, rebuild with Buildroot, or fetch it over the network). Run it as `./gap_sampler -n 3 -s 5 -p 100`.

#### Step 3. Confirm the counter works in the Realm (test T14)

**[Realm]**
```
python3 gap_sampler.py -n 5 -s 5 -p 100
```
Check the header and windows print and `tick` increases. The Python sampler reads the monotonic clock, which on an arm64 Linux guest is derived from the generic counter. With the C sampler the header's `freq` is the hardware counter frequency (`cntfrq_el0`), and a successful run also proves `CNTVCT_EL0` is readable from user space inside a Realm (an `Illegal instruction` would mean it is not).

#### Step 4. Capture a clean baseline

**[Realm]**
```
python3 gap_sampler.py -n 200 -s 5 -p 100 -C 0
```
This takes about 20 seconds of Realm time (longer on the FVP). `-n` is the number of windows, `-s` how many milliseconds to spin per window, `-p` the window period, `-C 0` pins it to CPU 0. Copy every line starting with `HCJ` from the terminal into `baseline.log` with Notepad (UTF-8). Other text in the file is ignored. If you used `scripts/run_fvp_logged.sh`, the console log already contains them.

**[Outside]**
```
python -m hostcheck gaps-baseline baseline.log --out gap-baseline.json
```
Sample output:
```
baseline from 80 windows -> gap-baseline.json
{"format": "hostcheck-gap-baseline/1", "freq": 1000000000, "n_windows": 80,
 "max_gap": {"p50": 37153, "p99": 1614419, "max": 1614419},
 "wake_late": {"p50": 223485, "p99": 462491, "max": 462491}}
```
`max_gap` and `wake_late` are summarised as median (`p50`), 99th percentile and maximum, in ticks. A baseline is valid only for the configuration it was taken on. Use at least 100 windows.

#### Step 5. False-alarm check (test T15)

Run the sampler again in the same configuration, save it as `again.log`, then:

**[Outside]**
```
python -m hostcheck gaps-check again.log --baseline gap-baseline.json
```
Expected:
```
== Layer 3: realm-side gap sampler: PASS
  [PASS] sampler output: 80 windows
  [PASS] counter monotonic
  [PASS] sequence continuity
  [PASS] max_gap spikes
  [PASS] wake_late spikes
```
Repeat at least 10 times. A threshold for each metric is `max(factor x baseline p99, floor)`. If clean runs get flagged, tune:

| Option | Default | Raise it when | Effect |
|---|---|---|---|
| `--factor` | 5 | clean runs are flagged | wider tolerance around normal jitter |
| `--floor` | 0 | the baseline is very quiet and tiny blips are flagged | an absolute minimum in ticks (for example 20 ms of ticks) |
| `--min-flagged` | 1 | isolated single blips appear | require this many spiking windows before failing |

Report the factor, floor and min-flagged you chose, and the false-alarm rate you measured.

#### Step 6. Starvation attack (test T16)

The injector freezes `lkvm` with `SIGSTOP`, waits, then resumes it with `SIGCONT`, logging each action. Because the host shell is busy while `lkvm` runs, it is started first, in the background, and waits for `lkvm` to appear.

**Get the script onto the FVP host** (about 2.2 KB of base64):

**[Outside]**
```
[Convert]::ToBase64String([IO.File]::ReadAllBytes("host\starve_realm.sh")) | Set-Clipboard
```
**[FVP host]**
```
echo '<PASTE>' | base64 -d > starve_realm.sh
```

**Settings** (environment variables): `PROC` process name (default `lkvm`), `STALL` seconds frozen, `RUN` seconds of normal running before each freeze, `CYCLES` how many freezes, `WAIT` seconds to wait for the process to appear, `DELAY` seconds to wait after it appears before the first freeze, `LOG` the ground-truth file. Use whole seconds if your host `sleep` does not accept fractions.

**Timing.** `DELAY` must be longer than the time from launching `lkvm` until your sampler is running inside the Realm. Measure that time from your baseline run (Realm boot plus the time to start the sampler) and add a margin. The total injection time is `DELAY + CYCLES x (RUN + STALL)`.

**[FVP host]** start the injector, then launch the Realm with the same command as before:
```
WAIT=900 DELAY=240 STALL=3 RUN=20 CYCLES=3 sh starve_realm.sh &
./lkvm run --realm <your usual flags>
```
**[Realm]** once it is up, run the sampler for longer than the injection:
```
python3 gap_sampler.py -n 0 -s 5 -p 100
```
(`-n 0` runs until you press Ctrl-C.) Stop it after the last freeze, copy the `HCJ` lines to `attack.log`, and after the Realm exits read the ground truth on the host with `cat starve-groundtruth.log`. Each line records the start and end time of one freeze.

**[Outside]**
```
python -m hostcheck gaps-check attack.log --baseline gap-baseline.json --floor 20000000
```
(`--floor 20000000` ignores anything under 20 ms of ticks in the sample below, where one tick is one nanosecond. Choose a floor in your own tick units.) Sample for a 1.5 second freeze:
```
== Layer 3: realm-side gap sampler: FAIL
  [PASS] sampler output: 80 windows
  [PASS] counter monotonic
  [PASS] sequence continuity
  [FAIL] max_gap spikes: 1 of 80 windows above 20000000 ticks (baseline p99 1614419 x 5.0); worst 1502167907
  [PASS] wake_late spikes
```
Check three things: the layer FAILs; the number of flagged windows is about `CYCLES`; and `worst` divided by the counter frequency (`freq` in the header) is about `STALL` seconds. Both the host's sleep and the Realm's counter run on simulated time, so the two are comparable.

#### Step 7. Which metric fired, and why

| Metric | What it measures | Fires when |
|---|---|---|
| `max_gap` | The biggest jump between two back-to-back counter reads while spinning | The freeze landed while the sampler was running |
| `wake_late` | How much later than requested the sampler woke from sleep | The freeze landed while the sampler was sleeping, or timer delivery was delayed |

A freeze produces one spike in one metric or the other, depending on when it lands. Both indicate the same thing: the Realm was not running. A high `wake_late` with a normal `max_gap` is the signature of delayed interrupt or timer delivery rather than a full freeze.

#### Step 8. Honest load (test T17)

An overloaded but honest host should be distinguishable from an attacker, and this test measures how well it is.

**[FVP host]** before launching `lkvm`, start busy loops, then run the Realm and sampler as in step 4:
```
yes > /dev/null &
yes > /dev/null &
```
Stop them afterwards with `kill %1 %2`. Run `gaps-check` against the baseline and record how many windows flag. This is your false-alarm floor for "busy host". Report it: Layer 3 detects *unavailability*, not intent.

#### Step 9. Two virtual processors (test T18)

Launch the Realm with `-c 2` and run one sampler per CPU in the Realm: `python3 gap_sampler.py -n 200 -s 5 -p 100 -C 0 > cpu0.log` and the same with `-C 1 > cpu1.log` (run them in the background, with `&`). `starve_realm.sh` freezes the **whole VM process**, so both logs flag together. Freezing a single vCPU needs per-thread control, which the shell script does not provide; this is a stated limitation.

#### Step 10. A dead or silent Realm (test T20)

**[FVP host]** kill `lkvm` while the sampler runs. The sampler's log simply ends. `gaps-check` can compare windows against a baseline but cannot know how much time has passed since the last one, because the log has no outside clock. This is why the heartbeat exists.

#### Step 11. Heartbeats judged by the outside clock (test T19, optional)

This needs the Realm to reach your Windows machine over UDP. Whether and how depends on the FVP network mode; find your Windows IP as seen from the Realm, and allow inbound UDP on port 9999 in Windows Firewall when prompted.

**[Outside]** make a shared key and start the listener:
```
python -c "import os;print(os.urandom(32).hex())" | Out-File -Encoding ascii hb.key
type hb.key
python -m hostcheck heartbeat --key hb.key --port 9999 --deadline 5 --duration 120
```
**[Realm]** get `realm/heartbeat_agent.py` in as in step 2, route A, then:
```
python3 heartbeat_agent.py --host <windows-ip> --port 9999 --key-hex <contents of hb.key> --interval 1 --count 60
```
The listener prints `ok` for each heartbeat. Now freeze or kill the Realm (step 6 or 10) and the listener ends with `deadline` FAIL: "last heartbeat older than 5s". Each heartbeat carries a sequence number and a message authentication code, so the verifier also detects `bad_mac`, `replay`, `missed N` and `delayed`. The deadline uses the **verifier's own clock**, which the host cannot influence. The key here is pre-shared, a prototype shortcut (section 11).

#### What Layer 3 does and does not give you

| It tells you | It does not tell you |
|---|---|
| The Realm's vCPU was not running for a measurable period, and roughly how long | Why: an attacker and a heavily loaded honest host look alike |
| Timer or interrupt delivery was late | Anything about a compromised host that treats this Realm perfectly |
| A silent or dead Realm, through the outside clock | That the sampler's console output was not altered by the host (section 11) |

If the host's `date` has no nanosecond support, the timestamps in the ground-truth log may be whole seconds or show a literal `N`; the cycle count and `requested_stall_s` are what matter.

Troubleshooting: `no sampler windows in log` means the `HCJ` lines are not in the file; check the sampler really ran and you copied its output. `no process named lkvm` from the injector means `WAIT` expired before the Realm started; increase `WAIT`. If the injector freezes before the sampler is running, increase `DELAY`.

---

## 7. Command reference

| Command | Purpose | Exit code |
|---|---|---|
| `nonce [--out F]` | Print a fresh 64-byte challenge (hex) | 0 |
| `extract-token LOG --out F` | Pull the last `HC TOKEN` block out of a console log | 0 / error |
| `dump TOKEN` | Print every claim with names (hex for bytes) | 0 |
| `token-save TOKEN GOLDEN [--note]` | Save golden values from a known-clean token | 0 |
| `token-check TOKEN [--golden --nonce --cpak --allow-insecure-lifecycle --pin-instance --json]` | Layer 1 | 0 pass, 1 fail |
| `keygen PREFIX` | Ed25519 pair for signing manifests | 0 |
| `manifest-create --root R --out M [--exclude G]... [--sign-key K] [paths...]` | Layer 2 baseline | 0 |
| `manifest-verify M --root R [--pubkey P --strict-new --exclude G --json]` | Layer 2 | 0 / 1 |
| `gaps-baseline LOG --out B` | Baseline from a clean sampler log | 0 |
| `gaps-check LOG --baseline B [--factor --floor --min-flagged --json]` | Layer 3a | 0 / 1 |
| `heartbeat --key FILE [--port --deadline --duration --json]` | Layer 3b live listener | 0 / 1 |
| `report ...` | Run the layers you supply and interpret the combination | 0 / 1 |

Exit code 2 means a usage or input error (missing file, malformed nonce), never a security verdict.

Statuses: `PASS`, `FAIL`, `WARN` (does not change the verdict, but read it: `UNVERIFIED` means an anchor was not supplied), `SKIP`.

---

## 8. Reading a verdict

| L1 | L2 | L3 | Meaning |
|---|---|---|---|
| pass | pass | pass | No evidence of tampering. **Not proof of cleanliness.** |
| FAIL | any | any | Firmware or Realm image differs from golden, or the token is stale/forged. Treat the platform as untrusted. |
| pass | FAIL | any | Host files were modified and CCA attestation alone would not have noticed. |
| pass | pass | FAIL | The host is starving or delaying the Realm, or is overloaded. Investigate. |

---

## 9. Testing: every kind of test you should do

### A. Automated, no FVP needed
```
make test        # equivalent: python3 -m pytest -v tests
```

| File | Count | What it proves |
|---|---|---|
| `test_token.py` | 16 | Clean token passes; missing CPAK/nonce are *warnings*, never silent passes; wrong CPAK, tampered realm payload, broken binding, stale nonce, debug lifecycle all fail; both CMW forms and the `workload_binding` variant parse; base64/hex/whitespace inputs; garbage inputs fail cleanly (no exceptions); golden detects changed firmware and changed RIM; instance pinning; claim names match the verified labels. |
| `test_manifest.py` | 6 | Clean passes; one appended byte = `MODIFIED`; deletion = `MISSING`; extra file = `NEW`; exclusions and scope; signature valid, wrong key, forged manifest, unsigned manifest with `--pubkey`. |
| `test_gaps.py` | 10 | Noise and malformed JSON ignored; clean passes; a frozen vCPU is flagged; late wakeups flagged *separately*; `--min-flagged` suppresses a single blip; missing windows warn; backwards counter fails; empty log **fails**; small baseline warns. |
| `test_heartbeat.py` | 7 | Healthy stream; overdue detected by the verifier clock; bad MAC, replay, malformed; dropped heartbeats; delay is a warning; real UDP loopback with the real agent. |
| `test_e2e.py` | 15 | The cross-layer demo matrix (below); `get_token.sh` round trip through a CR-laden console log; `baseline.sh`; real C sampler compiled with `-Werror`, **frozen by the real `starve_realm.sh`**, detected, with a clean negative control; injector fails cleanly with no target. |
| `test_demo.py` | 7 | The quick demos behave as they describe: Layer 1 with generated tokens and with real-format files (and the demo **flags** a lab that does not behave), Layer 2 with stand-in files and a real-style folder, Layer 3 from recorded logs and live (the real Python sampler frozen by the real `freeze.py`). |

The cross-layer matrix in `test_e2e.py` is your demo table:

| Scenario | L1 | L2 | L3 |
|---|---|---|---|
| Clean | pass | pass | pass |
| Firmware measurement changed | **FAIL** | pass | pass |
| Host kernel modified | pass | **FAIL** | pass |
| Realm frozen by the host | pass | pass | **FAIL** |
| Token replayed | **FAIL** (freshness) | | |

### B. Static checks
```
sh -n realm/get_token.sh scripts/*.sh ; bash -n host/starve_realm.sh
make sampler                                  # -Wall -Wextra clean
make sampler-arm64                            # needs aarch64-linux-gnu-gcc
shellcheck realm/get_token.sh host/starve_realm.sh scripts/*.sh   # if installed
```

### C. Sampler on any Linux machine (sanity and false-positive rate)
```
make sampler
realm/gap_sampler -n 200 -s 5 -p 100 > clean.log
python3 -m hostcheck gaps-baseline clean.log --out base.json
realm/gap_sampler -n 200 -s 5 -p 100 > again.log
python3 -m hostcheck gaps-check again.log --baseline base.json      # expect PASS
```
Run the last two lines 20 times with and without background load to measure your false-positive rate before trusting any threshold. Raise `--factor` or set `--floor` until clean runs are quiet.

### D. Optional aarch64 emulation
If you have `qemu-aarch64`, run `make sampler-arm64` and `qemu-aarch64 realm/gap_sampler_arm64 -n 5`. User-mode QEMU may not provide `CNTVCT_EL0`; the authoritative check is T14.

### E. FVP integration tests (do these in order)

**Layer 1**

| ID | Action | Expected | If not |
|---|---|---|---|
| **T1** | Get a token, `extract-token`, `dump` | Claim names resolve (no `unknown (...)` for 2395, 2396, 2399, 44238, 44239...). Platform has `sw_components` with several entries. | Your RMM emits a different profile; compare with the IETF draft and adjust `PLATFORM`/`REALM` in `cca_token.py`. |
| **T2** | `token-check` on that token | `binding` = PASS, `realm signature` = PASS | See A1 in section 10. **This test decides whether the tool works on your stack.** |
| **T3** | Three tokens in one Realm session; one after Realm reboot; one after FVP reboot; `token-save` the first, `token-check` the rest with fresh nonces | Golden PASS each time. Note which claims you see change (instance IDs, RAK). | If `sw_components` differs between FVP reboots, the platform measurement is not stable; golden is meaningless on that build. |
| **T4** | Freshness: check with the right nonce, a wrong nonce, and an *old token* against a *new nonce* | PASS, FAIL, FAIL | If the old token passes, your token tool is ignoring the challenge you give it. |
| **T5** | Platform signature: obtain the FVP's platform attestation public key (PEM) from your stack/Veraison provisioning data and pass `--cpak`; then pass a wrong key | PASS, FAIL | Without `--cpak`, all you have is `UNVERIFIED`. On the FVP this key is an emulated test key, so this validates your logic, not a hardware root of trust. |
| **T6** | Change the Realm launch (`-m 256` instead of 512; different `--disk`) and token-check against the old golden | Record whether RIM changes for each variable. **Observed for `-m`: RIM changed, nothing else did** (section 6.2, step 10) | This tells you which launch parameters must be frozen. |
| **T7** | Firmware tamper (F4): rebuild with a one-byte change, boot, token-check | **Experiment.** On real hardware: `golden platform.sw_components` FAIL. On the FVP the platform token appears to be canned (section 10.1), so it may *not* change; record whichever you observe. | If it does not change, that is the finding: the FVP cannot demonstrate platform-measurement detection. Do not treat it as a tool failure. |
| **T8** | Lifecycle on the FVP | Either secured (PASS) or use `--allow-insecure-lifecycle` and record the value | Don't leave the flag on in real use. |

**Layer 2**

| ID | Action | Expected |
|---|---|---|
| **T9** | `manifest-create` on a pristine copy of `cca-3world/`, `manifest-verify` | PASS |
| **T10** | *Append* a byte to a **copy** of the host kernel `Image` (appending is safer than flipping: trailing bytes normally don't stop boot), boot with it, then run L1 and L2 | L1 **PASS**, L2 **FAIL: MODIFIED**. This is the CCA gap, demonstrated. |
| **T11** | Same append trick on a firmware file (`bl31.bin`, `rmm.img` or `fip.bin`) on a copy | L2 FAIL naming that file |
| **T12** | Hash `host-rootfs.ext2` before and after a boot | If they differ, exclude it (`'host-rootfs*'`) or hash it only from a pristine copy before boot, never after. If they match, no exclusion is needed. |
| **T13** | Edit the signed manifest by hand | L2 FAIL: signature does not verify |

**Layer 3**

| ID | Action | Expected |
|---|---|---|
| **T14** | In the Realm: `./gap_sampler -n 200 -s 5 -p 100 -C 0`, capture console, `gaps-baseline` | Header shows the real counter frequency (`cntfrq_el0`); windows parse. **Also confirms `CNTVCT_EL0` is readable from EL0 in a Realm.** |
| **T15** | Repeat the run and `gaps-check` (false-positive test), 10 times | PASS each time; if not, raise `--factor`/`--floor` |
| **T16** | Start `WAIT=900 DELAY=<seconds> STALL=3 RUN=20 CYCLES=3 sh host/starve_realm.sh &` on the host **before** launching the Realm (the Realm console and the host shell share one terminal), then run the sampler with `-n 0` in the Realm (section 6.4, step 6) | `gaps-check` FAIL with spikes; count of flagged windows roughly equals cycles. Compare `starve-groundtruth.log` to the spike positions (ticks, not seconds). |
| **T17** | Honest contention: run busy loops on the host (`yes > /dev/null &` a few times) with the sampler running | Observe how many windows flag. This is your false-positive floor for "overloaded host". Report it honestly; do not hide it. |
| **T18** | `-c 2` Realm, one sampler per vCPU (`-C 0`, `-C 1`); freeze the VM with `starve_realm.sh` | Both logs flag at the same time. `starve_realm.sh` freezes the whole VM process; freezing a single vCPU needs per-thread control and is a stated limitation. |
| **T19** | *(optional)* Heartbeat: listener on the outside, agent in the Realm | Valid heartbeats; then kill `lkvm` and the deadline check FAILs on the **verifier's** clock |
| **T20** | Total silence: kill the VMM, run `gaps-check` on the log | FAIL: either no new windows, or the log simply ends. A log cannot tell you *when* it ended without a verifier clock; that is what heartbeats add. |

### F. Robustness and negative tests (also covered by A, repeat by hand on real data)
- Truncate your real token file by 10 bytes: expect `FAIL parse`, exit 1, no traceback.
- Flip one byte of the realm payload: `realm signature` FAIL.
- Give a 63-byte nonce: exit 2 with a clear message.
- Delete `golden.json`: exit 2.
- Edit a manifest entry's hash by hand: signature FAIL (if signed).

### G. Completion checklist
You can claim a result only when you have: T2 passing on a real token, T10 showing "L1 pass / L2 fail", T16 showing detection with a clean T15, and T17 measured and reported.

### H. Quick demos (a fast tour of every layer)

`DEMO.md` describes short demos of each layer that need no FVP boot: `python demo\quick_demo.py l1`, `l2`, `l3` or `all`. They run the same checking code as the full tests, on saved real tokens, stand-in files or recorded logs, so a layer can be shown in seconds instead of after a 15-minute boot. Each step prints its expectation and whether the outcome matched. `DEMO.md` also maps every quick step to the full test it condenses.

---

## 10. Assumptions to verify on your stack

| # | Assumption | How it is tested | What to do if wrong |
|---|---|---|---|
| A1 ✅ | The platform binding is the hash of the **raw bytes of the realm public key claim (44237)**, using the algorithm in claim 44240. The draft says the binding is `H(RAK public)` over a COSE_Key but does not state the exact input bytes; this tool hashes the claim's byte string as carried. | T2 | Inspect Veraison's `ccatoken` source for the exact input and change `check_binding`. |
| A2 ✅ | The binding is in claim `10` (older profiles) or `2408` (newer). The draft itself is inconsistent about which the 2026 profiles use, so both are accepted. | T1/T2 | Add the label your token shows. |
| A3 | Delegated model (realm token signed by RAK, key 44241). Direct model is **not** supported. | T1 | The tool reports "realm token missing" or a warning. |
| A4 | Signature algorithms are ES256/ES384/ES512 with EC2 keys. | T1 | Extend `COSE_ALGS`. |
| A5 | You can obtain the FVP platform public key. | T5 | Layer 1 stays `UNVERIFIED`; say so in any write-up. |
| A6 | `CNTVCT_EL0` is readable from EL0 inside a Realm. | T14 | Switch the sampler to `clock_gettime(CLOCK_MONOTONIC_RAW)`. |
| A7 | `configfs-tsm` plus the CCA guest driver exist in your guest kernel. | `get_token.sh` run | Use `TOKEN_CMD` with the tool from Arm's learning path. |
| A8 ✅ | The claim labels from draft-04 match your RMM version. Older RMMs (1.x) use earlier profiles. | T1 | Compare against the draft version matching your RMM. |
| A9 ✅ | The FVP reports a "secured" lifecycle. | T8 | Use `--allow-insecure-lifecycle` and document it. |
| A10 | Your Realm image has the utilities in section 4. | Run them | Rebuild the image (F3). |

### 10.1 Findings from the first real FVP token

Confirmed on a real token from the Arm CCA container (platform profile `tag:arm.com,2023:cca_platform#1.0.0`, realm profile `tag:arm.com,2023:realm#1.0.0`):

- **A1 confirmed:** the platform binding equals SHA-256 of the raw realm public key claim (44237).
- **A2 confirmed:** this stack puts the binding in claim `10` (not `2408`).
- **A8 confirmed:** every claim resolved to a name; no `unknown (...)` entries, despite the token being an older profile than draft-04.
- **A9 confirmed:** lifecycle is `0x3003` (secured), so `--allow-insecure-lifecycle` is not needed.
- The realm challenge is 64 bytes and equals the `inblob` you wrote.
- `mec_policy (44243)` is the text `"shared"` here, not the integer 0 the draft shows. The tool stores whatever is present, so nothing breaks.

- **The RIM is sensitive to launch parameters:** changing `-m` changed the RIM and no other claim (section 6.2, step 10).

**The FVP's platform token and realm attestation key appear to be fixed test data.** Evidence: the platform binding value, the implementation ID prefix (`7f454c46...`, the ELF magic) match the example in the IETF draft; the instance ID is the test pattern `01 07 06 05 04 03 ...`; the verification service is `veraison.example`; the config is `cfcfcfcf`. Since the binding check passed, the realm key also hashes to that same fixed value. Consequences:

1. **On the FVP, the platform half of Layer 1 cannot detect firmware tampering.** If the platform claims are canned, rebuilding the RMM or TF-A will not change `sw_components`. Test T7 is therefore an *experiment*: if the `RMM` measurement does not change after you modify the RMM, record that as an FVP limitation, not a tool bug. On real hardware the platform measurements are produced by the root of trust.
2. **The realm half is real.** The RIM and REMs are computed by the running RMM from the actual Realm contents, so RIM changes (T6) are meaningful evidence of a changed Realm image or launch configuration.
3. **The attestation keys are public test keys**, so on the FVP anyone, including the host, could forge a token that verifies. Layer 1 on the FVP validates the verification *logic*, not trust. Say so in any write-up.
4. Layers 2 and 3 do not depend on any of this, so they are where the FVP demonstration is strongest.

---

## 11. Limitations (state these in anything you write up)

1. **It cannot prove the host is clean.** Runtime-only compromise that leaves files intact and behaves normally toward the Realm is invisible.
2. **The Realm console is not trustworthy against an adversarial host.** In the FVP, the Realm's console is emulated by the host's `lkvm`. A malicious host could alter or forge `HCJ` lines in the log. Layer 3a therefore detects a host that is *slow or hostile to scheduling*, not one that actively falsifies output. Tokens are different: they are signed, so the host can drop or replay them but not forge them, and freshness defeats replay. The heartbeat uses an HMAC to resist forgery, but the key is pre-shared, which is a prototype shortcut; a real design would bind the key to the attested Realm.
3. **Layer 2 is a point-in-time check.** A host can be clean when hashed and compromised later (time-of-check/time-of-use). It is also weak against runtime memory corruption.
4. **Relay attack on Layer 1.** A token proves "a genuine platform with these measurements" produced it, not that it is *this* machine. Pin the platform instance ID (`--pin-instance`) and run the challenge over a channel terminated inside the Realm.
5. **Detection is not attribution.** A heavily loaded honest host and a starving adversarial host look alike. Measure your honest-load false-positive rate (T17).
6. **The sampler only observes what happens while it runs.** Total starvation and teardown are visible only from outside, via the verifier's clock.
7. **FVP results validate logic, not hardware behaviour.** All timing is in ticks and relative to a same-configuration baseline.
8. **Results are tied to one software stack version.** CCA components change quickly; record versions with `--note`.
9. **On the FVP, attestation keys and the platform token are fixed test data** (section 10.1), so Layer 1 there proves the logic works, not that the platform is trustworthy.
10. **Sub-threshold evasion is possible.** An attacker who stays under `factor x p99` is not caught. Use `--factor` and `--min-flagged` deliberately and report them.

---

## 12. Troubleshooting

| Symptom | Likely cause |
|---|---|
| `token-check` says `input is not a CBOR map` | The file contains console noise. Use `extract-token`, or paste only the base64. |
| `platform token (label 44234) missing; keys present: [...]` | Different top-level layout; look at the key list it prints, compare with the draft. |
| `binding` FAIL on a clean token | Assumption A1/A2; see section 10. |
| `realm signature` FAIL on a clean token | Wrong curve/alg, or the token was altered in transit (check for truncated base64). |
| `golden platform.sw_components` FAIL after an FVP reboot | Platform measurements not stable on your build; re-run T3. |
| Layer 3 flags a clean run | Baseline too small or too quiet. Use >= 100 windows, raise `--factor`, set `--floor`. |
| `gaps-check` says no windows | The `HCJ` lines are not in the log; check the sampler actually ran and output went to the console you captured. |
| `starve_realm.sh: no process named lkvm` | Run it on the FVP host, not in the container shell, or set `PID=`. |
| `sleep: invalid number '0.6'` on the host | Busybox without fractional sleep; use integer `STALL` and `RUN`. |
| L2 reports `MODIFIED` for `host-rootfs.ext2` after a run | Expected if the FVP writes to it. Exclude it (T12). |

---

## 13. References

- IETF `draft-ffm-rats-cca-token-04`, *Arm's Confidential Compute Architecture Reference Attestation Token*: claim labels and token structure.
- Arm Realm Management Monitor specification (DEN0137), section on the CCA attestation token.
- Arm Learning Paths: "Run an application in a Realm" (CCA container), "Get Started with CCA Attestation and Veraison", "Run an end-to-end Attestation with Arm CCA and Trustee".
- Arm Shrinkwrap documentation, `cca-3world.yaml`.
- Veraison `ccatoken` (reference verifier; use it for full production-grade verification).
- RFC 9334 (RATS architecture), RFC 9052 (COSE), RFC 8949 (CBOR).