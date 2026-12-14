# HostCheck: project overview and quick demo guide

This document is for presenting the project: to the instructor, and to teammates who have not worked on it. It explains the idea in plain language, then gives a set of quick demos (a few seconds to about 15 seconds each) that show what every layer does without booting the FVP. The full procedures and the exhaustive tests are in `README.md`.

**Contents**
1. The project in one minute
2. Words you will hear (glossary)
3. The problem
4. The three layers in plain words
5. How the pieces fit together
6. What is real and what is a stand-in
7. Quick demos, layer by layer
8. A 30-minute session plan
9. Preparing for the session
10. Questions you may be asked
11. How the quick demos map to the full tests

---

## 1. The project in one minute

Think of a secure building. The **Realm** is a locked room inside it. The **hypervisor** (also called the *host*) is the landlord who runs the building.

Arm's Confidential Compute Architecture (CCA) gives a strong promise: the landlord **cannot look inside the locked room or change what is in it**. But two things are *not* covered:

1. **Nobody checks the landlord's own office.** CCA proves the room's lock and the building's foundations are genuine, but it says nothing about whether the landlord's software (the host kernel and its tools) has been tampered with.
2. **The landlord still controls the building.** They can cut the power, stop letting people in, or refuse to give the room any time on the schedule. The room's contents stay safe, but the service the room provides is gone.

**HostCheck** is a tool, built around Arm's simulator (the FVP), with three independent checks that notice these problems from *outside* the landlord's reach:

| Layer | One-sentence version |
|---|---|
| **1. Attestation** | Ask the room for a signed ID card and compare it to the one we saved when everything was known to be good. |
| **2. File integrity** | Take a fingerprint of every file the host boots from and notice when any file changes. |
| **3. Starvation detection** | Run a tiny watcher inside the room that notices when it has been frozen or delayed, plus a clock outside that notices when it goes silent. |

An honest summary of the result: HostCheck cannot *prove* a host is clean and cannot *stop* a hostile host. It turns silent problems into **detected, explainable events**.

---

## 2. Words you will hear

| Term | Plain meaning |
|---|---|
| **Hypervisor / host** | The software that runs virtual machines. Here: Linux with KVM, plus the VM launcher `lkvm`. |
| **Realm** | A protected virtual machine whose memory the host cannot read or change. |
| **RMM** | The small, trusted firmware that enforces the Realm's protection. |
| **FVP** | Arm's simulator ("Fixed Virtual Platform"): a pretend Arm computer that runs on an ordinary PC. Slow (the container takes about 15 minutes to be ready). |
| **Attestation** | A device proving, with a cryptographic signature, what it is running. |
| **Token** | The signed document produced by attestation. |
| **Measurement / hash** | A short fingerprint of some data. Change one bit and the fingerprint changes completely. |
| **RIM** | Realm Initial Measurement: the fingerprint of what the Realm started with. |
| **Golden values** | The fingerprints we saved from a known-good run, to compare against later. |
| **Nonce / challenge** | A fresh random number we send so the answer must be made *now*. |
| **Replay** | Reusing an old valid answer. The nonce defeats it. |
| **Manifest** | A signed list of every host file with its fingerprint. |
| **Tick** | One count of a hardware counter. We measure time in ticks because the simulator's wall-clock time is meaningless. |
| **Starvation** | The host not giving the Realm any processor time. |
| **Heartbeat** | A small "I'm alive" message sent regularly. If it stops, something is wrong. |

---

## 3. The problem

CCA guarantees **confidentiality** (the host cannot read the Realm) and **integrity** (the host cannot change it). It does **not** guarantee **availability**, because the host schedules the processors, hands out memory, delivers interrupts and decides when a Realm lives or dies. A hostile host can freeze a Realm indefinitely, and no hardware fault is raised, because that is the host's normal job.

Separately, the host itself is outside CCA's measurement. A modified host kernel that still follows the interface rules produces perfectly valid attestation.

So there are two gaps, and each of our layers addresses part of them:

- *Is the host's own software unchanged?* → Layer 2 (files), with Layer 1 confirming the firmware and the Realm.
- *Is the host treating the Realm fairly right now?* → Layer 3.

---

## 4. The three layers in plain words

| | Layer 1: Attestation | Layer 2: File integrity | Layer 3: Starvation |
|---|---|---|---|
| **Question** | Are the firmware and the Realm what we expect? Is this evidence genuine and fresh? | Are the files the host boots from unchanged? | Is the host starving, delaying or cutting off the Realm? |
| **How** | Check the token's signature, its link between platform and Realm, a fresh challenge, and compare the fingerprints to golden values | Fingerprint each file (SHA-256), sign the list, compare later | A watcher inside the Realm records gaps in its own clock; a heartbeat checked by an outside clock |
| **Who we trust** | The firmware's signing keys | Our own outside computer | The Realm's own execution, and our outside clock |
| **Catches** | Changed firmware, a Realm launched differently, replayed or edited tokens | A modified kernel or firmware file, added or deleted files, an edited fingerprint list | A frozen vCPU, delayed wake-ups, a dead or silent Realm |
| **Cannot catch** | Anything in the host kernel | Changes that never touch a file; changes made after the check | A compromised host that behaves perfectly toward the Realm |

The layers **cover for each other**. This is the key slide: a modified host kernel passes Layer 1 and fails Layer 2; a frozen Realm passes Layers 1 and 2 and fails Layer 3.

---

## 5. How the pieces fit together

```
 OUTSIDE (trusted: your PC)                              INSIDE THE SIMULATOR
 +-------------------------------------+      +-----------------------------------+
 | hostcheck (Python)                  |      |  HOST (untrusted): Linux + lkvm   |
 |   Layer 1: token check + golden     | <--- |    +-----------------------+      |
 |   Layer 2: signed file manifest     |      |    | REALM                 |      |
 |   Layer 3: gap analysis + heartbeat |      |    |  token request        |      |
 +-------------------------------------+      |    |  gap sampler          |      |
                                               |    |  heartbeat sender     |      |
                                               |    +-----------------------+      |
                                               |  RMM + TF-A firmware (signs)      |
                                               +-----------------------------------+
```

| Part | Where it runs | Job |
|---|---|---|
| `hostcheck/` package | Your PC | All the checking logic and the command line |
| `realm/get_token.sh` | Inside the Realm | Ask the firmware for a token |
| `realm/gap_sampler.c` / `.py` | Inside the Realm | Measure gaps and late wake-ups |
| `realm/heartbeat_agent.py` | Inside the Realm | Send heartbeats |
| `host/starve_realm.sh` | On the simulated host | Play the attacker by freezing the Realm's process (test only) |
| `demo/quick_demo.py` | Your PC | The quick demos in this document |

---

## 6. What is real and what is a stand-in

Say this out loud in the session. It makes everything else more credible.

- **Real FVP evidence:** the Layer 1 tokens, golden values and the memory-size result come from the real Arm CCA simulator. Layer 2 was run against the real `cca-3world` files.
- **Attestation keys on the FVP are public test keys.** The platform part of the token on the simulator is fixed test data. So on the FVP, Layer 1 proves our **verification logic works**; it does not prove a platform is trustworthy. On real hardware the keys would be protected by the platform.
- **The quick demos run on your laptop, not inside the simulator.** The Layer 1 demo uses your saved FVP tokens. The Layer 2 demo uses stand-in files with the real names (or your real folder). The Layer 3 demo runs the sampler as an ordinary process and freezes it; that is what a hypervisor that stops scheduling a VM looks like from the inside. Each demo says which it is using.
- **Layer 3's logic has been tested on ordinary machines** with the real C sampler and the real freeze script. Running it inside a Realm on the FVP follows the procedure in `README.md` section 6.4; if you have not run that, say plainly that the Layer 3 demo is a laptop stand-in for it.
- **Recorded logs** (`demo/recorded/`) were made with the real C sampler and the real freeze script on a normal Linux machine. They exist as a fallback and are labelled as recorded whenever used.
- **The honest limits:** no layer proves a host is clean; Layer 3 cannot tell an attacker from a very busy host; Layer 2 is a point-in-time check.

---

## 7. Quick demos, layer by layer

### 7.1 One-time setup (2 minutes)

```
pip install -r requirements.txt
```
Copy your real Layer 1 files into `demo\lab\` (the names are listed in `demo\lab\README.txt`): `token.txt`, `token2.txt`, `token_m500.txt`, `token3.txt`, `nonce.hex`, `golden.json`.

Commands (PowerShell, from the `hostcheck` folder; use `python` or `py`):

| Command | What it does | Time |
|---|---|---|
| `python demo\quick_demo.py l1` | Layer 1 demo | about 1 second |
| `python demo\quick_demo.py l2` | Layer 2 demo | about 1 second |
| `python demo\quick_demo.py l3` | Layer 3 demo, live | about 15 seconds |
| `python demo\quick_demo.py all` | All three plus a summary | about 20 seconds |

Useful options: `--pause` waits for Enter between steps so you can talk; `--verbose` shows every check; `--recorded` (Layer 3) uses the recorded logs; `--artifacts <your cca-3world folder>` (Layer 2) uses your real files (add `--include-rootfs` to include the 512 MiB root filesystem, which makes it much slower); `--no-color` if colours look wrong. Every step prints its expectation and ends with `as expected` or `UNEXPECTED`; the exit code is 1 if anything is unexpected, so you can rehearse with confidence.

Always read the first lines of each demo: they say whether it is using real or generated data.

### 7.2 Layer 1: the signed ID card (`l1`)

**Say:** "A Realm can produce a signed token describing the firmware it is running on and a fingerprint of itself. We save a known-good copy. Later tokens must match it, be genuine, and be fresh."

| Step | What happens | What to say |
|---|---|---|
| 1 | Decode a token and show its key facts: the firmware components measured, the lifecycle, the Realm fingerprint (RIM) | "This is what the simulator really reports about itself." |
| 2 | Verify the token's signature and the link between its two halves | "Genuine and internally consistent. The warnings list what we have not been given yet." |
| 3 | Check a second token against the golden values | "Same Realm, new token: every fingerprint matches. The golden values are stable." |
| 4 | Check a token from a Realm launched with a different memory size | "Exactly one line fails: the Realm's own fingerprint. The host picks the launch settings, so this exposes a deviation." |
| 5 | Replay: show a fresh token and an old token against a new challenge | "The old token is rejected because it does not contain our new random number." |
| 6 | Flip one bit in a token | "One bit breaks the signature." |

**Closing line:** "On the simulator the signing keys are public test keys, so this proves our verification logic, not hardware trust."

### 7.3 Layer 2: the file fingerprints (`l2`)

**Say:** "Attestation cannot see the host kernel. So we fingerprint every file the host boots from, sign the list, and re-check."

| Step | What happens | What to say |
|---|---|---|
| 1 | Hash every file and sign the list | "Ten files, each with a SHA-256 fingerprint. The signature protects the list itself." |
| 2 | Verify the untouched folder | "Clean folder passes." |
| 3 | Append **one byte** to the kernel | "One byte out of 46 million is caught and the exact file is named." |
| 4 | Add `backdoor.sh` | "A new file is a warning; in strict mode a failure." |
| 5 | Delete `bl31.bin` | "A missing firmware stage is caught." |
| 6 | Edit a hash inside the list | "An attacker cannot approve a modified file, because the list is signed." |

**Closing line:** "This is the gap in CCA that the project exists to close: a modified host kernel passes attestation but fails here."

### 7.4 Layer 3: the starved Realm (`l3`)

**Say:** "A hostile host can freeze a Realm without any alarm. A watcher inside the Realm notices its own clock jumped, and an outside clock notices when heartbeats stop."

| Step | What happens | What to say |
|---|---|---|
| 1 | Run the watcher and learn what normal gaps look like | "It spins reading a clock. A big jump means it was not running. Normal jitter sets the baseline." |
| 2 | Check another normal run | "No false alarm when nothing is wrong." |
| 3 | Freeze the watcher for 1.5 seconds | "This is what a host that stops scheduling a VM looks like from inside. The watcher reports a stall of about 1.5 seconds." |
| 4 | Heartbeats start then stop; the outside verifier's clock sees the silence | "A frozen or killed Realm cannot report anything, so the deadline must be on the outside." |

**Closing line:** "We cannot stop a hostile host. We can make sure it cannot freeze a Realm silently."

If the live freeze misbehaves on your laptop, the demo falls back to the recorded logs by itself and says so. You can also choose it with `--recorded`.

---

## 8. A 30-minute session plan

| Time | What | Notes |
|---|---|---|
| 0:00 to 3:00 | The problem: the locked-room analogy; what CCA does and does not promise | Sections 1 and 3 |
| 3:00 to 6:00 | The three layers and the diagram | Sections 4 and 5; stress that the layers cover for each other |
| 6:00 to 9:00 | **Layer 1 demo** (`l1`) | Use the real tokens |
| 9:00 to 12:00 | **Layer 2 demo** (`l2`) | Add `--artifacts` to use the real folder |
| 12:00 to 17:00 | **Layer 3 demo** (`l3`) | Live; recorded as the backup |
| 17:00 to 21:00 | **Real evidence from the FVP** | Show saved outputs and screenshots from the full tests; if the FVP is already running, produce one live token |
| 21:00 to 25:00 | Honest limits and what is next | Section 6 |
| 25:00 to 30:00 | Questions | Section 10 |

The commands themselves take under a minute in total; the time is for explaining. Use `--pause` so each step waits for you.

---

## 9. Preparing for the session

**The day before**
1. Copy the six real files into `demo\lab\`.
2. Run `python demo\quick_demo.py all` and confirm the last line says `All steps behaved as expected.`
3. Run `python demo\quick_demo.py l2 --artifacts <path to your cca-3world>` once, to know how long the real folder takes.
4. Take screenshots of the full-procedure outputs from the README (token check with golden, the `-m` change failing on the RIM, the Layer 2 tamper result). These are your real-FVP evidence if you do not want to boot anything.

**An hour before**
5. Start the container and boot the FVP to the Realm prompt (about 15 minutes), then leave it. A live token takes about a minute from there and makes a strong closing demo; it is optional.
6. Open a PowerShell window in the `hostcheck` folder and run `l1` once to warm up.

**If something fails**
- Layer 1 files missing or wrong: the demo falls back to generated tokens (it says so), or use screenshots.
- Live freeze fails (the demo reports an error): use `l3 --recorded`.
- Windows says a script cannot run, or colours are garbled: add `--no-color`.
- A step prints `UNEXPECTED`: say what it shows honestly and move on; do not hide it.

---

## 10. Questions you may be asked

**Why can't you stop a denial-of-service by a hostile host?**
Because the host controls the processors, memory and interrupts by design, and CCA deliberately does not promise availability. The only thing we can do is notice and report, so the failure is no longer silent.

**Is the attestation on the simulator real?**
The measurements and the structure are what the simulator produces, and our checks run on them. The signing keys on the simulator are public test keys, so it validates our verification logic, not a hardware root of trust.

**What does Layer 2 add that attestation does not?**
Attestation covers the firmware and the Realm. The host kernel is not measured. We showed a modified kernel passes Layer 1 and fails Layer 2.

**What if the host just lies to your tool?**
Tokens are signed, so the host can drop or replay them but not forge them (on real hardware); the fresh challenge defeats replay. The Realm's console output in the simulator passes through the host, so the starvation log can in principle be falsified; the signed heartbeat is the answer to that, and a real design would bind its key to the attested Realm.

**Could an honest busy host cause false alarms?**
Yes. Layer 3 detects unavailability, not intent. We tune thresholds against a baseline of the same configuration and report the false-alarm rate.

**Can you prove the host is clean?**
No. The best result is "no evidence of tampering found". A change that exists only in memory and behaves normally toward the Realm is invisible to all three layers.

**Why does the memory size change the Realm's fingerprint?**
The fingerprint covers the Realm's initial state, so a launch setting that changes that state changes it. We observed this, and that it changed nothing else; which exact component carries the memory size was not isolated.

**Why simulate instead of real hardware?**
No CCA hardware is available to us. The simulator runs the full software stack, so it validates the logic and the procedures; it does not validate real-hardware timing.

**What would you do next?**
Bind the heartbeat key to the attested Realm, test on real CCA hardware, add per-processor starvation detection, and add failover when starvation is detected.

---

## 11. How the quick demos map to the full tests

| Quick demo step | What it condenses | Full test in `README.md` |
|---|---|---|
| `l1` steps 1, 2 | Decode and verify a real token | T1, T2 |
| `l1` step 3 | Golden values stay the same | T3 |
| `l1` step 4 | Launch setting changes the RIM | T6 |
| `l1` step 5 | Replay is rejected | T4 |
| `l1` step 6 | Edited token fails | covered by the unit tests |
| `l2` steps 1, 2 | Create and verify a signed manifest | T9, T13 |
| `l2` step 3 | One appended byte is caught | T10 (part a), T11 |
| `l2` steps 4, 5, 6 | Added file, deleted file, edited manifest | T10 variations, T13 |
| `l3` steps 1, 2 | Baseline and no false alarm | T14, T15 |
| `l3` step 3 | Frozen Realm is detected | T16 |
| `l3` step 4 | Silent Realm is detected by the outside clock | T19, T20 |

The quick demos are fast because they skip the 15-minute boot and use saved real files, generated data or a laptop-side stand-in. They exercise the same checking code as the full tests.
