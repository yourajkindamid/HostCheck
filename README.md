# HostCheck

**HostCheck** (formerly known as "RealmForge") is a security verification tool for Arm Confidential Compute Architecture (CCA) systems that detects evidence of host tampering or misbehavior toward a Realm using an external trusted verifier.

## What It Does

Because Arm CCA attests the firmware and Realm contents rather than the host OS or hypervisor, HostCheck monitors the untrusted host across three independent layers[cite: 2]:

* **Attestation Verification (Layer 1):** Validates CCA platform and Realm tokens, key bindings, freshness nonces, and baseline measurements.
* **Host Image Integrity (Layer 2):** Tracks cryptographic hashes of host boot artifacts to catch unauthorized file modifications, additions, or deletions.
* **Realm Starvation Detection (Layer 3):** Measures execution gaps and wakeup delays from inside the Realm alongside external heartbeats to spot vCPU freezes or throttling.

## Quick Start

```bash
pip install -r requirements.txt
python3 demo/quick_demo.py all