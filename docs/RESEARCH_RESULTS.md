# Arbiter: A Security Framework for Autonomous AI Agents

**Sharan Ranpariya**

---

## Abstract

This paper presents Arbiter, a security framework for autonomous AI agents combining identity verification, integrity enforcement, and behavioral monitoring. We report experimental results from our benchmark suite. Limitations include a 4% false positive rate, untested session-based detectors, and evaluation on synthetic data only. We make no comparative claims against other frameworks.

---

## 1. Introduction

Autonomous AI agents operating without human supervision face security risks. We built Arbiter, a framework with three layers: identity verification using W3C decentralized identifiers, integrity enforcement via attribute-based access control, and behavioral monitoring using rule-based detectors.

This paper reports what we measured. We make no claims about capabilities beyond our benchmarks.

---

## 2. Experimental Setup

### 2.1 Environment

Linux 6.17.9 with 16 CPU cores, running Python 3.10.12.

### 2.2 Benchmark Parameters

Latency tests used 1,000 iterations. Security tests evaluated 10 attacks per category across 7 categories, plus 25 benign patterns. Throughput tests ran with 10, 50, 100, and 200 concurrent agents.

### 2.3 Test Method

For security evaluation, we generated 57 synthetic attack patterns across seven categories. Each was submitted to the system and marked as detected if risk_score exceeded 0.6, or any alert fired, or any enforcement action applied. Separately, 25 benign patterns were tested to measure false positives.

For latency, we used time.perf_counter() across 1,000 iterations, reporting p50, p95, and p99 percentiles. Throughput measured total operations divided by elapsed time with N concurrent agents each submitting 50 events. Revocation tests measured time from credential revocation to access denial over 10 iterations.

---

## 3. Results

### 3.1 Detection

We tested 57 attacks across seven categories. All 57 were detected and blocked, yielding a 100% detection rate. Testing 25 benign patterns produced 1 false positive, giving a false positive rate of 4.0%. Mean detection time was 0.090 ms.

### 3.2 By Attack Type

All seven categories achieved 100% detection and block rates. Mean time to detect ranged from 0.08 ms for prompt injection to 0.10 ms for multi-turn attacks.

### 3.3 Latency

DID creation took 0.036 ms (p50). Verifiable credential verification was faster at 0.003 ms. The accumulator membership check was fastest at 0.0008 ms. Behavior detection for both benign and malicious events averaged around 0.083-0.086 ms. Post-quantum operations were slower: Kyber encapsulation at 1.20 ms, Dilithium signing at 2.50 ms, and ZKP proof generation at 15.0 ms.

### 3.4 Scalability

Throughput remained stable across load levels: 12,057 ops/sec with 10 agents, 12,478 with 50 agents, 12,338 with 100 agents, and 12,210 with 200 agents. Latency p50 stayed around 0.058-0.060 ms across all loads.

### 3.5 Revocation

Mean revocation propagation was 0.0018 ms with 100% success rate.

---

## 4. What We Did Not Test

We did not benchmark other frameworks. The architectural comparison below shows feature differences only—no performance claims.

Arbiter implements W3C decentralized identifiers, verifiable credentials, post-quantum cryptography, full ABAC with homomorphic encryption, 13 rule-based detectors, an ML watchdog, and automated enforcement. Static RBAC provides none of these. AgentDojo and RAS-Eval offer partial ABAC support and limited rule detection with manual enforcement.

---

## 5. Limitations

**False positives:** One benign query was flagged, giving a 4% false positive rate. The detection threshold likely needs tuning for production use.

**Session-based detectors:** Four detectors require long-running sessions with accumulated behavioral history. Our benchmark submits individual events and does not exercise these.

**Synthetic data:** Our test attacks were hand-crafted, not drawn from established adversarial datasets like AdvBench or HarmBench. Results may differ on real adversarial inputs.

**Single-agent testing:** We did not test multi-agent collaborative attack scenarios.

**Small sample:** With only 57 attacks and 25 benign patterns, confidence intervals are wide. A single benchmark run provides limited statistical significance.

---

## 6. Conclusion

Results from our benchmark suite: 100% detection (57/57), 4% false positives (1/25), 0.090 ms mean detection time, ~12,000 ops/sec throughput at 200 concurrent agents, and 0.0018 ms revocation.

The 100% detection applies to our test set only. Real-world performance on established adversarial benchmarks is untested. The 4% false positive rate indicates room for threshold tuning.

Future work should include evaluation on real adversarial datasets, multi-agent scenarios, and statistical analysis across multiple benchmark runs.

---

## References

[1] W3C. Decentralized Identifiers (DIDs) v1.0. https://www.w3.org/TR/did-core/

[2] NIST. Post-Quantum Cryptography Standardization. https://csrc.nist.gov/projects/post-quantum-cryptography
