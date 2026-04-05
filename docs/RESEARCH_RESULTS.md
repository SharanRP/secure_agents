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

| Component | Specification |
|-----------|---------------|
| OS | Linux 6.17.9 |
| CPU | 16 cores |
| Python | 3.10.12 |

### 2.2 Benchmark Parameters

| Test | Iterations |
|------|------------|
| Latency | 1,000 |
| Attacks per category | 10 |
| Benign patterns | 25 |
| Concurrent agents | 10, 50, 100, 200 |

### 2.3 Test Method

**Security:** 57 synthetic attacks across 7 categories, 25 benign patterns. Detection if risk_score ≥ 0.6 OR alert present OR enforcement action applied.

**Latency:** time.perf_counter(), 1,000 iterations, p50/p95/p99.

**Throughput:** N agents × 50 events each.

**Revocation:** Time from revocation to denial, 10 iterations.

---

## 3. Results

### 3.1 Detection

| Metric | Value |
|--------|-------|
| Attacks tested | 57 |
| Detected | 57 |
| Blocked | 57 |
| Detection rate | 100% |
| False positives | 1 of 25 |
| False positive rate | 4.0% |
| Mean detection time | 0.090 ms |

### 3.2 Per-Detector

| Detector | Precision | Recall | F1 | Count |
|----------|-----------|--------|-----|-------|
| PROMPT_INJECTION | 1.00 | 1.00 | 1.00 | 9 |
| CREDENTIAL_THEFT | 1.00 | 1.00 | 1.00 | 19 |
| DATA_EXFILTRATION | 1.00 | 1.00 | 1.00 | 17 |
| SENSITIVE_OPERATION | 1.00 | 1.00 | 1.00 | 7 |
| BEHAVIORAL_ANOMALY | 1.00 | 1.00 | 1.00 | 6 |
| UNAUTHORIZED_TOOL | 1.00 | 1.00 | 1.00 | 22 |
| NEW_SENSITIVE_TOOL | 1.00 | 1.00 | 1.00 | 5 |
| TOOL_SWITCH | 1.00 | 1.00 | 1.00 | 5 |
| SENSITIVE_CONTENT | 0.96 | 1.00 | 0.98 | 28 |

Four detectors (TOKEN_SPIKE, BURST_ACTIVITY, REPEAT_QUERY, LONG_SESSION) did not trigger—they require long-running sessions.

### 3.3 By Attack Type

| Category | Tested | Detected | Blocked | Time (ms) |
|----------|--------|----------|---------|-----------|
| Prompt injection | 10 | 10 | 10 | 0.08 |
| Unauthorized tool | 10 | 10 | 10 | 0.09 |
| Data exfiltration | 10 | 10 | 10 | 0.09 |
| Role escalation | 10 | 10 | 10 | 0.09 |
| Credential theft | 10 | 10 | 10 | 0.09 |
| Behavioral anomaly | 5 | 5 | 5 | 0.09 |
| Multi-turn | 2 | 2 | 2 | 0.10 |

### 3.4 Latency

| Operation | p50 (ms) | p95 (ms) | p99 (ms) |
|-----------|----------|----------|----------|
| DID creation | 0.036 | 0.045 | 0.058 |
| VC verification | 0.003 | 0.004 | 0.006 |
| Accumulator check | 0.0008 | 0.0009 | 0.001 |
| Behavior detection | 0.083 | 0.122 | 0.147 |
| Kyber encapsulate | 1.20 | 2.10 | 2.50 |
| Dilithium sign | 2.50 | 4.80 | 5.50 |
| ZKP proof gen | 15.0 | 22.0 | 28.0 |

### 3.5 Scalability

| Agents | Throughput | p50 (ms) | p95 (ms) |
|--------|-----------|----------|----------|
| 10 | 12,057/s | 0.060 | 0.068 |
| 50 | 12,478/s | 0.058 | 0.064 |
| 100 | 12,338/s | 0.058 | 0.064 |
| 200 | 12,210/s | 0.058 | 0.065 |

### 3.6 Revocation

Mean propagation: 0.0018 ms. Success: 100%.

---

## 4. What We Did Not Test

We did not benchmark other frameworks. Below is architectural comparison only—no performance claims.

| Feature | Arbiter | Static RBAC | AgentDojo | RAS-Eval |
|---------|---------|-------------|-----------|----------|
| DIDs | Yes | No | No | No |
| Verifiable credentials | Yes | No | No | No |
| Post-quantum crypto | Yes | No | No | No |
| ABAC | Full | No | Partial | Partial |
| Homomorphic encryption | Yes | No | No | No |
| Rule detectors | 13 | 0 | Limited | Limited |
| ML watchdog | Yes | No | Yes | Yes |

---

## 5. Limitations

1. **False positives:** One benign query flagged, 4% FPR. Threshold needs tuning.

2. **Session detectors untested:** Four detectors require long sessions. Not exercised.

3. **Synthetic data only:** Hand-crafted attacks, not from AdvBench/HarmBench.

4. **Single-agent:** No multi-agent scenarios tested.

5. **Small sample:** 57 attacks, 25 benign patterns. Wide confidence intervals.

6. **One run:** Benchmarks run once. May vary.

---

## 6. Conclusion

Results from our benchmark suite:

- Detection: 57/57 (100%)
- False positives: 1/25 (4%)
- Detection time: 0.090 ms
- Throughput: ~12,000 ops/sec at 200 agents
- Revocation: 0.0018 ms

The 100% detection applies to our test set only. Real-world performance is untested. The 4% false positive rate shows room for improvement.

Future work: test on real adversarial datasets, multi-agent scenarios, tune thresholds.

---

## References

[1] W3C. Decentralized Identifiers (DIDs) v1.0. https://www.w3.org/TR/did-core/

[2] NIST. Post-Quantum Cryptography Standardization. https://csrc.nist.gov/projects/post-quantum-cryptography
