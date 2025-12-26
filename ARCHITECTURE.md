# Arbiter - Architecture

> Production-Grade Identity + Integrity for Autonomous AI Agents

## Overview

Arbiter provides a complete security layer for autonomous AI agents, addressing the fundamental challenge: **How can AI agents securely identify themselves and control access to resources in a decentralized, privacy-preserving manner?**

```mermaid
graph TB
    subgraph "Identity Layer"
        DID[Decentralized Identifiers]
        VC[Verifiable Credentials]
        ZKP[Zero-Knowledge Proofs]
        REV[Revocation System]
    end
    
    subgraph "Integrity Layer"
        ABAC[Attribute-Based Access Control]
        HE[Homomorphic Encryption]
    end
    
    subgraph "Crypto Layer"
        PQC[Post-Quantum Crypto]
        BBS[BBS+ Signatures]
        ACC[Accumulators]
        COM[Commitments]
    end
    
    DID --> VC
    VC --> ZKP
    ZKP --> REV
    ZKP --> ABAC
    ABAC --> HE
    
    BBS --> VC
    ACC --> REV
    PQC --> DID
```

## Design Principles

### 1. Zero-Knowledge by Default
Agents prove claims without revealing underlying credentials. Verifiers learn only what proofs reveal—nothing more.

### 2. Post-Quantum Security
All signatures use Dilithium (ML-DSA) and key encapsulation uses Kyber (ML-KEM), ensuring security against quantum adversaries.

### 3. Instant Revocation
Cryptographic accumulators enable O(1) revocation checking without credential reissuance.

### 4. Deterministic Authorization
ABAC policies produce identical decisions given identical inputs—no hidden state or race conditions.

### 5. Minimal Trust
The protocol minimizes trust assumptions:
- No central identity authority required
- No trusted third parties for verification
- Proofs are self-verifying

---

## Identity Layer

### Decentralized Identifiers (DIDs)

DIDs provide self-sovereign identity for AI agents.

```
did:arbiter:<method-specific-id>
```

**Key Properties:**
- Deterministically derived from agent's primary public key
- Same key always produces same DID
- No central registry required for basic resolution

**DID Document Structure:**
```json
{
  "@context": ["https://www.w3.org/ns/did/v1"],
  "id": "did:arbiter:2N4Q...",
  "verificationMethod": [
    {
      "id": "did:arbiter:2N4Q...#key-1",
      "type": "Dilithium3VerificationKey2024",
      "controller": "did:arbiter:2N4Q...",
      "publicKeyMultibase": "z..."
    }
  ],
  "authentication": ["did:arbiter:2N4Q...#key-1"],
  "assertionMethod": ["did:arbiter:2N4Q...#assertion-key"]
}
```

### Verifiable Credentials

Credentials assert claims about an agent, signed by an issuer.

**Credential Flow:**
```mermaid
sequenceDiagram
    participant Issuer
    participant Agent
    participant Verifier
    
    Agent->>Issuer: Request Credential
    Issuer->>Issuer: Generate Handler
    Issuer->>Issuer: Add to Accumulator
    Issuer->>Issuer: Sign with BBS+
    Issuer->>Agent: Credential + Witness
    
    Note over Agent: Agent stores credential
    
    Agent->>Verifier: Present ZK Proof
    Verifier->>Verifier: Verify Proof
    Verifier->>Verifier: Check Non-Revocation
    Verifier->>Agent: TRUSTED / UNTRUSTED
```

**BBS+ Signatures** enable selective disclosure—an agent can prove specific attributes without revealing the entire credential.

### Zero-Knowledge Proofs

Proofs demonstrate:
- **Credential Validity**: Agent has a valid credential from a trusted issuer
- **Non-Revocation**: Credential has not been revoked
- **Capability Possession**: Agent has specific capabilities
- **Selective Disclosure**: Reveal only required attributes

### Revocation System

The revocation system implements 5 algorithms:

| Algorithm | Function | Complexity |
|-----------|----------|------------|
| 1. System Init | Setup accumulator | O(1) |
| 2. Issue | Add handler to accumulator | O(1) |
| 3. Present | Create non-revocation proof | O(1) |
| 4. Revoke | Remove handler from accumulator | O(1) |
| 5. Update | Holder updates witness locally | O(k) updates |

---

## Integrity Layer

### Attribute-Based Access Control (ABAC)

ABAC provides fine-grained authorization based on attributes.

**Architecture:**
```mermaid
graph LR
    REQ[Access Request] --> PEP[Policy Enforcement Point]
    PEP --> PIP[Policy Information Point]
    PIP --> PEP
    PEP --> PDP[Policy Decision Point]
    PDP --> PAP[Policy Administration Point]
    PAP --> PDP
    PDP --> PEP
    PEP --> DEC[PERMIT / DENY]
```

**Components:**
- **PEP**: Intercepts requests, enforces decisions
- **PDP**: Evaluates policies, returns decisions
- **PIP**: Retrieves attributes from credentials/environment
- **PAP**: Manages policy lifecycle

**Policy Example:**
```python
Policy(
    policy_id="research-access",
    version="1.0",
    target={"resource.type": "research-data"},
    rules=[
        PolicyRule(
            rule_id="researcher-permit",
            effect=Effect.PERMIT,
            conditions=[
                Condition(
                    attribute_category="subject",
                    attribute_id="role",
                    operator=ConditionOperator.EQUALS,
                    value="researcher",
                ),
            ],
        ),
    ],
)
```

### Homomorphic Encryption

Paillier encryption enables privacy-preserving computation:

```python
# Aggregate trust scores without revealing individual values
enc_scores = [encrypt(pk, score) for score in individual_scores]
enc_total = encrypted_sum(enc_scores)
total = decrypt(sk, enc_total)  # Only aggregator can decrypt
```

**Supported Operations:**
- Encrypted addition: `E(a) + E(b) = E(a + b)`
- Scalar multiplication: `E(a) * k = E(a * k)`

---

## Crypto Layer

### Post-Quantum Cryptography

| Algorithm | Purpose | Standard |
|-----------|---------|----------|
| Dilithium (ML-DSA) | Digital Signatures | NIST FIPS 204 |
| Kyber (ML-KEM) | Key Encapsulation | NIST FIPS 203 |

### BBS+ Signatures

BBS+ provides:
- Multi-message signing
- Selective disclosure proofs
- Zero-knowledge presentation

### Cryptographic Accumulators

RSA-based accumulators with:
- O(1) accumulator value size
- O(1) membership witness size
- Efficient batch updates

### Commitment Schemes

| Scheme | Properties | Use Case |
|--------|------------|----------|
| Hash | Computationally hiding/binding | Simple commitments |
| Pedersen | Information-theoretically hiding, homomorphic | ZK proofs |
| Vector | Merkle-tree based | Multiple values |

---

## Security Model

### Threat Model

**Adversaries:**
1. **Mallory** (Spoofing): Cannot forge credentials without issuer's private key
2. **Eve** (Eavesdropping): Learns nothing from ZK proofs
3. **Sybil** (Multiple Identities): DIDs are bound to unique key material

**Assumptions:**
- Issuer private keys are secure
- RSA accumulator modulus factorization is unknown
- Discrete log in accumulator group is hard

### Security Properties

| Property | Guarantee |
|----------|-----------|
| Authentication | PQC signatures (128-bit post-quantum) |
| Confidentiality | Kyber key encapsulation |
| Privacy | ZK proofs reveal only disclosed attributes |
| Non-repudiation | Signatures are non-forgeable |
| Revocation | Instant, tamper-evident |

---

## File Structure

```
arbiter/
├── __init__.py           # High-level API
├── common/
│   ├── models.py         # Core data structures
│   ├── errors.py         # Exception hierarchy
│   └── utils.py          # Utilities
├── crypto/
│   ├── pqc.py           # Dilithium + Kyber
│   ├── bbs_plus.py      # BBS+ signatures
│   ├── accumulators.py  # RSA accumulators
│   └── commitments.py   # Commitment schemes
├── identity/
│   ├── did.py           # DID creation/resolution
│   ├── key_management.py # Key lifecycle
│   ├── vc_issuer.py     # Credential issuance
│   ├── zkp_proofs.py    # ZK proof generation
│   ├── verification_hub.py # Trust verification
│   ├── revocation.py    # 5-algorithm revocation
│   └── registry_interface.py # Ledger abstraction
└── integrity/
    ├── policy_models.py # ABAC models
    ├── abac/
    │   ├── pep.py       # Enforcement
    │   ├── pdp.py       # Decision
    │   ├── pip.py       # Information
    │   └── pap.py       # Administration
    └── homomorphic/
        └── paillier.py  # Paillier encryption
```

---

## Quick Start

```python
from arbiter import Identity, Integrity

# Create agent identity
key_manager = Identity.create_key_manager()
auth_key = key_manager.generate_authentication_key()

# Create issuer
issuer = Identity.create_issuer("did:arbiter:issuer")

# Issue credential
bundle = issuer.issue_agent_identity_credential(
    subject_did="did:arbiter:agent",
    agent_name="ResearchBot",
    agent_type="researcher",
    capabilities=["search", "analyze"],
)

# Setup access control
pep = Integrity.create_enforcement_point()
result = pep.enforce(
    subject_did="did:arbiter:agent",
    resource_id="data/research",
    action="read",
)

if result.permitted:
    print("Access granted!")
```

---

## References

- [W3C DID Core](https://www.w3.org/TR/did-core/)
- [W3C Verifiable Credentials](https://www.w3.org/TR/vc-data-model/)
- [BBS+ Signatures](https://identity.foundation/bbs-signature/)
- [NIST ABAC Guide (SP 800-162)](https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-162.pdf)
- [NIST PQC Standards (FIPS 203, 204)](https://csrc.nist.gov/pubs/fips/203/final)
