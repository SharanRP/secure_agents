# Arbiter - Cryptographic Specifications

> Technical specification of all cryptographic primitives used in Arbiter

## Overview

Arbiter uses a layered cryptographic architecture designed for:
- **Post-quantum security**: Resistant to quantum computer attacks
- **Privacy preservation**: Zero-knowledge proofs for minimal disclosure
- **Efficient revocation**: Constant-time revocation checking

---

## 1. Post-Quantum Cryptography (PQC)

### 1.1 ML-DSA (Dilithium) - Digital Signatures

**Standard**: NIST FIPS 204

**Purpose**: Agent authentication and credential signing

**Security Levels**:
| Level | NIST Category | Public Key | Signature |
|-------|---------------|------------|-----------|
| 2 | 1 (128-bit) | 1,312 bytes | 2,420 bytes |
| 3 | 3 (192-bit) | 1,952 bytes | 3,293 bytes |
| 5 | 5 (256-bit) | 2,592 bytes | 4,595 bytes |

**Default**: Level 3 (NIST Category 3)

**Operations**:
```python
# Key Generation
keypair = generate_dilithium_keypair(security_level=3)

# Signing
signature = dilithium_sign(keypair.private_key, message)

# Verification
is_valid = dilithium_verify(keypair.public_key, message, signature)
```

**Security Basis**: Module Learning with Errors (M-LWE) problem

### 1.2 ML-KEM (Kyber) - Key Encapsulation

**Standard**: NIST FIPS 203

**Purpose**: Secure key exchange for encrypted communication

**Security Levels**:
| Level | NIST Category | Public Key | Ciphertext | Shared Secret |
|-------|---------------|------------|------------|---------------|
| 512 | 1 | 800 bytes | 768 bytes | 32 bytes |
| 768 | 3 | 1,184 bytes | 1,088 bytes | 32 bytes |
| 1024 | 5 | 1,568 bytes | 1,568 bytes | 32 bytes |

**Default**: Kyber768 (NIST Category 3)

**Operations**:
```python
# Key Generation
keypair = generate_kyber_keypair(security_level=3)

# Encapsulation (sender)
result = kyber_encapsulate(keypair.public_key)
# result.ciphertext -> send to recipient
# result.shared_secret -> use for symmetric encryption

# Decapsulation (recipient)
shared_secret = kyber_decapsulate(keypair.private_key, ciphertext)
```

**Security Basis**: Module Learning with Errors (M-LWE) problem

### 1.3 Hybrid Mode

For transitional security, Arbiter supports hybrid signatures combining:
- Dilithium (PQC) + Ed25519 (classical)

Both signatures must verify for acceptance.

---

## 2. BBS+ Signatures

### 2.1 Overview

BBS+ signatures enable:
- Signing multiple messages with a single signature
- Selective disclosure of individual messages
- Zero-knowledge proofs of signature possession

**Reference**: [BBS Signature Scheme](https://identity.foundation/bbs-signature/)

### 2.2 Key Structure

```
Public Key:
  - w: Group element (commitment to private key)
  - generators: [h_1, h_2, ..., h_n] for n messages

Private Key:
  - x: Scalar (secret key)
```

### 2.3 Signature Algorithm

**Sign(sk, messages)**:
1. Compute `e, s` as random scalars
2. Compute `B = g_1 · h_0^s · ∏(h_i^{m_i})`
3. Compute `A = B^{1/(x+e)}`
4. Return `σ = (A, e, s)`

**Verify(pk, messages, σ)**:
1. Reconstruct `B` from messages
2. Check `e(A, w · g_2^e) = e(B, g_2)`

### 2.4 Selective Disclosure

**CreateProof(pk, σ, messages, disclosed_indices, nonce)**:
1. Commit to hidden messages
2. Create Schnorr-style proof of knowledge
3. Include disclosed messages in clear

**VerifyProof(pk, proof, total_message_count)**:
1. Reconstruct commitments
2. Verify Schnorr proof
3. Check pairing equation

### 2.5 Usage in Arbiter

```python
# Credential signing
keypair = generate_bbs_keypair(max_messages=10)
messages = [
    b"id:urn:aegis:cred:123",
    b"issuer:did:arbiter:issuer",
    b"role:researcher",
    b"capability:search",
]
signature = bbs_sign(keypair.private_key, messages)

# Selective disclosure (reveal only role)
proof = bbs_create_proof(
    keypair.public_key,
    signature,
    messages,
    disclosed_indices=[2],  # Only reveal role
    nonce=challenge,
)
```

---

## 3. Cryptographic Accumulators

### 3.1 RSA Accumulator

**Purpose**: Efficient membership/non-membership proofs for revocation

**Setup**:
- RSA modulus `n = p·q` (factorization unknown to all)
- Generator `g` (quadratic residue mod n)
- Initial accumulator value `A_0 = g`

### 3.2 Operations

**Add(element)**:
```
A_new = A_old^element mod n
witness = A_old
```

**Verify Membership(element, witness)**:
```
witness^element mod n == A_current
```

**Remove(element)** (requires trapdoor or recomputation):
```
A_new = A_old^{element^{-1} mod λ(n)} mod n
```

### 3.3 Witness Updates

When elements are added:
```
witness_new = witness_old^{added_element} mod n
```

When elements are removed (holder's element was NOT removed):
```
# Requires Bezout coefficients
witness_new = witness_old^a · A_new^b mod n
where a·element + b·removed_element = 1
```

### 3.4 Element Derivation

Elements must be prime for security:
```python
def derive_element(handler_id: str) -> int:
    # Hash to candidate
    candidate = int.from_bytes(sha256(handler_id), 'big')
    candidate |= 1  # Ensure odd
    
    # Find next prime
    while not is_prime(candidate):
        candidate += 2
    
    return candidate
```

---

## 4. Commitment Schemes

### 4.1 Hash Commitment

**Properties**: Computationally hiding and binding

```
Commit(value, r):
    C = SHA-256(r || value)
    return (C, r)

Open(C, r, value):
    return C == SHA-256(r || value)
```

### 4.2 Pedersen Commitment

**Properties**: Information-theoretically hiding, computationally binding, additively homomorphic

**Setup**:
- Prime `p` (or elliptic curve group)
- Generators `g, h` where `log_g(h)` is unknown

**Operations**:
```
Commit(value, r):
    C = g^value · h^r mod p
    return (C, r)

Open(C, r, value):
    return C == g^value · h^r mod p

Add(C_1, C_2):
    # If C_1 = Commit(v_1, r_1) and C_2 = Commit(v_2, r_2)
    # Then C_1 · C_2 = Commit(v_1 + v_2, r_1 + r_2)
    return C_1 · C_2 mod p
```

### 4.3 Vector Commitment (Merkle Tree)

**Purpose**: Commit to multiple values, open individual positions

```
Commit(values):
    leaves = [H(0 || v) for v in values]
    root = build_merkle_tree(leaves)
    return root

Open(index, value):
    path = get_merkle_path(index)
    return (value, path)

Verify(root, index, value, path):
    computed = H(0 || value)
    for sibling in path:
        if index % 2 == 0:
            computed = H(1 || computed || sibling)
        else:
            computed = H(1 || sibling || computed)
        index //= 2
    return computed == root
```

---

## 5. Paillier Homomorphic Encryption

### 5.1 Overview

Paillier encryption provides **additive homomorphism**:
- `E(a) · E(b) = E(a + b)`
- `E(a)^k = E(k·a)`

**Security**: Semantic security under Decisional Composite Residuosity Assumption (DCRA)

### 5.2 Key Generation

```
1. Generate primes p, q (each key_size/2 bits)
2. n = p · q
3. λ = lcm(p-1, q-1)
4. g = n + 1 (simplified generator)
5. μ = L(g^λ mod n²)^{-1} mod n
   where L(x) = (x-1)/n

Public key: (n, g)
Private key: (λ, μ)
```

### 5.3 Encryption

```
Encrypt(pk, m):
    r ← random in [1, n)
    c = g^m · r^n mod n²
    
With g = n + 1:
    g^m = (1 + n)^m = 1 + n·m mod n²
    c = (1 + n·m) · r^n mod n²
```

### 5.4 Decryption

```
Decrypt(sk, c):
    m = L(c^λ mod n²) · μ mod n
    where L(x) = (x-1)/n
```

### 5.5 Homomorphic Operations

```python
# Addition
enc_sum = enc_a + enc_b  # E(a+b)

# Scalar multiplication
enc_scaled = enc_a * k   # E(k·a)

# Subtraction
enc_diff = enc_a + (enc_b * -1)  # E(a-b)
```

### 5.6 Use Cases

1. **Privacy-preserving trust aggregation**:
   ```python
   # Each agent encrypts their score
   enc_scores = [encrypt(pk, my_score) for agent in agents]
   
   # Aggregate without seeing individual scores
   enc_total = encrypted_sum(enc_scores)
   
   # Only authority decrypts
   total = decrypt(sk, enc_total)
   average = total / len(agents)
   ```

2. **Secure voting/consensus**

---

## 6. Security Parameters

### 6.1 Recommended Defaults

| Component | Parameter | Value | Security |
|-----------|-----------|-------|----------|
| Dilithium | Level | 3 | 192-bit PQ |
| Kyber | Level | 768 | 192-bit PQ |
| RSA Accumulator | Modulus | 2048-bit | 112-bit classical |
| Pedersen | Prime | 256-bit | 128-bit |
| Paillier | Key size | 2048-bit | 112-bit |
| Nonces | Length | 256-bit | 128-bit collision |

### 6.2 Hash Functions

| Function | Output | Use Case |
|----------|--------|----------|
| SHA-256 | 256-bit | General hashing, commitments |
| SHA3-256 | 256-bit | Domain separation |
| SHAKE-256 | Variable | Key derivation |

---

## 7. Implementation Notes

### 7.1 Current Status

This implementation uses **placeholder cryptography** for simulation:
- Real cryptographic libraries should be used in production
- Placeholders demonstrate correct interfaces and data flow

### 7.2 Recommended Libraries

| Component | Library | Status |
|-----------|---------|--------|
| Dilithium | pqcrypto, liboqs | NIST standardized |
| Kyber | pqcrypto, liboqs | NIST standardized |
| BBS+ | bbs-signatures, mattrglobal | Standards track |
| Paillier | python-paillier, phe | Stable |
| SHA-256 | hashlib, PyCryptodome | Built-in |

### 7.3 Security Considerations

1. **Key Storage**: Private keys should never be exposed; use HSM or secure enclave
2. **Randomness**: Use cryptographically secure random number generators
3. **Timing Attacks**: Use constant-time comparison for secrets
4. **Side Channels**: Be aware of cache timing, power analysis

---

## References

1. NIST FIPS 203 - ML-KEM (Kyber)
2. NIST FIPS 204 - ML-DSA (Dilithium)
3. Boneh, D., et al. - "Short Signatures from the Weil Pairing" (BBS)
4. Camenisch, J., Lysyanskaya, A. - "Dynamic Accumulators"
5. Paillier, P. - "Public-Key Cryptosystems Based on Composite Degree Residuosity Classes"
6. Pedersen, T. - "Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing"
