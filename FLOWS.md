# Arbiter - Protocol Flows

> Detailed sequence diagrams and step-by-step flows for all Arbiter operations

## Table of Contents

1. [Agent Onboarding](#1-agent-onboarding)
2. [Credential Issuance](#2-credential-issuance)
3. [Credential Presentation](#3-credential-presentation)
4. [Mutual Authentication](#4-mutual-authentication)
5. [Credential Revocation](#5-credential-revocation)
6. [Access Control](#6-access-control)
7. [Privacy-Preserving Aggregation](#7-privacy-preserving-aggregation)

---

## 1. Agent Onboarding

When a new AI agent joins the Arbiter ecosystem.

```mermaid
sequenceDiagram
    participant Agent
    participant KeyMgr as Key Manager
    participant Issuer
    participant Registry
    
    Note over Agent: Agent Bootstrapping
    
    Agent->>KeyMgr: Generate Authentication Key
    KeyMgr->>KeyMgr: generate_dilithium_keypair()
    KeyMgr-->>Agent: auth_keypair
    
    Agent->>KeyMgr: Generate Encryption Key
    KeyMgr->>KeyMgr: generate_kyber_keypair()
    KeyMgr-->>Agent: enc_keypair
    
    Agent->>Agent: Create DID from public key
    Note over Agent: did = DID.from_public_key(auth_key.public_key)
    
    Agent->>Agent: Build DID Document
    Agent->>Registry: Publish DID Document
    Registry-->>Agent: Publish Result
    
    Agent->>Issuer: Request Identity Credential
    Issuer-->>Agent: Credential Bundle
    
    Note over Agent: Agent ready for interactions
```

### Steps:

1. **Key Generation**
   ```python
   key_manager = KeyManager()
   auth_key = key_manager.generate_authentication_key()
   enc_key = key_manager.generate_encryption_key()
   assertion_key = key_manager.generate_assertion_key()
   ```

2. **DID Creation**
   ```python
   did = DID.from_public_key(auth_key.public_key.public_key_bytes)
   
   builder = DIDDocumentBuilder(did)
   builder.add_authentication_key(auth_key.public_key.public_key_bytes)
   builder.add_key_agreement_key(enc_key.public_key.public_key_bytes)
   builder.add_assertion_key(assertion_key.public_key.public_key_bytes)
   
   document = builder.build()
   ```

3. **Registry Publication**
   ```python
   registry = InMemoryRegistry()  # or blockchain registry
   result = registry.publish_did(document, signature)
   ```

4. **Credential Request**
   ```python
   request = CredentialRequest(
       subject_did=did.did_string,
       credential_type="AgentIdentityCredential",
       claims={"agentName": "ResearchBot", "capabilities": ["search"]}
   )
   bundle = issuer.issue_credential(request)
   ```

---

## 2. Credential Issuance

**Implements Algorithm 2: Credential Issuance**

```mermaid
sequenceDiagram
    participant Agent
    participant Issuer
    participant Accumulator
    participant BBS as BBS+ Signer
    
    Agent->>Issuer: CredentialRequest
    
    Note over Issuer: Validate Request
    Issuer->>Issuer: Generate credential ID
    Issuer->>Issuer: Generate handler ID
    
    Issuer->>Accumulator: Derive Element
    Accumulator-->>Issuer: prime_element
    
    Issuer->>Accumulator: Add(prime_element)
    Accumulator->>Accumulator: Update accumulator value
    Accumulator-->>Issuer: Witness
    
    Note over Issuer: Create Credential Structure
    Issuer->>Issuer: Extract messages for BBS+
    
    Issuer->>BBS: Sign(messages)
    BBS-->>Issuer: signature
    
    Issuer->>Issuer: Attach proof to credential
    
    Issuer-->>Agent: IssuedCredentialBundle
    Note over Agent: Bundle contains:<br/>- VerifiableCredential<br/>- Witness<br/>- Handler Element<br/>- Raw Signature
```

### Message Extraction for BBS+

```python
messages = [
    credential.id.encode(),                    # Index 0
    credential.issuer.encode(),                # Index 1
    credential.issuance_date.isoformat().encode(),  # Index 2
    credential.credential_subject.id.encode(), # Index 3
    # Claims sorted by key
    b"capability:search",                       # Index 4
    b"role:researcher",                         # Index 5
]
```

---

## 3. Credential Presentation

**Implements Algorithm 3: Credential Presentation**

```mermaid
sequenceDiagram
    participant Agent
    participant Verifier
    participant ProofGen as Proof Generator
    participant AccState as Accumulator State
    
    Verifier->>Agent: ProofRequest
    Note over Verifier: Challenge + Required Proofs
    
    Agent->>ProofGen: Generate Presentation
    
    ProofGen->>ProofGen: Create Validity Proof
    Note over ProofGen: BBS+ selective disclosure
    
    Agent->>AccState: Get current accumulator value
    AccState-->>Agent: accumulator_value
    
    ProofGen->>ProofGen: Create Non-Revocation Proof
    Note over ProofGen: ZK proof of witness validity
    
    ProofGen->>ProofGen: Create Capability Proof
    Note over ProofGen: Prove required capabilities
    
    ProofGen-->>Agent: VerifiablePresentation
    
    Agent->>Verifier: VerifiablePresentation
    
    Note over Verifier: Verification
    Verifier->>Verifier: Verify challenge binding
    Verifier->>Verifier: Verify domain binding
    Verifier->>Verifier: Verify validity proof
    Verifier->>Verifier: Verify non-revocation
    
    alt All proofs valid
        Verifier-->>Agent: TRUSTED
    else Any proof fails
        Verifier-->>Agent: UNTRUSTED
    end
```

### Proof Request Structure

```python
request = ProofRequest(
    challenge=generate_challenge(),
    domain="verifier.example.com",
    required_proofs=[
        ProofType.CREDENTIAL_VALIDITY,
        ProofType.NON_REVOCATION,
    ],
    required_attributes=["role"],  # Must disclose
    predicate_requirements={
        "required_capabilities": ["search"],
    },
)
```

### Selective Disclosure Example

Agent reveals only `role` attribute:

```
Original Credential Claims:
- agentName: "ResearchBot"     [HIDDEN]
- role: "researcher"           [DISCLOSED]
- capabilities: ["search"]     [PROVEN via ZK]
- level: 3                     [HIDDEN]

Verifier learns:
- role = "researcher"
- Agent has "search" capability (proven, not revealed)
- Credential is valid
- Credential is not revoked
```

---

## 4. Mutual Authentication

Two agents authenticating each other.

```mermaid
sequenceDiagram
    participant AgentA
    participant AgentB
    participant HubA as A's Verification Hub
    participant HubB as B's Verification Hub
    
    Note over AgentA, AgentB: Mutual Authentication Protocol
    
    AgentA->>AgentB: Challenge_A
    AgentB->>AgentA: Challenge_B
    
    par Agent A creates presentation
        AgentA->>AgentA: CreatePresentation(Challenge_B)
    and Agent B creates presentation
        AgentB->>AgentB: CreatePresentation(Challenge_A)
    end
    
    AgentA->>AgentB: Presentation_A
    AgentB->>AgentA: Presentation_B
    
    par Agent A verifies B
        AgentA->>HubA: Verify(Presentation_B, Challenge_A)
        HubA-->>AgentA: TRUSTED/UNTRUSTED
    and Agent B verifies A
        AgentB->>HubB: Verify(Presentation_A, Challenge_B)
        HubB-->>AgentB: TRUSTED/UNTRUSTED
    end
    
    alt Both TRUSTED
        Note over AgentA, AgentB: Secure channel established
    else Any UNTRUSTED
        Note over AgentA, AgentB: Authentication failed
    end
```

### Code Example

```python
# Agent A
challenge_a = generate_challenge()

# Agent B
challenge_b = generate_challenge()

# Exchange challenges, then create presentations
presentation_a = agent_a_generator.generate_presentation(
    request=ProofRequest(challenge=challenge_b, domain="agent-b"),
    issuer_public_key=issuer_pk,
    accumulator_value=acc_value,
)

presentation_b = agent_b_generator.generate_presentation(
    request=ProofRequest(challenge=challenge_a, domain="agent-a"),
    issuer_public_key=issuer_pk,
    accumulator_value=acc_value,
)

# Verify each other
result_b = hub_a.verify_presentation(presentation_b, ...)
result_a = hub_b.verify_presentation(presentation_a, ...)

if result_a.is_trusted and result_b.is_trusted:
    # Proceed with secure interaction
```

---

## 5. Credential Revocation

**Implements Algorithms 4 & 5: Revocation and Witness Update**

```mermaid
sequenceDiagram
    participant Authority
    participant RevMgr as Revocation Manager
    participant Accumulator
    participant Registry
    participant Holder
    participant WitMgr as Witness Manager
    
    Note over Authority: Revocation Decision
    
    Authority->>RevMgr: revoke_credential(handler_id)
    
    RevMgr->>Accumulator: Remove(element)
    Accumulator->>Accumulator: Recompute value
    Accumulator-->>RevMgr: new_value
    
    RevMgr->>RevMgr: Increment epoch
    RevMgr->>RevMgr: Create RevocationRegistryState
    
    RevMgr->>Registry: Publish State Update
    Registry-->>RevMgr: Publish Result
    
    Note over Registry: State published
    
    loop Holders update witnesses
        Holder->>Registry: Get updates since my epoch
        Registry-->>Holder: RevocationRegistryState list
        
        Holder->>WitMgr: update_all_witnesses(updates)
        
        alt My credential was revoked
            WitMgr-->>Holder: Error: credential revoked
        else My credential still valid
            WitMgr->>WitMgr: Update witness
            WitMgr-->>Holder: Updated witness
        end
    end
```

### Revocation Code

```python
# Authority revokes credential
revocation_manager = RevocationManager()
state = revocation_manager.revoke_credential(handler_id)

# Publish to registry
registry.publish_revocation_state(
    registry_id=state.registry_id,
    accumulator_value=state.accumulator_value.to_bytes(256, "big"),
    epoch=state.epoch,
    revoked_handlers=state.revoked_handlers,
    signature=sign(state),
)
```

### Holder Witness Update

```python
# Holder fetches updates
updates = registry.get_updates_since(my_witness.epoch)

# Check if revoked
if witness_manager.check_revocation(my_handler_id, updates):
    raise CredentialRevokedError("My credential was revoked!")

# Update witness
new_witness = witness_manager.update_all_witnesses(updates)[my_handler_id]
```

---

## 6. Access Control

**ABAC Policy Evaluation Flow**

```mermaid
sequenceDiagram
    participant Agent
    participant PEP
    participant PIP
    participant PDP
    participant PAP
    
    Agent->>PEP: Access Request
    Note over Agent: subject_did, resource_id, action
    
    PEP->>PIP: Get Attributes
    PIP->>PIP: Extract from presentation
    PIP->>PIP: Get resource metadata
    PIP->>PIP: Get environment (time, etc.)
    PIP-->>PEP: AttributeContext
    
    PEP->>PEP: Build EvaluationContext
    
    PEP->>PAP: Get applicable policies
    PAP-->>PEP: Policy list
    
    PEP->>PDP: Evaluate(request, policies, context)
    
    loop For each policy
        PDP->>PDP: Check target match
        loop For each rule
            PDP->>PDP: Evaluate conditions
        end
        PDP->>PDP: Combine rule effects
    end
    
    PDP->>PDP: Combine policy effects
    PDP-->>PEP: AccessDecision
    
    alt Effect == PERMIT
        PEP->>PEP: Execute obligations
        PEP-->>Agent: Access Granted
    else Effect == DENY
        PEP-->>Agent: Access Denied
    end
```

### Policy Evaluation Example

```python
# Subject has: role="researcher", capabilities=["search", "analyze"]
# Wants to access: resource_id="data/research", action="read"

# Policy
policy = Policy(
    policy_id="research-access",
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
        PolicyRule(
            rule_id="no-delete",
            effect=Effect.DENY,
            conditions=[
                Condition(
                    attribute_category="action",
                    attribute_id="id",
                    operator=ConditionOperator.EQUALS,
                    value="delete",
                ),
            ],
        ),
    ],
)

# Evaluation:
# 1. Check target: resource.type matches? Yes
# 2. Rule "researcher-permit": 
#    - subject.role == "researcher"? Yes
#    - Effect: PERMIT
# 3. Rule "no-delete":
#    - action.id == "delete"? No (it's "read")
#    - Not applicable
# 4. Combine: PERMIT (first applicable)
```

---

## 7. Privacy-Preserving Aggregation

Using Paillier encryption for secure computation.

```mermaid
sequenceDiagram
    participant Agent1
    participant Agent2
    participant Agent3
    participant Aggregator
    
    Note over Aggregator: Distribute public key
    Aggregator->>Agent1: public_key
    Aggregator->>Agent2: public_key
    Aggregator->>Agent3: public_key
    
    Note over Agent1, Agent3: Each agent encrypts their value
    
    Agent1->>Agent1: enc_1 = encrypt(pk, score_1)
    Agent2->>Agent2: enc_2 = encrypt(pk, score_2)
    Agent3->>Agent3: enc_3 = encrypt(pk, score_3)
    
    Agent1->>Aggregator: enc_1
    Agent2->>Aggregator: enc_2
    Agent3->>Aggregator: enc_3
    
    Note over Aggregator: Homomorphic aggregation
    Aggregator->>Aggregator: enc_sum = enc_1 + enc_2 + enc_3
    Note over Aggregator: E(score_1 + score_2 + score_3)
    
    Aggregator->>Aggregator: total = decrypt(sk, enc_sum)
    Aggregator->>Aggregator: average = total / 3
    
    Note over Aggregator: Individual scores never revealed
```

### Code Example

```python
from arbiter.integrity.homomorphic import (
    generate_keypair,
    encrypt,
    decrypt,
    encrypted_sum,
)

# Aggregator setup
keypair = generate_keypair(key_size=2048)

# Distribute public key to agents
# Each agent encrypts their private score
scores = [
    encrypt(keypair.public_key, 85),  # Agent 1: 85
    encrypt(keypair.public_key, 92),  # Agent 2: 92
    encrypt(keypair.public_key, 78),  # Agent 3: 78
]

# Aggregate (without seeing individual scores!)
enc_total = encrypted_sum(scores)

# Only aggregator can decrypt
total = decrypt(keypair.private_key, enc_total)
average = total / len(scores)  # 85

# Individual scores were never revealed
```

---

## Error Handling Flows

### Revoked Credential Detection

```mermaid
sequenceDiagram
    participant Agent
    participant Verifier
    participant Accumulator
    
    Agent->>Verifier: Presentation (with old witness)
    Verifier->>Accumulator: Get current value
    Accumulator-->>Verifier: current_value
    
    Verifier->>Verifier: Verify non-revocation proof
    Note over Verifier: witness^element ≠ current_value
    
    Verifier-->>Agent: UNTRUSTED (credential revoked)
```

### Policy Violation

```mermaid
sequenceDiagram
    participant Agent
    participant PEP
    participant AuditLog
    
    Agent->>PEP: Access Request
    PEP->>PEP: Evaluate policies
    PEP->>PEP: No matching PERMIT rule
    
    PEP->>AuditLog: Log denial
    Note over AuditLog: timestamp, subject, resource, action, reason
    
    PEP-->>Agent: AccessDeniedError
```

---

## Summary

| Flow | Key Steps | Security Properties |
|------|-----------|---------------------|
| Onboarding | Key gen → DID → Document → Credential | Self-sovereign identity |
| Issuance | Request → Handler → Accumulator → BBS+ sign | Non-forgeable credentials |
| Presentation | Challenge → ZK proofs → Verification | Zero-knowledge, non-linkable |
| Mutual Auth | Exchange challenges → Verify each | No trusted third party |
| Revocation | Remove from accumulator → Publish state | Instant, tamper-evident |
| Access Control | Request → Attributes → Policy eval → Decision | Deterministic, auditable |
| Aggregation | Encrypt → Aggregate → Decrypt sum | Individual values hidden |
