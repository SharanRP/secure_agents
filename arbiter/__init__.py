"""
Arbiter - Production-Grade Identity + Integrity for AI Agents

Arbiter provides a complete security layer for autonomous AI agents:

Identity Layer:
- Decentralized Identifiers (DIDs) for agent identity
- Verifiable Credentials with BBS+ for selective disclosure
- Zero-Knowledge Proofs for privacy-preserving verification
- Post-Quantum Cryptography for future-proof security
- Instant revocation via cryptographic accumulators

Integrity Layer:
- Attribute-Based Access Control (ABAC) for fine-grained authorization
- Paillier homomorphic encryption for privacy-preserving computation
- Deterministic policy evaluation

Quick Start:
    from arbiter import Identity, Integrity
    
    # Create agent identity
    identity = Identity.create_agent("my-agent")
    
    # Issue credential
    credential = identity.issue_credential(
        subject_did=identity.did,
        claims={"role": "researcher", "capabilities": ["search", "analyze"]}
    )
    
    # Check access
    pep = Integrity.create_enforcement_point()
    result = pep.enforce(
        subject_did=identity.did,
        resource_id="data/research",
        action="read",
        presentation=identity.create_presentation(credential)
    )

For detailed documentation, see:
- ARCHITECTURE.md - System design overview
- CRYPTO.md - Cryptographic specifications
- FLOWS.md - Protocol sequences
"""

__version__ = "0.1.0"
__author__ = "Arbiter Team"

# High-level API imports
from arbiter.identity import (
    # Core identity
    DID,
    DIDDocumentBuilder,
    KeyManager,
    VCIssuer,
    # Verification
    VerificationHub,
    TrustDecision,
    # Revocation
    RevocationManager,
    # Registry
    InMemoryRegistry,
    DIDResolver,
)

from arbiter.integrity import (
    # ABAC
    PolicyEnforcementPoint,
    PolicyDecisionPoint,
    PolicyAdministrationPoint,
    PolicyInformationPoint,
    # Homomorphic
    EncryptedNumber,
    generate_paillier_keypair,
    paillier_encrypt,
    paillier_decrypt,
)

from arbiter.crypto import (
    # PQC
    generate_dilithium_keypair,
    generate_kyber_keypair,
    # BBS+
    generate_bbs_keypair,
)

from arbiter.common import (
    # Models
    DIDDocument,
    VerifiableCredential,
    Policy,
    AccessDecision,
    # Errors
    ArbiterError,
)


# =============================================================================
# Convenience Classes for High-Level API
# =============================================================================

class Identity:
    """High-level identity management API."""
    
    @staticmethod
    def create_key_manager():
        """Create a new key manager."""
        return KeyManager()
    
    @staticmethod
    def create_issuer(issuer_did: str):
        """Create a credential issuer."""
        return VCIssuer.create(issuer_did)
    
    @staticmethod
    def create_verification_hub():
        """Create a verification hub."""
        return VerificationHub()
    
    @staticmethod
    def create_revocation_manager():
        """Create a revocation manager."""
        return RevocationManager.initialize_system()


class Integrity:
    """High-level integrity management API."""
    
    @staticmethod
    def create_enforcement_point():
        """Create a policy enforcement point."""
        from arbiter.integrity.abac import create_pep_with_identity_integration
        return create_pep_with_identity_integration()
    
    @staticmethod
    def create_policy_admin():
        """Create a policy administration point."""
        return PolicyAdministrationPoint()


__all__ = [
    # Version
    "__version__",
    # High-level API
    "Identity",
    "Integrity",
    # Identity Layer
    "DID",
    "DIDDocumentBuilder",
    "KeyManager",
    "VCIssuer",
    "VerificationHub",
    "TrustDecision",
    "RevocationManager",
    "InMemoryRegistry",
    "DIDResolver",
    # Integrity Layer
    "PolicyEnforcementPoint",
    "PolicyDecisionPoint",
    "PolicyAdministrationPoint",
    "PolicyInformationPoint",
    "EncryptedNumber",
    "generate_paillier_keypair",
    "paillier_encrypt",
    "paillier_decrypt",
    # Crypto
    "generate_dilithium_keypair",
    "generate_kyber_keypair",
    "generate_bbs_keypair",
    # Common
    "DIDDocument",
    "VerifiableCredential",
    "Policy",
    "AccessDecision",
    "ArbiterError",
]
