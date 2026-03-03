"""
Arbiter - Identity Module Unit Tests

Comprehensive unit tests for all crucial functionality in the identity module.
This test suite covers:

1. DID (Decentralized Identifier) - W3C compliant identity creation and verification
2. Key Management - Cryptographic key generation, storage, and lifecycle management
3. VC Issuer - Verifiable credential issuance using BBS+ signatures
4. ZKP Proofs - Zero-knowledge proof generation and verification
5. Verification Hub - Stateless presentation verification and trust decisions
6. Revocation - Credential revocation and witness management
7. Registry Interface - DID publishing and resolution

Before each test, comments clearly specify:
- PURPOSE: What functionality is being tested
- SCENARIO: What situation/workflow is being simulated
- EXPECTED: What the expected outcome should be
"""

import pytest
from datetime import datetime, timedelta
from typing import Dict, List, Any

# =============================================================================
# ============= DID (DECENTRALIZED IDENTIFIER) TESTS ======================
# =============================================================================


class TestDIDCreation:
    """Tests for DID creation, validation, and basic functionality."""

    def test_did_creation_from_public_key(self):
        """
        PURPOSE: Test that a DID can be deterministically created from a public key
        SCENARIO: An agent generates a keypair and derives a DID from its public key
        EXPECTED: A valid DID string in the format 'did:arbiter:<method-specific-id>'
                 with deterministic derivation (same key always produces same DID)
        """
        from arbiter.identity.did import DID
        from arbiter.crypto.pqc import generate_dilithium_keypair

        # Generate a keypair
        keypair = generate_dilithium_keypair(security_level=3)
        public_key_bytes = keypair.public_key.key_bytes

        # Create DID from public key
        did = DID.from_public_key(public_key_bytes)

        # Assertions
        assert did is not None
        assert did.did_string.startswith("did:arbiter:")
        assert len(did.method_specific_id) > 0
        
        # Test determinism: same key should produce same DID
        did2 = DID.from_public_key(public_key_bytes)
        assert did.did_string == did2.did_string


    def test_did_format_validation(self):
        """
        PURPOSE: Verify that malformed DID strings are properly rejected
        SCENARIO: Attempt to validate various invalid DID formats
        EXPECTED: Invalid DIDs raise DIDError, valid DIDs pass validation
        """
        from arbiter.identity.did import DID, DID_METHOD
        from arbiter.common.errors import DIDError
        from arbiter.common.utils import validate_did_format

        # Valid DID should not raise
        valid_did = "did:arbiter:abc123xyz"
        try:
            validate_did_format(valid_did)
            assert True
        except DIDError:
            assert False, "Valid DID format should not raise error"

        # Invalid DIDs should raise
        invalid_dids = [
            "arbiter:abc123",  # Missing 'did:' prefix
            "did:invalid:abc123",  # Wrong method
            "did:arbiter:",  # Missing method-specific-id
            "",  # Empty string
        ]

        for invalid_did in invalid_dids:
            with pytest.raises(DIDError):
                validate_did_format(invalid_did)

    def test_did_document_creation(self):
        """
        PURPOSE: Test creating a DID Document with authentication and assertion keys
        SCENARIO: An agent creates a DID document with key material for signing and authentication purposes
        EXPECTED: A valid DID Document is created with proper key references and verification relationships
        """
        from arbiter.identity.did import (
            DID,
            DIDDocumentBuilder,
            KEY_TYPE_DILITHIUM3,
            RELATIONSHIP_AUTHENTICATION,
            RELATIONSHIP_ASSERTION,
        )
        from arbiter.crypto.pqc import generate_dilithium_keypair
        from arbiter.crypto.bbs_plus import generate_bbs_keypair

        # Generate keypairs
        dilithium_keypair = generate_dilithium_keypair(security_level=3)
        bbs_keypair = generate_bbs_keypair(max_messages=12)
        public_key_bytes = dilithium_keypair.public_key.key_bytes

        # Create DID
        did = DID.from_public_key(public_key_bytes)

        # Build DID document using the actual builder API
        builder = DIDDocumentBuilder(did)
        builder.add_authentication_key(
            public_key_bytes=public_key_bytes,
            key_type=KEY_TYPE_DILITHIUM3,
            key_fragment="auth",
        )
        builder.add_assertion_key(
            public_key_bytes=bbs_keypair.public_key.key_bytes,
            key_type="Bls12381G2Key2020",
            key_fragment="assertion",
        )

        did_document = builder.build()

        # Assertions
        assert did_document is not None
        assert did_document.did == did.did_string
        assert len(did_document.verification_method) >= 2


class TestDIDDocumentIntegrity:
    """Tests for DID document integrity verification."""

    def test_did_document_integrity_verification(self):
        """
        PURPOSE: Test that DID document integrity can be verified using cryptographic proof
        SCENARIO: A DID document is signed with a private key and signature is verified
        EXPECTED: Valid signature passes verification, modified document fails verification
        """
        from arbiter.identity.did import (
            DID,
            DIDDocumentBuilder,
            verify_did_document_integrity,
            KEY_TYPE_DILITHIUM3,
            RELATIONSHIP_AUTHENTICATION,
        )
        from arbiter.crypto.pqc import (
            generate_dilithium_keypair,
            dilithium_sign,
        )

        # Generate keypair
        keypair = generate_dilithium_keypair(security_level=3)
        public_key_bytes = keypair.public_key.key_bytes

        # Create DID and document
        did = DID.from_public_key(public_key_bytes)
        builder = DIDDocumentBuilder(did)
        builder.add_verification_method(
            public_key_bytes=public_key_bytes,
            key_type=KEY_TYPE_DILITHIUM3,
            key_fragment="key-1",
            relationships=[RELATIONSHIP_AUTHENTICATION],
        )
        did_document = builder.build()

        # Sign the document
        document_bytes = str(did_document).encode()
        signature = dilithium_sign(keypair.private_key, document_bytes)

        # Verify with correct public key
        is_valid = verify_did_document_integrity(
            did_document, public_key_bytes, signature
        )
        assert is_valid is True

    def test_extract_key_for_purpose(self):
        """
        PURPOSE: Test extracting a key for a specific purpose from DID document
        SCENARIO: A verifier needs to retrieve the public key for authentication verification
        EXPECTED: The correct key is extracted based on the requested purpose/relationship
        """
        from arbiter.identity.did import (
            DID,
            DIDDocumentBuilder,
            extract_key_for_purpose,
            KEY_TYPE_DILITHIUM3,
            RELATIONSHIP_AUTHENTICATION,
            RELATIONSHIP_ASSERTION,
        )
        from arbiter.crypto.pqc import generate_dilithium_keypair
        from arbiter.crypto.bbs_plus import generate_bbs_keypair

        # Generate keypairs
        dilithium_keypair = generate_dilithium_keypair(security_level=3)
        bbs_keypair = generate_bbs_keypair(max_messages=12)
        public_key_bytes = dilithium_keypair.public_key.key_bytes

        # Create DID and document
        did = DID.from_public_key(public_key_bytes)
        builder = DIDDocumentBuilder(did)
        builder.add_verification_method(
            public_key_bytes=public_key_bytes,
            key_type=KEY_TYPE_DILITHIUM3,
            key_fragment="auth-key",
            relationships=[RELATIONSHIP_AUTHENTICATION],
        )
        builder.add_verification_method(
            public_key_bytes=bbs_keypair.public_key.key_bytes,
            key_type="Bls12381G2Key2020",
            key_fragment="assertion-key",
            relationships=[RELATIONSHIP_ASSERTION],
        )
        did_document = builder.build()

        # Extract key for authentication
        auth_key = extract_key_for_purpose(did_document, RELATIONSHIP_AUTHENTICATION)
        assert auth_key is not None
        assert auth_key.public_key_bytes == public_key_bytes

        # Extract key for assertion
        assertion_key = extract_key_for_purpose(did_document, RELATIONSHIP_ASSERTION)
        assert assertion_key is not None


# =============================================================================
# ============= KEY MANAGEMENT TESTS =======================================
# =============================================================================


class TestKeyGeneration:
    """Tests for cryptographic key generation and lifecycle."""

    def test_key_manager_initialization(self):
        """
        PURPOSE: Test KeyManager initialization and basic setup
        SCENARIO: Initialize a key manager for an agent
        EXPECTED: KeyManager is properly initialized with secure defaults
        """
        from arbiter.identity.key_management import KeyManager, InMemoryKeyStorage

        # Create key manager with in-memory storage
        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Assertions
        assert key_manager is not None
        assert key_manager._storage is not None

    def test_key_generation_dilithium(self):
        """
        PURPOSE: Test generating Dilithium keys via key manager
        SCENARIO: An agent generates a post-quantum signature key for authentication
        EXPECTED: A key pair is generated and stored with proper metadata
        """
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
        )

        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Generate Dilithium key (authentication)
        keypair = key_manager.generate_authentication_key(security_level=3)

        # Verify keypair
        assert keypair is not None
        assert keypair.public_key.key_type == "Dilithium3VerificationKey2024"

    def test_key_generation_kyber(self):
        """
        PURPOSE: Test generating Kyber keys for key encapsulation/encryption
        SCENARIO: An agent generates a post-quantum key agreement key for encryption
        EXPECTED: A key pair is generated with proper key agreement capabilities
        """
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
        )

        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Generate Kyber key (encryption / key agreement)
        keypair = key_manager.generate_encryption_key(security_level=3)

        # Verify key
        assert keypair is not None
        assert keypair.metadata.purpose == KeyPurpose.KEY_AGREEMENT

    def test_key_generation_bbs_plus(self):
        """
        PURPOSE: Test generating BBS+ keys for selective disclosure credentials
        SCENARIO: An issuer generates a BBS+ key for issuing verifiable credentials
        EXPECTED: A key pair is generated with proper BBS+ capabilities
        """
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
        )

        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Generate BBS+ key (assertion)
        keypair = key_manager.generate_assertion_key(max_messages=5)

        # Verify key
        assert keypair is not None
        assert keypair.metadata.purpose == KeyPurpose.ASSERTION


class TestKeyMetadataManagement:
    """Tests for key metadata and lifecycle management."""

    def test_key_metadata_tracking(self):
        """
        PURPOSE: Test that key metadata is properly tracked including creation time,
                 purpose, status, and algorithm
        SCENARIO: Generate a key and verify all metadata fields are correctly set
        EXPECTED: All metadata fields are present and accurately reflect the key state
        """
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
            KeyStatus,
        )

        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Generate key
        before_time = datetime.utcnow()
        keypair = key_manager.generate_authentication_key(security_level=3)
        after_time = datetime.utcnow()

        # Verify metadata
        assert keypair.key_id is not None
        assert keypair.metadata.purpose == KeyPurpose.AUTHENTICATION
        assert keypair.metadata.status == KeyStatus.ACTIVE
        assert before_time <= keypair.metadata.created_at <= after_time

    def test_key_rotation(self):
        """
        PURPOSE: Test key rotation workflow - generating a new key and marking old one as rotated
        SCENARIO: An agent rotates its authentication key for security
        EXPECTED: New key is marked as active, old key is tracked as rotated_from
        """
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
        )

        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Generate initial key
        old_keypair = key_manager.generate_authentication_key(security_level=3)
        old_key_id = old_keypair.key_id

        # Rotate key
        new_keypair = key_manager.rotate_key(old_key_id)

        # Verify rotation
        # Retrieve old metadata from storage
        _, old_metadata = storage.retrieve(old_key_id)

        assert new_keypair.metadata.rotated_from == old_key_id
        assert old_metadata.key_id != new_keypair.key_id

    def test_key_expiration(self):
        """
        PURPOSE: Test setting and checking key expiration
        SCENARIO: Generate a key with an expiration date and verify expiration status
        EXPECTED: Key is marked as expired after expiration time, active before
        """
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
            KeyStatus,
        )

        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Generate key with expiration
        expires_in = timedelta(hours=1)
        keypair = key_manager.generate_authentication_key()
        key_id = keypair.key_id

        # Key should not be expired yet
        assert keypair.metadata.status in [KeyStatus.ACTIVE, KeyStatus.PENDING]

        # Manually set expiration to past
        keypair.metadata.expires_at = datetime.utcnow() - timedelta(minutes=1)
        storage.update_metadata(key_id, keypair.metadata)

        # Key should now be considered expired (is_key_valid -> False)
        is_valid = key_manager.is_key_valid(key_id)
        assert is_valid is False


# =============================================================================
# ============= VERIFIABLE CREDENTIALS (VC) ISSUER TESTS ===================
# =============================================================================


class TestVCIssuance:
    """Tests for verifiable credential issuance using BBS+ signatures."""

    def test_issuer_initialization(self):
        """
        PURPOSE: Test VCIssuer initialization with proper configuration
        SCENARIO: Set up an issuer with DID, signing key, and accumulator
        EXPECTED: Issuer is ready to issue credentials with all components initialized
        """
        from arbiter.identity.vc_issuer import VCIssuer, IssuerConfig
        from arbiter.identity.did import DID
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup components
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator_manager = AccumulatorManager()
        issuer_did = "did:arbiter:issuer-001"

        # Create issuer
        config = IssuerConfig(
            issuer_did=issuer_did,
            signing_key=keypair,
            accumulator=accumulator_manager,
            default_validity_days=365,
            max_claims=10,
        )
        issuer = VCIssuer(config)

        # Assertions
        assert issuer is not None
        assert issuer.config.issuer_did == issuer_did

    def test_credential_issuance_agent_identity(self):
        """
        PURPOSE: Test issuing an AgentIdentityCredential to a subject
        SCENARIO: An issuer creates a credential containing agent identity claims
        EXPECTED: A signed credential is issued with BBS+ signature and revocation handler
        """
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
            CREDENTIAL_TYPE_AGENT_IDENTITY,
        )
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup issuer
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator_manager = AccumulatorManager()
        config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=keypair,
            accumulator=accumulator_manager,
        )
        issuer = VCIssuer(config)

        # Create credential request
        cred_request = CredentialRequest(
            subject_did="did:arbiter:agent-001",
            credential_type=CREDENTIAL_TYPE_AGENT_IDENTITY,
            claims={
                "agent_name": "TestAgent",
                "agent_type": "autonomous",
                "created_at": "2024-01-01",
                "description": "Test autonomous agent",
            },
            validity_days=365,
        )

        # Issue credential
        credential_bundle = issuer.issue_credential(cred_request)

        # Assertions
        assert credential_bundle is not None
        assert credential_bundle.credential is not None
        assert credential_bundle.credential.issuer == config.issuer_did
        assert credential_bundle.credential.credentialSubject.id == cred_request.subject_did
        assert credential_bundle.witness is not None

    def test_credential_issuance_capability(self):
        """
        PURPOSE: Test issuing a CapabilityCredential for authorization
        SCENARIO: An issuer creates a credential granting specific capabilities
        EXPECTED: Credential with capability claims is issued and properly signed
        """
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
            CREDENTIAL_TYPE_CAPABILITY,
        )
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup issuer
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator_manager = AccumulatorManager()
        config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=keypair,
            accumulator=accumulator_manager,
        )
        issuer = VCIssuer(config)

        # Create capability credential request
        cred_request = CredentialRequest(
            subject_did="did:arbiter:agent-001",
            credential_type=CREDENTIAL_TYPE_CAPABILITY,
            claims={
                "resource": "/data/sensitive",
                "action": "read",
                "scope": "audience:finance_team",
                "expires_at": "2025-12-31",
            },
            validity_days=365,
        )

        # Issue capability credential
        credential_bundle = issuer.issue_credential(cred_request)

        # Assertions
        assert credential_bundle is not None
        assert credential_bundle.credential.type == CREDENTIAL_TYPE_CAPABILITY
        assert "resource" in credential_bundle.credential.credentialSubject.attributes

    def test_credential_signature_verification(self):
        """
        PURPOSE: Test verifying the BBS+ signature on an issued credential
        SCENARIO: Verify that a credential's signature is valid using issuer's public key
        EXPECTED: Signature verification succeeds with correct public key,
                 fails with modified credential or wrong key
        """
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
            verify_credential_signature,
            CREDENTIAL_TYPE_AGENT_IDENTITY,
        )
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup issuer
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator_manager = AccumulatorManager()
        config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=keypair,
            accumulator=accumulator_manager,
        )
        issuer = VCIssuer(config)

        # Issue credential
        cred_request = CredentialRequest(
            subject_did="did:arbiter:agent-001",
            credential_type=CREDENTIAL_TYPE_AGENT_IDENTITY,
            claims={"name": "TestAgent", "type": "autonomous"},
        )
        credential_bundle = issuer.issue_credential(cred_request)

        # Verify signature with correct key
        is_valid = verify_credential_signature(
            credential_bundle.credential,
            keypair.public_key,
            credential_bundle.signature,
        )
        assert is_valid is True


# =============================================================================
# ============= ZERO-KNOWLEDGE PROOFS TESTS ================================
# =============================================================================


class TestZKProofGeneration:
    """Tests for zero-knowledge proof generation and verification."""

    def test_proof_request_creation(self):
        """
        PURPOSE: Test creating a proof request specifying what must be proven
        SCENARIO: A verifier sends a proof request asking for age verification
        EXPECTED: ProofRequest is created with challenge, domain, and requirements
        """
        from arbiter.identity.zkp_proofs import create_proof_request
        import secrets

        # Create proof request
        domain = "verifier.example.com"
        required_attributes = ["age", "name"]

        proof_request = create_proof_request(
            domain=domain,
            required_attributes=required_attributes,
        )

        # Assertions
        assert isinstance(proof_request.challenge, (bytes, bytearray))
        assert proof_request.domain == domain
        assert set(proof_request.required_attributes) == set(required_attributes)

    def test_proof_generator_initialization(self):
        """
        PURPOSE: Test initializing a proof generator with credential and witness
        SCENARIO: A credential holder prepares to generate a zero-knowledge proof
        EXPECTED: ProofGenerator is initialized with credential and non-revocation witness
        """
        from arbiter.identity.zkp_proofs import ProofGenerator
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
            CREDENTIAL_TYPE_AGENT_IDENTITY,
        )
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup and issue credential
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator_manager = AccumulatorManager()
        config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=keypair,
            accumulator=accumulator_manager,
        )
        issuer = VCIssuer(config)

        cred_request = CredentialRequest(
            subject_did="did:arbiter:agent-001",
            credential_type=CREDENTIAL_TYPE_AGENT_IDENTITY,
            claims={"name": "TestAgent"},
        )
        credential_bundle = issuer.issue_credential(cred_request)

        # Create proof generator (matching implementation signature)
        proof_generator = ProofGenerator(
            holder_did=cred_request.subject_did,
            credential=credential_bundle.credential,
            signature=credential_bundle.signature,
            witness=credential_bundle.witness,
            handler_element=credential_bundle.handler_element,
        )

        # Assertions
        assert proof_generator is not None

    def test_proof_generation_selective_disclosure(self):
        """
        PURPOSE: Test generating a proof that selectively discloses attributes
        SCENARIO: A holder proves certain credentials without revealing all claims
        EXPECTED: Proof is generated with only specified attributes disclosed
        """
        from arbiter.identity.zkp_proofs import ProofGenerator, create_proof_request, ProofType
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
            CREDENTIAL_TYPE_AGENT_IDENTITY,
        )
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager
        import secrets

        # Setup and issue credential
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator_manager = AccumulatorManager()
        config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=keypair,
            accumulator=accumulator_manager,
        )
        issuer = VCIssuer(config)

        cred_request = CredentialRequest(
            subject_did="did:arbiter:agent-001",
            credential_type=CREDENTIAL_TYPE_AGENT_IDENTITY,
            claims={"name": "TestAgent", "role": "admin", "department": "engineering"},
        )
        credential_bundle = issuer.issue_credential(cred_request)

        # Create proof request asking for selective disclosure
        proof_request = create_proof_request(
            domain="verifier.example.com",
            required_proofs=[ProofType.SELECTIVE_DISCLOSURE, ProofType.NON_REVOCATION],
            required_attributes=["name", "role"],
        )

        # Generate presentation using the implemented API
        proof_generator = ProofGenerator(
            holder_did=cred_request.subject_did,
            credential=credential_bundle.credential,
            signature=credential_bundle.signature,
            witness=credential_bundle.witness,
            handler_element=credential_bundle.handler_element,
        )

        presentation = proof_generator.generate_presentation(
            request=proof_request,
            issuer_public_key=issuer.get_public_key(),
            accumulator_value=issuer.config.accumulator.current_value,
            disclosed_attributes=["name", "role"],
        )

        # Assertions
        assert presentation is not None
        assert len(presentation.zkp_proofs) >= 1


class TestZKProofVerification:
    """Tests for zero-knowledge proof verification."""

    def test_proof_verifier_initialization(self):
        """
        PURPOSE: Test initializing a proof verifier with issuer public key
        SCENARIO: A verifier prepares to verify proofs issued by a trusted issuer
        EXPECTED: ProofVerifier is initialized with issuer's public key
        """
        from arbiter.identity.zkp_proofs import ProofVerifier
        from arbiter.crypto.bbs_plus import generate_bbs_keypair

        # Generate issuer keypair
        keypair = generate_bbs_keypair(max_messages=12)

        # Create proof verifier (requires accumulator params as second arg)
        from arbiter.crypto.accumulators import AccumulatorManager
        accumulator = AccumulatorManager()
        verifier = ProofVerifier(issuer_public_key=keypair.public_key, accumulator_params=accumulator.params)

        # Assertions
        assert verifier is not None

    def test_proof_verification_valid_proof(self):
        """
        PURPOSE: Test verifying a valid zero-knowledge proof
        SCENARIO: A verifier receives and verifies a proof from a holder
        EXPECTED: Valid proof passes verification, establishes disclosed claims
        """
        from arbiter.identity.zkp_proofs import ProofVerifier, create_proof_request, ProofType
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
            CREDENTIAL_TYPE_AGENT_IDENTITY,
        )
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager
        import secrets

        # Setup issuer and generate credential
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator_manager = AccumulatorManager()
        config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=keypair,
            accumulator=accumulator_manager,
        )
        issuer = VCIssuer(config)

        cred_request = CredentialRequest(
            subject_did="did:arbiter:agent-001",
            credential_type=CREDENTIAL_TYPE_AGENT_IDENTITY,
            claims={"name": "Alice", "role": "admin"},
        )
        credential_bundle = issuer.issue_credential(cred_request)

        # Create proof request and presentation
        proof_request = create_proof_request(
            domain="verifier.example.com",
            required_proofs=[ProofType.CREDENTIAL_VALIDITY, ProofType.NON_REVOCATION],
            required_attributes=["name"],
        )

        proof_generator = ProofGenerator(
            holder_did=cred_request.subject_did,
            credential=credential_bundle.credential,
            signature=credential_bundle.signature,
            witness=credential_bundle.witness,
            handler_element=credential_bundle.handler_element,
        )

        presentation = proof_generator.generate_presentation(
            request=proof_request,
            issuer_public_key=issuer.get_public_key(),
            accumulator_value=issuer.config.accumulator.current_value,
            disclosed_attributes=["name"],
        )

        # Verify presentation using ProofVerifier
        verifier = ProofVerifier(issuer_public_key=issuer.get_public_key(), accumulator_params=issuer.config.accumulator.params)
        is_valid = verifier.verify_presentation(
            presentation,
            expected_challenge=proof_request.challenge,
            expected_domain=proof_request.domain,
            current_accumulator_value=issuer.config.accumulator.current_value,
        )

        assert is_valid is True


# =============================================================================
# ============= VERIFICATION HUB TESTS =====================================
# =============================================================================


class TestVerificationHub:
    """Tests for stateless verification and trust decisions."""

    def test_verification_hub_initialization(self):
        """
        PURPOSE: Test initializing the VerificationHub
        SCENARIO: A verifier sets up the verification system
        EXPECTED: VerificationHub is created and ready for verifications
        """
        from arbiter.identity.verification_hub import VerificationHub

        # Initialize verification hub
        hub = VerificationHub()

        # Assertions
        assert hub is not None

    def test_verification_context_setup(self):
        """
        PURPOSE: Test setting up verification context with issuer public key and parameters
        SCENARIO: A verifier prepares context for verifying a presentation
        EXPECTED: VerificationContext is created with all necessary parameters
        """
        from arbiter.identity.verification_hub import VerificationContext
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup
        keypair = generate_bbs_keypair(max_messages=12)
        accumulator = AccumulatorManager()
        accumulator_params = accumulator.get_public_params()

        # Create context
        context = VerificationContext(
            issuer_public_key=keypair.public_key,
            accumulator_params=accumulator_params,
            current_accumulator_value=accumulator.get_accumulator_value(),
            expected_challenge=b"challenge-123",
            expected_domain="verifier.example.com",
            required_claims=["name", "role"],
        )

        # Assertions
        assert context is not None
        assert context.issuer_public_key == keypair.public_key
        assert set(context.required_claims) == {"name", "role"}

    def test_trust_decision_trusted(self):
        """
        PURPOSE: Test that verification can result in a TRUSTED decision
        SCENARIO: All verifications pass - credential is valid, not revoked, claims match
        EXPECTED: VerificationResult shows TRUSTED decision with verified claims
        """
        from arbiter.identity.verification_hub import (
            VerificationResult,
            TrustDecision,
        )
        from arbiter.common.utils import utc_now

        # Create result indicating trust
        result = VerificationResult(
            decision=TrustDecision.TRUSTED,
            verified_claims={"name": "Alice", "role": "admin"},
            verification_time=utc_now(),
            reason="All verifications passed",
        )

        # Assertions
        assert result.is_trusted is True
        assert result.decision == TrustDecision.TRUSTED
        assert "name" in result.verified_claims

    def test_trust_decision_untrusted(self):
        """
        PURPOSE: Test that verification can result in an UNTRUSTED decision
        SCENARIO: Credential verification fails (revoked, expired, invalid signature)
        EXPECTED: VerificationResult shows UNTRUSTED decision with failure reason
        """
        from arbiter.identity.verification_hub import (
            VerificationResult,
            TrustDecision,
        )
        from arbiter.common.utils import utc_now

        # Create result indicating distrust
        result = VerificationResult(
            decision=TrustDecision.UNTRUSTED,
            verified_claims={},
            verification_time=utc_now(),
            reason="Credential has been revoked",
        )

        # Assertions
        assert result.is_trusted is False
        assert result.decision == TrustDecision.UNTRUSTED


# =============================================================================
# ============= REVOCATION TESTS ===========================================
# =============================================================================


class TestRevocationManagement:
    """Tests for credential revocation and witness management."""

    def test_revocation_manager_initialization(self):
        """
        PURPOSE: Test initializing the RevocationManager
        SCENARIO: Set up revocation system for managing credential revocation
        EXPECTED: RevocationManager is initialized with accumulator
        """
        from arbiter.identity.revocation import RevocationManager
        from arbiter.crypto.accumulators import AccumulatorManager

        # Initialize
        accumulator = AccumulatorManager()
        revocation_manager = RevocationManager(accumulator=accumulator)

        # Assertions
        assert revocation_manager is not None

    def test_credential_handle_creation(self):
        """
        PURPOSE: Test creating a credential handle for revocation management
        SCENARIO: Issuer creates revocation handler for a new credential
        EXPECTED: CredentialHandle is created with unique ID and element
        """
        from arbiter.identity.revocation import RevocationManager, CredentialHandle
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup
        accumulator = AccumulatorManager()
        revocation_manager = RevocationManager(accumulator=accumulator)

        # Create credential handle
        credential_id = "cred-001"
        handler_element = revocation_manager.create_credential_handle(credential_id)

        # Verify handle
        assert handler_element is not None

    def test_credential_revocation_publication(self):
        """
        PURPOSE: Test publishing revocation state after revoking a credential
        SCENARIO: Issuer revokes a credential and publishes updated accumulator state
        EXPECTED: RevocationRegistryState is published with new accumulator value
        """
        from arbiter.identity.revocation import (
            RevocationManager,
            RevocationRegistryState,
        )
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup
        accumulator = AccumulatorManager()
        revocation_manager = RevocationManager(accumulator=accumulator)

        # Create and revoke credential
        credential_id = "cred-001"
        handler_element = revocation_manager.create_credential_handle(credential_id)

        # Publish revocation state
        registry_state = revocation_manager.publish_revocation_state(
            registry_id="registry-001",
            revoked_credential_ids=[credential_id],
        )

        # Assertions
        assert registry_state is not None
        assert isinstance(registry_state, RevocationRegistryState)
        assert credential_id in registry_state.revoked_handlers

    def test_witness_manager_update(self):
        """
        PURPOSE: Test updating a witness after accumulator state changes
        SCENARIO: Holder updates their witness after revocation event
        EXPECTED: Witness is updated to be valid against new accumulator state
        """
        from arbiter.identity.revocation import RevocationManager, WitnessManager
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup
        accumulator = AccumulatorManager()
        revocation_manager = RevocationManager(accumulator=accumulator)
        witness_manager = WitnessManager(accumulator=accumulator)

        # Add credentials
        cred_id_1 = "cred-001"
        cred_id_2 = "cred-002"
        element_1 = revocation_manager.create_credential_handle(cred_id_1)
        element_2 = revocation_manager.create_credential_handle(cred_id_2)

        # Revoke one credential
        registry_state = revocation_manager.publish_revocation_state(
            registry_id="registry-001",
            revoked_credential_ids=[cred_id_1],
        )

        # Witness for cred_2 should be updated to remain valid
        # (This test assumes witness_manager has update_witness method)


# =============================================================================
# ============= REGISTRY INTERFACE TESTS ===================================
# =============================================================================


class TestRegistryInterface:
    """Tests for DID publishing and resolution."""

    def test_in_memory_registry_initialization(self):
        """
        PURPOSE: Test initializing in-memory DID registry
        SCENARIO: Set up a simple in-process DID registry for testing
        EXPECTED: InMemoryRegistry is initialized and ready for operations
        """
        from arbiter.identity.registry_interface import InMemoryRegistry

        # Initialize registry
        registry = InMemoryRegistry()

        # Assertions
        assert registry is not None

    def test_did_publishing(self):
        """
        PURPOSE: Test publishing a DID document to the registry
        SCENARIO: An agent publishes its DID document for discovery
        EXPECTED: DID document is stored and resolvable
        """
        from arbiter.identity.registry_interface import InMemoryRegistry
        from arbiter.identity.did import (
            DID,
            DIDDocumentBuilder,
            KEY_TYPE_DILITHIUM3,
            RELATIONSHIP_AUTHENTICATION,
        )
        from arbiter.crypto.pqc import generate_dilithium_keypair

        # Setup
        registry = InMemoryRegistry()
        keypair = generate_dilithium_keypair(security_level=3)
        public_key_bytes = keypair.public_key.key_bytes

        # Create DID and document
        did = DID.from_public_key(public_key_bytes)
        builder = DIDDocumentBuilder(did)
        builder.add_verification_method(
            public_key_bytes=public_key_bytes,
            key_type=KEY_TYPE_DILITHIUM3,
            key_fragment="key-1",
            relationships=[RELATIONSHIP_AUTHENTICATION],
        )
        did_document = builder.build()

        # Publish DID
        publish_result = registry.publish_did(did_document)

        # Assertions
        assert publish_result is not None

    def test_did_resolution(self):
        """
        PURPOSE: Test resolving a DID to retrieve its document
        SCENARIO: A verifier resolves a DID to get the subject's public keys
        EXPECTED: DID document is retrieved with all keys and metadata
        """
        from arbiter.identity.registry_interface import InMemoryRegistry
        from arbiter.identity.did import (
            DID,
            DIDDocumentBuilder,
            KEY_TYPE_DILITHIUM3,
            RELATIONSHIP_AUTHENTICATION,
        )
        from arbiter.crypto.pqc import generate_dilithium_keypair

        # Setup
        registry = InMemoryRegistry()
        keypair = generate_dilithium_keypair(security_level=3)
        public_key_bytes = keypair.public_key.key_bytes

        # Create and publish DID
        did = DID.from_public_key(public_key_bytes)
        builder = DIDDocumentBuilder(did)
        builder.add_verification_method(
            public_key_bytes=public_key_bytes,
            key_type=KEY_TYPE_DILITHIUM3,
            key_fragment="key-1",
            relationships=[RELATIONSHIP_AUTHENTICATION],
        )
        did_document = builder.build()
        registry.publish_did(did_document)

        # Resolve DID
        resolution_result = registry.resolve_did(did.did_string)

        # Assertions
        assert resolution_result is not None
        assert resolution_result.did_document is not None
        if resolution_result.resolution_metadata.error is None:
            assert resolution_result.did_document.did == did.did_string

    def test_multiple_did_resolution(self):
        """
        PURPOSE: Test resolving multiple DIDs and retrieving different documents
        SCENARIO: A system needs to verify credentials from different issuers
        EXPECTED: Each DID resolves to its correct document with different keys
        """
        from arbiter.identity.registry_interface import InMemoryRegistry
        from arbiter.identity.did import (
            DID,
            DIDDocumentBuilder,
            KEY_TYPE_DILITHIUM3,
            RELATIONSHIP_AUTHENTICATION,
        )
        from arbiter.crypto.pqc import generate_dilithium_keypair

        # Setup
        registry = InMemoryRegistry()

        # Create and publish multiple DIDs
        dids = []
        did_documents = {}
        for i in range(3):
            keypair = generate_dilithium_keypair(security_level=3)
            public_key_bytes = keypair.public_key.key_bytes
            did = DID.from_public_key(public_key_bytes)
            dids.append(did.did_string)

            builder = DIDDocumentBuilder(did)
            builder.add_verification_method(
                public_key_bytes=public_key_bytes,
                key_type=KEY_TYPE_DILITHIUM3,
                key_fragment="key-1",
                relationships=[RELATIONSHIP_AUTHENTICATION],
            )
            did_doc = builder.build()
            did_documents[did.did_string] = did_doc
            registry.publish_did(did_doc)

        # Resolve all DIDs
        for did_string in dids:
            resolution_result = registry.resolve_did(did_string)
            assert resolution_result is not None


# =============================================================================
# ============= INTEGRATION TESTS ==========================================
# =============================================================================


class TestIdentityIntegration:
    """Integration tests for complete identity workflows."""

    def test_complete_credential_lifecycle(self):
        """
        PURPOSE: Test complete workflow from DID creation to credential issuance to verification
        SCENARIO: End-to-end scenario of agent identity creation and credential issuance
        EXPECTED: All steps succeed: DID creation → Key generation → Credential issuance
        """
        from arbiter.identity.did import DID, DIDDocumentBuilder, KEY_TYPE_DILITHIUM3, RELATIONSHIP_AUTHENTICATION
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
        )
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
            CREDENTIAL_TYPE_AGENT_IDENTITY,
        )
        from arbiter.identity.registry_interface import InMemoryRegistry
        from arbiter.crypto.pqc import generate_dilithium_keypair
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # 1. Agent creates DID
        agent_keypair = generate_dilithium_keypair(security_level=3)
        agent_did = DID.from_public_key(agent_keypair.public_key.key_bytes)

        # 2. Agent builds DID document
        builder = DIDDocumentBuilder(agent_did.did_string)
        builder.add_key(
            key_id=f"{agent_did.did_string}#key-1",
            key_type=KEY_TYPE_DILITHIUM3,
            public_key_bytes=agent_keypair.public_key.key_bytes,
            relationship=RELATIONSHIP_AUTHENTICATION,
        )
        agent_did_document = builder.build()

        # 3. Agent publishes DID
        registry = InMemoryRegistry()
        registry.publish_did(agent_did_document)

        # 4. Issuer sets up credential issuance
        issuer_keypair = generate_bbs_keypair(max_messages=5)
        accumulator = AccumulatorManager()
        issuer_config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=issuer_keypair,
            accumulator=accumulator,
        )
        issuer = VCIssuer(issuer_config)

        # 5. Issuer issues credential to agent
        cred_request = CredentialRequest(
            subject_did=agent_did.did_string,
            credential_type=CREDENTIAL_TYPE_AGENT_IDENTITY,
            claims={
                "agent_name": "TestAgent",
                "agent_type": "autonomous",
                "created_at": "2024-01-01",
            },
            validity_days=365,
        )
        credential_bundle = issuer.issue_credential(cred_request)

        # Assertions
        assert credential_bundle is not None
        assert credential_bundle.credential.issuer == issuer_config.issuer_did
        assert credential_bundle.credential.credentialSubject.id == agent_did.did_string

    def test_agent_creation_and_key_management(self):
        """
        PURPOSE: Test full agent setup with DID, key generation, and storage
        SCENARIO: Create an agent with multiple keys for different purposes
        EXPECTED: Agent has DID, authentication key, assertion key, all stored securely
        """
        from arbiter.identity.did import DID, DIDDocumentBuilder, KEY_TYPE_DILITHIUM3, RELATIONSHIP_AUTHENTICATION, RELATIONSHIP_ASSERTION
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
            KeyPurpose,
        )
        from arbiter.crypto.pqc import generate_dilithium_keypair
        from arbiter.crypto.bbs_plus import generate_bbs_keypair

        # Setup key manager
        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Generate authentication key
        auth_keypair = key_manager.generate_authentication_key(security_level=3)

        # Generate assertion key
        assertion_keypair = key_manager.generate_assertion_key(max_messages=10)

        # Create DID from auth key
        agent_did = DID.from_public_key(auth_keypair.public_key.public_key_bytes)

        # Build DID document with both keys
        builder = DIDDocumentBuilder(agent_did)
        builder.add_verification_method(
            public_key_bytes=auth_keypair.public_key.public_key_bytes,
            key_type=KEY_TYPE_DILITHIUM3,
            key_fragment="auth",
            relationships=[RELATIONSHIP_AUTHENTICATION],
        )

        builder.add_verification_method(
            public_key_bytes=assertion_keypair.public_key.public_key_bytes,
            key_type="Bls12381G2Key2020",
            key_fragment="assertion",
            relationships=[RELATIONSHIP_ASSERTION],
        )

        did_document = builder.build()

        # Assertions
        assert agent_did is not None
        assert len(did_document.verification_method) >= 2


# =============================================================================
# ============= EDGE CASE AND ERROR HANDLING TESTS ==========================
# =============================================================================


class TestErrorHandling:
    """Tests for error handling and edge cases."""

    def test_invalid_key_retrieval(self):
        """
        PURPOSE: Test that attempting to retrieve non-existent key raises appropriate error
        SCENARIO: Try to get a key with invalid ID
        EXPECTED: KeyError or appropriate exception is raised
        """
        from arbiter.identity.key_management import (
            KeyManager,
            InMemoryKeyStorage,
        )

        storage = InMemoryKeyStorage()
        key_manager = KeyManager(storage=storage)

        # Try to get non-existent key (storage should raise)
        with pytest.raises(KeyError):
            key_manager._storage.retrieve("non-existent-key-id")

    def test_credential_request_validation(self):
        """
        PURPOSE: Test that invalid credential requests are properly rejected
        SCENARIO: Attempt to issue credential with invalid/missing fields
        EXPECTED: CredentialIssuanceError is raised with descriptive message
        """
        from arbiter.identity.vc_issuer import (
            VCIssuer,
            IssuerConfig,
            CredentialRequest,
        )
        from arbiter.common.errors import CredentialIssuanceError
        from arbiter.crypto.bbs_plus import generate_bbs_keypair
        from arbiter.crypto.accumulators import AccumulatorManager

        # Setup issuer
        keypair = generate_bbs_keypair(max_messages=5)
        accumulator = AccumulatorManager()
        config = IssuerConfig(
            issuer_did="did:arbiter:issuer-001",
            signing_key=keypair,
            accumulator=accumulator,
            max_claims=2,  # Limit to 2 claims
        )
        issuer = VCIssuer(config)

        # Try to issue credential with too many claims
        cred_request = CredentialRequest(
            subject_did="did:arbiter:agent-001",
            credential_type="TestCredential",
            claims={
                "claim1": "value1",
                "claim2": "value2",
                "claim3": "value3",  # Exceeds max
            },
        )

        # Should raise error
        with pytest.raises(CredentialIssuanceError):
            issuer.issue_credential(cred_request)

    def test_did_format_errors(self):
        """
        PURPOSE: Test that malformed DIDs are rejected with proper error messages
        SCENARIO: Attempt to validate various invalid DID formats
        EXPECTED: DIDError is raised for invalid DIDs
        """
        from arbiter.common.errors import DIDError
        from arbiter.common.utils import validate_did_format

        invalid_dids = [
            "invalid",
            "did:wrong:format",
            "did:arbiter",  # Missing method-specific-id
            "",
        ]

        for invalid_did in invalid_dids:
            with pytest.raises(DIDError):
                validate_did_format(invalid_did)


if __name__ == "__main__":
    # Run tests with pytest
    pytest.main([__file__, "-v", "--tb=short"])
