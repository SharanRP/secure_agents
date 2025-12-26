"""
Arbiter Simulator - Predefined Scenarios

Ready-to-run simulation scenarios demonstrating Arbiter in action.

Scenarios:
1. Agent Onboarding - New agent joins and gets credentials
2. Research Mission - Agent proves capabilities and accesses data
3. Credential Revocation - Compromised agent loses access
4. Collaborative Task - Multiple agents work together
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Callable
import json

from arbiter.simulator.tools import (
    ToolResult,
    get_context,
    reset_context,
    get_event_log,
)
from arbiter.simulator.agents import (
    SimulatedAgent,
    IdentityAuthorityAgent,
    ResearcherAgent,
    GuardianAgent,
    CoordinatorAgent,
    DataProviderAgent,
    create_identity_authority,
    create_researcher,
    create_guardian,
    create_coordinator,
    create_data_provider,
)


# =============================================================================
# Scenario Result
# =============================================================================

@dataclass
class ScenarioResult:
    """Result of running a scenario."""
    name: str
    success: bool
    steps: List[Dict[str, Any]]
    summary: str
    events: List[Dict[str, Any]] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario": self.name,
            "success": self.success,
            "summary": self.summary,
            "steps": self.steps,
            "events": self.events,
        }
    
    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
    
    def print_report(self) -> None:
        """Print a formatted report."""
        print(f"\n{'='*60}")
        print(f"SCENARIO: {self.name}")
        print(f"{'='*60}")
        
        for i, step in enumerate(self.steps, 1):
            status = "[OK]" if step.get("success", False) else "[X]"
            print(f"\n[{i}] {status} {step['description']}")
            if "result" in step:
                print(f"    -> {step['result']}")
        
        print(f"\n{'-'*60}")
        print(f"RESULT: {'SUCCESS' if self.success else 'FAILURE'}")
        print(f"SUMMARY: {self.summary}")
        print(f"{'='*60}\n")


# =============================================================================
# Base Scenario
# =============================================================================

class Scenario:
    """Base class for scenarios."""
    
    name: str = "Base Scenario"
    description: str = ""
    
    def __init__(self) -> None:
        self.steps: List[Dict[str, Any]] = []
    
    def log_step(
        self,
        description: str,
        result: Optional[ToolResult] = None,
        success: bool = True,
    ) -> None:
        """Log a scenario step."""
        step = {
            "description": description,
            "success": result.success if result else success,
        }
        if result:
            step["result"] = result.message
        self.steps.append(step)
    
    def run(self) -> ScenarioResult:
        """Run the scenario. Override in subclasses."""
        raise NotImplementedError
    
    def setup(self) -> None:
        """Reset context before running."""
        reset_context()


# =============================================================================
# Scenario 1: Agent Onboarding
# =============================================================================

class AgentOnboardingScenario(Scenario):
    """Scenario: A new agent joins and receives credentials.
    
    Steps:
    1. Create Identity Authority
    2. Create new agent (ResearchBot)
    3. Authority issues credential with capabilities
    4. Agent presents credential
    5. Verification succeeds
    """
    
    name = "Agent Onboarding"
    description = "New agent joins the system and receives verified credentials"
    
    def run(self) -> ScenarioResult:
        self.setup()
        
        # Step 1: Create identity authority
        self.log_step("Creating Identity Authority...")
        authority = create_identity_authority("CentralAuthority")
        self.log_step(f"Identity Authority created", ToolResult(
            success=True,
            message=f"Created {authority.name} with DID: {authority.did}",
        ))
        
        # Step 2: Create new agent
        self.log_step("Creating new ResearchBot agent...")
        researcher = create_researcher("ResearchBot")
        self.log_step(f"Researcher agent created", ToolResult(
            success=True,
            message=f"Created {researcher.name} with DID: {researcher.did}",
        ))
        
        # Step 3: Issue credential
        self.log_step("Issuing AgentIdentity credential to ResearchBot...")
        issue_result = authority.issue_credential_to(
            researcher,
            "AgentIdentityCredential",
            {
                "agentName": "ResearchBot",
                "agentType": "researcher",
                "capabilities": ["search", "analyze", "read"],
                "trustLevel": 3,
            },
        )
        self.log_step("Credential issued", issue_result)
        
        if not issue_result.success:
            return ScenarioResult(
                name=self.name,
                success=False,
                steps=self.steps,
                summary="Failed to issue credential",
            )
        
        # Step 4: Agent creates presentation
        self.log_step("ResearchBot creates credential presentation...")
        present_result = researcher.present_credential(
            researcher.credentials[0],
            disclosed_claims=["agentName", "capabilities"],
        )
        self.log_step("Presentation created", present_result)
        
        # Step 5: Authority verifies
        self.log_step("Authority verifies ResearchBot's credential...")
        verify_result = authority.verify_agent(
            researcher,
            researcher.credentials[0],
        )
        self.log_step("Verification complete", verify_result)
        
        # Get event log
        events = get_event_log(limit=10)
        
        return ScenarioResult(
            name=self.name,
            success=verify_result.success,
            steps=self.steps,
            summary=f"Agent {researcher.name} successfully onboarded with capabilities: {researcher.capabilities}",
            events=events.data.get("events", []),
        )


# =============================================================================
# Scenario 2: Research Mission
# =============================================================================

class ResearchMissionScenario(Scenario):
    """Scenario: Researcher accesses data resources.
    
    Steps:
    1. Setup authority and researcher
    2. Issue research credential
    3. Create data provider with resources
    4. Researcher requests access (success)
    5. Researcher attempts unauthorized action (failure)
    """
    
    name = "Research Mission"
    description = "Researcher agent accesses data with proper credentials"
    
    def run(self) -> ScenarioResult:
        self.setup()
        
        # Step 1: Setup
        authority = create_identity_authority("ResearchAuthority")
        researcher = create_researcher("DataAnalyst")
        guardian = create_guardian("AccessGuard")
        
        self.log_step("Created authority, researcher, and guardian agents")
        
        # Step 2: Issue credential with limited capabilities
        issue_result = authority.issue_credential_to(
            researcher,
            "ResearchCapabilityCredential",
            {
                "role": "analyst",
                "capabilities": ["search", "read"],  # No 'write' or 'delete'
                "department": "Research",
            },
        )
        self.log_step("Issued research credential", issue_result)
        
        # Step 3: Researcher searches (should succeed)
        self.log_step("Researcher attempts to search data...")
        search_result = guardian.verify_and_grant(
            researcher,
            "research/papers",
            "search",
        )
        self.log_step("Search access check", search_result)
        
        # Step 4: Researcher reads (should succeed)
        self.log_step("Researcher attempts to read data...")
        read_result = guardian.verify_and_grant(
            researcher,
            "research/papers",
            "read",
        )
        self.log_step("Read access check", read_result)
        
        # Step 5: Researcher tries to delete (should fail)
        self.log_step("Researcher attempts to delete data (unauthorized)...")
        delete_result = guardian.verify_and_grant(
            researcher,
            "research/papers",
            "delete",
        )
        self.log_step("Delete access check (expected failure)", delete_result)
        
        # Success if search/read worked and delete failed
        overall_success = (
            search_result.success and
            read_result.success and
            not delete_result.success
        )
        
        events = get_event_log(limit=10)
        
        return ScenarioResult(
            name=self.name,
            success=overall_success,
            steps=self.steps,
            summary=f"Authorized actions allowed, unauthorized actions blocked correctly",
            events=events.data.get("events", []),
        )


# =============================================================================
# Scenario 3: Credential Revocation
# =============================================================================

class CredentialRevocationScenario(Scenario):
    """Scenario: Compromised agent's credential is revoked.
    
    Steps:
    1. Setup authority and agent
    2. Issue credential
    3. Agent accesses resource (success)
    4. Authority revokes credential
    5. Agent attempts access again (failure)
    """
    
    name = "Credential Revocation"
    description = "Compromised agent's access is immediately revoked"
    
    def run(self) -> ScenarioResult:
        self.setup()
        
        # Step 1: Setup
        authority = create_identity_authority("SecurityAuthority")
        agent = create_researcher("CompromisedBot")
        
        self.log_step("Created authority and agent")
        
        # Step 2: Issue credential
        issue_result = authority.issue_credential_to(
            agent,
            "AccessCredential",
            {
                "capabilities": ["read", "write"],
                "clearance": "secret",
            },
        )
        self.log_step("Issued access credential", issue_result)
        
        # Step 3: Initial access works
        self.log_step("Agent accesses resource (before revocation)...")
        pre_revoke = agent.request_resource_access(
            "secure/data",
            "read",
        )
        self.log_step("Pre-revocation access", pre_revoke)
        
        if not pre_revoke.success:
            return ScenarioResult(
                name=self.name,
                success=False,
                steps=self.steps,
                summary="Failed: Initial access should have worked",
            )
        
        # Step 4: ALERT - Agent compromised! Revoke credential
        self.log_step("[!]️ ALERT: Agent detected as compromised!")
        credential_id = agent.credentials[0]
        revoke_result = authority.revoke_credential_of(
            agent,
            credential_id,
            reason="Security breach - agent compromised",
        )
        self.log_step("Credential revoked", revoke_result)
        
        # Step 5: Access attempt after revocation (should fail)
        self.log_step("Agent attempts access after revocation...")
        post_revoke = agent.request_resource_access(
            "secure/data",
            "read",
        )
        self.log_step("Post-revocation access (expected failure)", post_revoke)
        
        # Success if pre-revoke worked and post-revoke failed
        overall_success = pre_revoke.success and not post_revoke.success
        
        events = get_event_log(limit=10)
        
        return ScenarioResult(
            name=self.name,
            success=overall_success,
            steps=self.steps,
            summary="Revocation immediately blocked subsequent access attempts" if overall_success else "Revocation failed to block access",
            events=events.data.get("events", []),
        )


# =============================================================================
# Scenario 4: Collaborative Task
# =============================================================================

class CollaborativeTaskScenario(Scenario):
    """Scenario: Multiple agents collaborate on a task.
    
    Steps:
    1. Create coordinator and team
    2. Issue credentials to all team members
    3. Coordinator authenticates team members
    4. Delegate tasks based on capabilities
    5. Aggregate results
    """
    
    name = "Collaborative Task"
    description = "Multiple agents collaborate with mutual authentication"
    
    def run(self) -> ScenarioResult:
        self.setup()
        
        # Step 1: Create authority and coordinator
        authority = create_identity_authority("TeamAuthority")
        coordinator = create_coordinator("TaskMaster")
        
        # Create team
        analyst = create_researcher("DataAnalyst")
        collector = create_researcher("DataCollector")
        
        self.log_step("Created coordinator and team members")
        
        # Step 2: Issue credentials
        authority.issue_credential_to(
            coordinator,
            "CoordinatorCredential",
            {"capabilities": ["coordinate", "delegate", "authenticate"]},
        )
        
        authority.issue_credential_to(
            analyst,
            "AnalystCredential",
            {"capabilities": ["analyze", "report"]},
        )
        
        authority.issue_credential_to(
            collector,
            "CollectorCredential",
            {"capabilities": ["collect", "search"]},
        )
        
        self.log_step("Issued credentials to all team members")
        
        # Step 3: Coordinator adds team and authenticates
        coordinator.add_agent(analyst)
        coordinator.add_agent(collector)
        
        self.log_step("Coordinator authenticating team members...")
        
        auth_analyst = coordinator.authenticate_agent(analyst, authority)
        self.log_step(f"Authenticated {analyst.name}", auth_analyst)
        
        auth_collector = coordinator.authenticate_agent(collector, authority)
        self.log_step(f"Authenticated {collector.name}", auth_collector)
        
        # Step 4: Delegate tasks
        self.log_step("Delegating tasks based on capabilities...")
        
        collect_result = coordinator.delegate_task(
            collector,
            "external/sources",
            "collect",
        )
        self.log_step(f"Delegated 'collect' to {collector.name}", collect_result)
        
        analyze_result = coordinator.delegate_task(
            analyst,
            "processed/data",
            "analyze",
        )
        self.log_step(f"Delegated 'analyze' to {analyst.name}", analyze_result)
        
        # Check overall success
        overall_success = (
            auth_analyst.success and
            auth_collector.success and
            collect_result.success and
            analyze_result.success
        )
        
        events = get_event_log(limit=15)
        
        return ScenarioResult(
            name=self.name,
            success=overall_success,
            steps=self.steps,
            summary="Team successfully authenticated and tasks delegated based on capabilities",
            events=events.data.get("events", []),
        )


# =============================================================================
# Scenario Registry
# =============================================================================

SCENARIOS: Dict[str, type[Scenario]] = {
    "onboarding": AgentOnboardingScenario,
    "research": ResearchMissionScenario,
    "revocation": CredentialRevocationScenario,
    "collaboration": CollaborativeTaskScenario,
}


def list_scenarios() -> List[str]:
    """List available scenario names."""
    return list(SCENARIOS.keys())


def run_scenario(name: str) -> ScenarioResult:
    """Run a scenario by name."""
    if name not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {name}. Available: {list_scenarios()}")
    
    scenario = SCENARIOS[name]()
    return scenario.run()


def run_all_scenarios() -> Dict[str, ScenarioResult]:
    """Run all scenarios and return results."""
    results = {}
    for name in SCENARIOS:
        results[name] = run_scenario(name)
    return results
