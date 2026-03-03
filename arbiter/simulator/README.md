# Arbiter Simulator — Scenarios

This folder contains the **Arbiter simulator**, a self-contained multi-agent simulation that demonstrates the Arbiter identity, access control, and behavior monitoring framework — **no LLM or API key required**.

---

## Scenarios Overview

| Key                 | Scenario                      | What it demonstrates                            |
| ------------------- | ----------------------------- | ----------------------------------------------- |
| `onboarding`        | Agent Onboarding              | DID creation, credential issuance, verification |
| `research`          | Research Mission              | Capability-based access control                 |
| `advanced_research` | **Advanced Research Mission** | Full end-to-end multi-agent pipeline ← _new_    |
| `revocation`        | Credential Revocation         | Real-time access cut-off on revocation          |
| `collaboration`     | Collaborative Task            | Coordinator-led multi-agent delegation          |
| `behavior`          | Behavior Monitoring           | Anomaly detection and automated enforcement     |

---

## ⭐ Advanced Research Mission — Deep Dive

**Scenario key:** `advanced_research`

This is the flagship end-to-end scenario. It combines **all five Arbiter capabilities** into one cohesive story: credential trust, role differentiation, multi-agent orchestration, behavior monitoring, and automated revocation.

### The Story

A research organization needs two analysts — one junior, one senior — to retrieve and analyze data from a tiered data vault. A coordinator agent oversees the mission. Meanwhile, a behavior monitor watches for anomalies. When the senior analyst's behavior turns suspicious, their credential is **automatically revoked** — mid-mission.

---

### 🧩 The Six Agents

```
GlobalAuthority ──issues credentials──► ResearchCoordinator
                                      ► SeniorAnalyst
                                      ► JuniorAnalyst

ResearchCoordinator ──authenticates──► SeniorAnalyst, JuniorAnalyst
                    ──delegates──────► AccessGuard ──► DataVault
```

| Agent                 | Class                    | Capabilities                       |
| --------------------- | ------------------------ | ---------------------------------- |
| `GlobalAuthority`     | `IdentityAuthorityAgent` | issue, revoke, verify              |
| `ResearchCoordinator` | `CoordinatorAgent`       | coordinate, delegate, authenticate |
| `SeniorAnalyst`       | `ResearcherAgent`        | search, read, analyze, write       |
| `JuniorAnalyst`       | `ResearcherAgent`        | search, read                       |
| `AccessGuard`         | `GuardianAgent`          | verify, monitor, enforce           |
| `DataVault`           | `DataProviderAgent`      | host, provide, log                 |

---

### 🗂️ The Three-Tier Resource Hierarchy

| Resource                | Required Capability | Who Can Access          |
| ----------------------- | ------------------- | ----------------------- |
| `research/public`       | `search`, `read`    | Both Junior & Senior    |
| `research/confidential` | `analyze`, `write`  | Senior only             |
| `research/classified`   | `admin`             | Nobody in this scenario |

---

### 🔁 Step-by-Step Execution Flow

```
PHASE 1 — SETUP & CREDENTIAL ISSUANCE
──────────────────────────────────────
[1]  GlobalAuthority created (Root of Trust)
[2]  ResearchCoordinator created + CoordinatorCredential issued
[3]  SeniorAnalyst created   + SeniorResearchCredential issued  [search, read, analyze, write]
[4]  JuniorAnalyst created   + JuniorResearchCredential issued  [search, read]
[5]  DataVault created and loaded with public + confidential + classified resources
[6]  AccessGuard initialized

PHASE 2 — COORDINATOR MUTUAL AUTHENTICATION
────────────────────────────────────────────
[7]  Coordinator authenticates SeniorAnalyst via GlobalAuthority  → TRUSTED ✅
[8]  Coordinator authenticates JuniorAnalyst via GlobalAuthority  → TRUSTED ✅

PHASE 3 — AUTHORIZED DELEGATED TASKS
──────────────────────────────────────
[9]  Coordinator delegates: JuniorAnalyst → search  research/public       → GRANTED ✅
[10] Coordinator delegates: JuniorAnalyst → read    research/public       → GRANTED ✅
[11] Coordinator delegates: SeniorAnalyst → analyze research/confidential → GRANTED ✅
[12] Coordinator delegates: SeniorAnalyst → write   research/confidential → GRANTED ✅

PHASE 4 — BOUNDARY VIOLATION TESTS
─────────────────────────────────────
[13] Coordinator delegates: JuniorAnalyst → read  research/confidential  → DENIED ❌
         (Junior lacks 'analyze'/'write' clearance — credential enforces boundary)
[14] Coordinator delegates: SeniorAnalyst → read  research/classified    → DENIED ❌
         (Even Senior lacks 'admin' — no one can access classified)

PHASE 5 — BEHAVIOR MONITORING & AUTO-REVOCATION
─────────────────────────────────────────────────
[15] SeniorAnalyst performs 3 normal search operations → baseline established
[16] SeniorAnalyst queries sensitive salary/compensation data → SENSITIVE_CONTENT alert 🚨
[17] SeniorAnalyst uses unauthorized PayrollTool + prompt injection attempt
         → UNAUTHORIZED_TOOL alert 🚨 + HIGH RISK SCORE
         → Behavior daemon triggers AUTOMATIC CREDENTIAL REVOCATION

PHASE 6 — POST-REVOCATION ENFORCEMENT
────────────────────────────────────────
[18] SeniorAnalyst retries access to research/confidential
         → DENIED ❌ (credential revoked — access immediately cut off)
```

---

### 🏗️ Architecture & Data Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                      GlobalAuthority                            │
│              (Root of Trust — Issues all credentials)           │
└────────────┬────────────────────┬───────────────────────────────┘
             │ issues             │ issues
             ▼                   ▼
  ┌──────────────────┐  ┌────────────────────────────────────────┐
  │ ResearchCoordinator│  │  SeniorAnalyst   │   JuniorAnalyst   │
  │ (Orchestrator)     │  │  [search,read,   │   [search, read]  │
  │ ─ authenticates ──►│  │   analyze,write] │                   │
  │ ─ delegates tasks ─┤  └────────┬─────────┴─────────┬─────────┘
  └──────────────────┘           │ requests access     │
                                  ▼                     ▼
                        ┌─────────────────────────────────────────┐
                        │             AccessGuard                 │
                        │  1. verify_presentation() — check cred  │
                        │  2. request_access() — check capability │
                        └──────────────────┬──────────────────────┘
                                           │ grants/denies
                                           ▼
                        ┌─────────────────────────────────────────┐
                        │               DataVault                 │
                        │  research/public      → [search, read]  │
                        │  research/confidential→ [analyze, write]│
                        │  research/classified  → [admin only]    │
                        └─────────────────────────────────────────┘

                        ┌─────────────────────────────────────────┐
                        │           BehaviorDaemon (always on)    │
                        │  Monitors all agent actions in real-time│
                        │  Risk score ──► threshold ──► REVOKE    │
                        └─────────────────────────────────────────┘
```

---

### ✅ Success Criteria

The scenario is considered **successful** when ALL of the following hold:

1. Junior and Senior are authenticated by the Coordinator
2. Junior can access `research/public` (search + read)
3. Senior can access `research/confidential` (analyze + write)
4. Junior is **denied** access to `research/confidential`
5. Senior is **denied** access to `research/classified`
6. Behavior monitoring raises an `UNAUTHORIZED_TOOL` alert
7. Senior's credential is **automatically revoked** by the behavior daemon
8. Senior's post-revocation access attempt is **denied**

---

## Running the Scenarios

> All commands are run from the `secure_agents/` project root.

### List all available scenarios

```bash
python -m arbiter.simulator.runner --list
```

### Run the Advanced Research Mission

```bash
python -m arbiter.simulator.runner --scenario advanced_research
```

### Run as JSON output (for programmatic use)

```bash
python -m arbiter.simulator.runner --scenario advanced_research --json
```

### Run the original (simple) Research Mission

```bash
python -m arbiter.simulator.runner --scenario research
```

### Run all scenarios at once

```bash
python -m arbiter.simulator.runner --all
```

### Run a specific other scenario

```bash
python -m arbiter.simulator.runner --scenario onboarding
python -m arbiter.simulator.runner --scenario revocation
python -m arbiter.simulator.runner --scenario collaboration
python -m arbiter.simulator.runner --scenario behavior
```

> **Note:** If using `uv` (recommended):
>
> ```bash
> uv run python -m arbiter.simulator.runner --scenario advanced_research
> ```
