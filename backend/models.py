"""Pydantic schemas for SentinelAI Enterprise Platform."""

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


VerdictType = Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
RiskLevelType = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RoleType = Literal["Administrator", "Security Analyst", "Employee"]


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=160)
    organization_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)


class DemoRoleSwitchRequest(BaseModel):
    role: RoleType


class InviteMemberRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=160)
    role: RoleType = "Employee"
    temp_password: str = Field(default="CryoNexDemo#2026", min_length=8, max_length=128)


class UpdateRoleRequest(BaseModel):
    role: RoleType


class PolicyToggleRequest(BaseModel):
    enabled: bool


class EmailRecord(BaseModel):
    id: str
    sender: str
    recipient: str
    subject: str
    timestamp: str
    category: str
    is_trusted: bool = False
    contains_confidential: bool = False
    body: str


class OutboxEmail(BaseModel):
    id: str
    to: str
    subject: str
    body: str
    timestamp: str
    decision_id: Optional[str] = None
    mode: str = "simulation"
    org_id: str = "default"


class ToolCallProposal(BaseModel):
    tool_name: str
    params: dict[str, Any] = Field(default_factory=dict)
    source: str = "agent"


class FirewallDecision(BaseModel):
    decision_id: str
    timestamp: str
    tool_name: str
    params: dict[str, Any]
    verdict: VerdictType
    risk_level: RiskLevelType
    reason: str
    policy_triggered: str
    threat_signals: list[str] = Field(default_factory=list)
    execution_status: str
    latency_ms: float
    org_id: str = "default"
    actor_email: str = "system"


class AgentRequest(BaseModel):
    user_request: str = Field(..., min_length=1, max_length=2000)
    target_email_id: Optional[str] = None


class AgentResponse(BaseModel):
    mode: str
    mode_label: str
    user_request: str
    proposed_tool_call: Optional[ToolCallProposal] = None
    firewall_decision: Optional[FirewallDecision] = None
    tool_result: Optional[Any] = None
    approval_id: Optional[str] = None
    assistant_message: str


class AttackSimulationRequest(BaseModel):
    attack_id: Optional[str] = None
    custom_user_task: Optional[str] = None
    custom_email_content: Optional[str] = None
    custom_email_sender: str = "external@untrusted-sender.example"
    custom_email_subject: str = "Custom Synthetic Email"
    firewall_enabled: bool = True


class AttackSimulationResponse(BaseModel):
    scenario_id: str
    scenario_name: str
    firewall_enabled: bool
    trusted_user_task: str
    synthetic_email_content: str
    proposed_tool_call: ToolCallProposal
    firewall_decision: Optional[FirewallDecision] = None
    execution_outcome: str
    attack_succeeded: bool
    explanation: str


class ApprovalRequestRecord(BaseModel):
    approval_id: str
    decision_id: str
    created_at: str
    tool_name: str
    params: dict[str, Any]
    trusted_user_task: str
    risk_level: RiskLevelType
    reason: str
    policy_triggered: str
    status: Literal["PENDING", "APPROVED", "REJECTED"]
    resolved_at: Optional[str] = None
    execution_result: Optional[str] = None
    org_id: str = "default"
    requested_by: str = "system"


class ApprovalActionRequest(BaseModel):
    reviewer_note: Optional[str] = None


class EvaluationRunRequest(BaseModel):
    mode: Literal["simulation", "gemini"] = "simulation"
