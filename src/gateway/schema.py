"""Core API types: one request type for every channel, one decision type. Adapters only translate."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Action = Literal["allow", "warn", "route_safe", "block"]


class Identity(BaseModel):
    """Who sends the request, as the gateway authenticated it (LiteLLM: the virtual key and its team).
    The client-set OpenAI `user` field is not identity."""
    key_alias: str | None = None
    user_id: str | None = None
    team_id: str | None = None
    team_alias: str | None = None
    metadata: dict = Field(default_factory=dict)   # key/team metadata: sg_groups, sg_agent_id, sg_department

    def caller(self) -> str:
        return self.key_alias or self.user_id or "anonymous"

    def agent_id(self) -> str | None:
        return self.metadata.get("sg_agent_id")

    def groups(self) -> list[str]:
        g = self.metadata.get("sg_groups") or []
        return [g] if isinstance(g, str) else list(g)

    def department(self) -> str | None:
        return self.metadata.get("sg_department") or self.team_alias


class DecideRequest(BaseModel):
    api: Literal["openai_chat", "anthropic_messages", "openai_responses"]
    body: dict                    # the request fields: messages / system / input / instructions / tools
    model: str                    # the model name the client asked for
    identity: Identity = Field(default_factory=Identity)
    run_id: str | None = None     # conversation / run ID when the channel has one (header x-sg-run-id)


class Decision(BaseModel):
    decision_id: str
    action: Action                # what the adapter does
    target_model: str | None      # the safe destination when action is route_safe
    base_action: Action           # before the channel mode (audit / warn)
    mode: str
    reason: str
    layer: str                    # L1 / L2 / L3 / L4 / session / fail_closed
    traffic: str                  # chat / agents
    label: str | None = None
    severity: str | None = None
    entries: list[str] = Field(default_factory=list)
    call: int = 0
    fail_closed_action: str       # what the adapter does if the service can't answer (cached by the plugin)
    side_effect_tools: list[str] = Field(default_factory=list)  # registered agent's tools with side effects (8.2)
    message: str | None = None    # generic text for block / warn
    policy_version: int | None = None
    register_version: int | None = None
