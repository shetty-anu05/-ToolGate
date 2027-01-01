from pydantic import BaseModel, Field


class ToolRequest(BaseModel):
    agent_name: str = Field(default="research-agent", min_length=1, max_length=100)
    user_id: str = Field(default="demo-user", min_length=1, max_length=100)

    task_id: str = Field(default="task-001", min_length=1, max_length=100)
    task_description: str = Field(
        default="Read and process approved research data",
        min_length=1,
        max_length=500
    )
    task_scope: str = Field(
        default="research",
        min_length=1,
        max_length=100
    )

    tool_name: str = Field(min_length=1, max_length=100)
    action: str = Field(min_length=1, max_length=100)
    resource: str = Field(min_length=1, max_length=255)
    parameters: dict = Field(default_factory=dict)

    # Evaluate authorization without executing the requested tool.
    dry_run: bool = False


class ApprovalDecision(BaseModel):
    decision: str = Field(pattern="^(APPROVE|REJECT)$")


class ToolResponse(BaseModel):
    decision: str
    reason: str
    result: dict | None = None