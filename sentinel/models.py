from pydantic import BaseModel, ConfigDict, Field


class ErrorReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=2000)
    stack: str | None = Field(default=None, max_length=16000)
    url: str | None = Field(default=None, max_length=2048)
    environment: str | None = Field(default=None, max_length=80)
    release: str | None = Field(default=None, max_length=120)


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: str = Field(pattern="^(approve|reject)$")


class ApprovalToken(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=20, max_length=128)
