from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


class CheckFinding(BaseModel):
    name: str
    passed: bool
    severity: str
    summary: str
    remediation_snippet: Optional[str] = None


class TlsSummary(BaseModel):
    ok: bool = False
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    certificate_subject: Optional[str] = None
    certificate_issuer: Optional[str] = None
    certificate_expires_at: Optional[str] = None
    days_until_expiry: Optional[int] = None
    hostname_matches: Optional[bool] = None
    error: Optional[str] = None


class CookieFinding(BaseModel):
    name: str
    secure: bool = False
    httponly: bool = False
    samesite: Optional[str] = None
    issues: List[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    target_url: str
    normalized_url: str
    grade: str
    score: int
    headers: List[CheckFinding] = Field(default_factory=list)
    cookies: List[CookieFinding] = Field(default_factory=list)
    tls: Optional[TlsSummary] = None
    warnings: List[str] = Field(default_factory=list)
