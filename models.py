#!/usr/bin/env python3
"""
MiMo Compliance Checker - Data models for transactions and compliance results.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Any


@dataclass
class Transaction:
    """Represents a cryptocurrency transaction."""
    tx_hash: str
    from_address: str
    to_address: str
    amount: float
    currency: str
    timestamp: datetime
    network: str = "ethereum"
    gas_used: Optional[float] = None
    gas_price: Optional[float] = None
    block_number: Optional[int] = None
    confirmations: int = 0
    status: str = "confirmed"
    memo: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'tx_hash': self.tx_hash,
            'from_address': self.from_address,
            'to_address': self.to_address,
            'amount': self.amount,
            'currency': self.currency,
            'timestamp': self.timestamp.isoformat(),
            'network': self.network,
            'gas_used': self.gas_used,
            'gas_price': self.gas_price,
            'block_number': self.block_number,
            'confirmations': self.confirmations,
            'status': self.status,
            'memo': self.memo,
        }


@dataclass
class Address:
    """Represents a blockchain address with associated metadata."""
    address: str
    network: str = "ethereum"
    label: Optional[str] = None
    entity: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    total_transactions: int = 0
    total_volume: float = 0.0
    is_contract: bool = False
    tags: List[str] = field(default_factory=list)
    risk_factors: List[str] = field(default_factory=list)
    notes: str = ""

    def add_tag(self, tag: str):
        if tag not in self.tags:
            self.tags.append(tag)

    def add_risk_factor(self, factor: str):
        if factor not in self.risk_factors:
            self.risk_factors.append(factor)


@dataclass
class RiskScore:
    """Risk assessment score for a transaction or address."""
    score: float
    level: str
    factors: List[str] = field(default_factory=list)
    confidence: float = 0.0
    model_version: str = "1.0"

    def is_high_risk(self) -> bool:
        return self.score >= 40.0

    def is_critical(self) -> bool:
        return self.score >= 70.0


@dataclass
class ComplianceReport:
    """Full compliance check report for a transaction."""
    transaction: Transaction
    risk_score: RiskScore
    sanctions_hits: List[dict] = field(default_factory=list)
    rule_results: List[tuple] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    reviewer: Optional[str] = None
    review_notes: str = ""
    status: str = "pending"
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            'transaction': self.transaction.to_dict(),
            'risk_score': {
                'score': self.risk_score.score,
                'level': self.risk_score.level,
                'factors': self.risk_score.factors,
            },
            'sanctions_hits': self.sanctions_hits,
            'timestamp': self.timestamp.isoformat(),
            'status': self.status,
            'recommendation': self.recommendation,
        }

    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, default=str)


@dataclass
class WatchlistEntry:
    """Entry in the compliance watchlist."""
    address: str
    reason: str
    added_by: str
    added_date: datetime = field(default_factory=datetime.utcnow)
    expiry_date: Optional[datetime] = None
    severity: str = "medium"
    tags: List[str] = field(default_factory=list)
    notes: str = ""
    active: bool = True

    def is_expired(self) -> bool:
        if self.expiry_date is None:
            return False
        return datetime.utcnow() > self.expiry_date


@dataclass
class AuditLogEntry:
    """Audit log entry for compliance actions."""
    action: str
    actor: str
    target: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    details: Dict[str, Any] = field(default_factory=dict)
    ip_address: Optional[str] = None
    session_id: Optional[str] = None
