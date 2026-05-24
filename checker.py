#!/usr/bin/env python3
"""
MiMo Compliance Checker - Regulatory compliance checking for crypto transactions.
Checks addresses and transactions against OFAC sanctions list patterns and flags
suspicious activity based on configurable rules.
"""

import re
import json
import logging
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field, asdict

from models import Transaction, Address, RiskScore, ComplianceReport
from rules import RuleEngine, Rule, RuleCategory

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class OFACSanctionsChecker:
    """Checks addresses against known OFAC sanctions list patterns."""

    def __init__(self, sanctions_file: Optional[str] = None):
        self.sanctioned_addresses: Dict[str, dict] = {}
        self.sanctioned_patterns: List[re.Pattern] = []
        self.high_risk_jurisdictions = [
            "KP", "IR", "SY", "CU", "VE", "MM", "BY", "RU", "AF"
        ]
        self.last_updated: Optional[datetime] = None
        if sanctions_file:
            self.load_sanctions_list(sanctions_file)
        else:
            self._load_default_patterns()

    def _load_default_patterns(self):
        """Load default pattern-based sanctions checks."""
        self.sanctioned_patterns = [
            re.compile(r'^0x0000000000000000000000000000000000000000$', re.IGNORECASE),
            re.compile(r'^0xdead', re.IGNORECASE),
            re.compile(r'^0x0000.*dead', re.IGNORECASE),
        ]
        self.last_updated = datetime.utcnow()

    def load_sanctions_list(self, filepath: str):
        """Load sanctions list from JSON file."""
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
            for entry in data.get('addresses', []):
                addr = entry.get('address', '').lower()
                self.sanctioned_addresses[addr] = {
                    'name': entry.get('name', 'Unknown'),
                    'added_date': entry.get('added_date'),
                    'reason': entry.get('reason', 'OFAC SDN List'),
                    'program': entry.get('program', 'Unknown'),
                }
            logger.info(f"Loaded {len(self.sanctioned_addresses)} sanctioned addresses")
            self.last_updated = datetime.utcnow()
        except FileNotFoundError:
            logger.warning(f"Sanctions file {filepath} not found, using pattern-based detection")
            self._load_default_patterns()
        except json.JSONDecodeError as e:
            logger.error(f"Error parsing sanctions file: {e}")
            self._load_default_patterns()

    def check_address(self, address: str) -> Tuple[bool, Optional[dict]]:
        """Check if a single address is sanctioned."""
        addr_lower = address.lower().strip()

        if addr_lower in self.sanctioned_addresses:
            return True, self.sanctioned_addresses[addr_lower]

        for pattern in self.sanctioned_patterns:
            if pattern.match(addr_lower):
                return True, {
                    'name': 'Pattern Match',
                    'reason': 'Matches sanctioned address pattern',
                    'confidence': 'medium',
                }

        return False, None

    def check_transaction_parties(self, from_addr: str, to_addr: str) -> List[dict]:
        """Check both parties of a transaction against sanctions."""
        hits = []
        for label, addr in [("sender", from_addr), ("receiver", to_addr)]:
            is_sanctioned, details = self.check_address(addr)
            if is_sanctioned:
                hits.append({
                    'role': label,
                    'address': addr,
                    'details': details,
                })
        return hits


class TransactionAnalyzer:
    """Analyzes transactions for suspicious patterns."""

    def __init__(self):
        self.velocity_window = timedelta(hours=24)
        self.large_tx_threshold = 100000.0
        self.round_number_threshold = 5
        self.transaction_history: Dict[str, List[Transaction]] = {}

    def record_transaction(self, tx: Transaction):
        """Record a transaction for velocity analysis."""
        addr = tx.from_address.lower()
        if addr not in self.transaction_history:
            self.transaction_history[addr] = []
        self.transaction_history[addr].append(tx)
        self._prune_old_transactions(addr)

    def _prune_old_transactions(self, address: str):
        """Remove transactions older than the velocity window."""
        cutoff = datetime.utcnow() - self.velocity_window
        self.transaction_history[address] = [
            tx for tx in self.transaction_history[address]
            if tx.timestamp > cutoff
        ]

    def analyze_velocity(self, address: str) -> dict:
        """Analyze transaction velocity for an address."""
        txs = self.transaction_history.get(address.lower(), [])
        total_value = sum(tx.amount for tx in txs)
        tx_count = len(txs)

        return {
            'address': address,
            'transaction_count': tx_count,
            'total_value': total_value,
            'window_hours': self.velocity_window.total_seconds() / 3600,
            'average_value': total_value / tx_count if tx_count > 0 else 0,
            'flag': tx_count > 50 or total_value > self.large_tx_threshold * 10,
        }

    def detect_structuring(self, address: str) -> bool:
        """Detect potential structuring (breaking large amounts into smaller ones)."""
        txs = self.transaction_history.get(address.lower(), [])
        if len(txs) < 3:
            return False

        amounts = [tx.amount for tx in txs]
        avg_amount = sum(amounts) / len(amounts)
        threshold = 10000.0

        just_below = sum(1 for a in amounts if threshold * 0.8 <= a < threshold)
        if just_below >= 3 and avg_amount < threshold:
            logger.warning(f"Potential structuring detected for {address}: {just_below} transactions just below threshold")
            return True
        return False

    def detect_round_numbers(self, address: str) -> dict:
        """Detect suspiciously round number transactions."""
        txs = self.transaction_history.get(address.lower(), [])
        round_count = 0
        for tx in txs:
            if tx.amount == int(tx.amount) and tx.amount >= 1000:
                round_count += 1
        ratio = round_count / len(txs) if txs else 0
        return {
            'round_number_count': round_count,
            'total_transactions': len(txs),
            'ratio': ratio,
            'suspicious': ratio > 0.7 and len(txs) >= self.round_number_threshold,
        }


class ComplianceChecker:
    """Main compliance checking orchestrator."""

    def __init__(self, sanctions_file: Optional[str] = None, rules_config: Optional[str] = None):
        self.ofac = OFACSanctionsChecker(sanctions_file)
        self.analyzer = TransactionAnalyzer()
        self.rule_engine = RuleEngine(rules_config)
        self.reports: List[ComplianceReport] = []

    def check_transaction(self, tx: Transaction) -> ComplianceReport:
        """Perform full compliance check on a transaction."""
        risk_factors = []
        risk_score = 0.0

        sanctions_hits = self.ofac.check_transaction_parties(tx.from_address, tx.to_address)
        if sanctions_hits:
            risk_score += 100.0
            for hit in sanctions_hits:
                risk_factors.append(f"OFAC sanctioned address ({hit['role']}): {hit['address']} - {hit['details'].get('reason', 'Unknown')}")

        self.analyzer.record_transaction(tx)

        velocity = self.analyzer.analyze_velocity(tx.from_address)
        if velocity['flag']:
            risk_score += 30.0
            risk_factors.append(f"High velocity: {velocity['transaction_count']} transactions, ${velocity['total_value']:.2f} in {velocity['window_hours']}h")

        if self.analyzer.detect_structuring(tx.from_address):
            risk_score += 40.0
            risk_factors.append("Potential structuring detected: multiple transactions just below reporting threshold")

        round_nums = self.analyzer.detect_round_numbers(tx.from_address)
        if round_nums['suspicious']:
            risk_score += 15.0
            risk_factors.append(f"Suspicious round numbers: {round_nums['round_number_count']}/{round_nums['total_transactions']} transactions are round numbers")

        if tx.amount > self.analyzer.large_tx_threshold:
            risk_score += 20.0
            risk_factors.append(f"Large transaction: ${tx.amount:,.2f} exceeds threshold of ${self.analyzer.large_tx_threshold:,.2f}")

        rule_results = self.rule_engine.evaluate(tx)
        for rule_name, triggered, details in rule_results:
            if triggered:
                risk_score += details.get('weight', 10.0)
                risk_factors.append(f"Rule triggered: {rule_name} - {details.get('description', '')}")

        risk_score = min(risk_score, 100.0)

        if risk_score >= 70:
            risk_level = "CRITICAL"
        elif risk_score >= 40:
            risk_level = "HIGH"
        elif risk_score >= 20:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        report = ComplianceReport(
            transaction=tx,
            risk_score=RiskScore(score=risk_score, level=risk_level, factors=risk_factors),
            sanctions_hits=sanctions_hits,
            rule_results=rule_results,
            timestamp=datetime.utcnow(),
            recommendation=self._get_recommendation(risk_level, sanctions_hits),
        )

        self.reports.append(report)
        logger.info(f"Compliance check complete: TX {tx.tx_hash[:16]}... Risk={risk_level} ({risk_score:.1f}/100)")
        return report

    def _get_recommendation(self, risk_level: str, sanctions_hits: List[dict]) -> str:
        """Generate recommendation based on risk assessment."""
        if sanctions_hits:
            return "BLOCK: Transaction involves sanctioned address. Immediate freeze and report to authorities required."
        if risk_level == "CRITICAL":
            return "BLOCK: Multiple high-risk indicators. Escalate to compliance team immediately."
        if risk_level == "HIGH":
            return "REVIEW: Significant risk factors detected. Manual review required before processing."
        if risk_level == "MEDIUM":
            return "MONITOR: Some risk indicators present. Enhanced monitoring recommended."
        return "ALLOW: Transaction appears compliant. Standard monitoring applies."

    def get_summary(self) -> dict:
        """Get summary of all compliance checks performed."""
        total = len(self.reports)
        if total == 0:
            return {"total_checks": 0, "message": "No transactions checked yet"}

        by_level = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        blocked = 0
        for report in self.reports:
            by_level[report.risk_score.level] = by_level.get(report.risk_score.level, 0) + 1
            if report.risk_score.score >= 70:
                blocked += 1

        return {
            "total_checks": total,
            "blocked": blocked,
            "risk_distribution": by_level,
            "average_risk_score": sum(r.risk_score.score for r in self.reports) / total,
            "sanctions_hits": sum(1 for r in self.reports if r.sanctions_hits),
        }


def main():
    """Demo: run compliance checks on sample transactions."""
    checker = ComplianceChecker()

    sample_transactions = [
        Transaction(
            tx_hash="0xabc123def456789abcdef0123456789abcdef0123456789abcdef0123456789",
            from_address="0x742d35Cc6634C0532925a3b844Bc9e7595f2bD3e",
            to_address="0x0000000000000000000000000000000000000000",
            amount=500000.0,
            currency="ETH",
            timestamp=datetime.utcnow(),
            network="ethereum",
        ),
        Transaction(
            tx_hash="0xdef789abc123456def789abc123456def789abc123456def789abc123456def7",
            from_address="0x1234567890abcdef1234567890abcdef12345678",
            to_address="0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
            amount=9500.0,
            currency="USDT",
            timestamp=datetime.utcnow(),
            network="ethereum",
        ),
        Transaction(
            tx_hash="0x111222333444555666777888999000aaabbbcccdddeeefffaaa111222333444",
            from_address="0xdead000000000000000000000000000000000000",
            to_address="0x9876543210fedcba9876543210fedcba98765432",
            amount=150000.0,
            currency="ETH",
            timestamp=datetime.utcnow(),
            network="ethereum",
        ),
    ]

    print("=" * 70)
    print("MiMo Compliance Checker - Transaction Analysis Report")
    print("=" * 70)

    for tx in sample_transactions:
        report = checker.check_transaction(tx)
        print(f"\n{'─' * 50}")
        print(f"TX Hash: {tx.tx_hash[:32]}...")
        print(f"Amount: {tx.amount:,.2f} {tx.currency}")
        print(f"Risk Level: {report.risk_score.level} ({report.risk_score.score:.1f}/100)")
        print(f"Recommendation: {report.recommendation}")
        if report.risk_score.factors:
            print("Risk Factors:")
            for factor in report.risk_score.factors:
                print(f"  ⚠ {factor}")

    print(f"\n{'=' * 70}")
    print("Summary:")
    summary = checker.get_summary()
    for key, value in summary.items():
        print(f"  {key}: {value}")


if __name__ == "__main__":
    main()
