#!/usr/bin/env python3
"""
MiMo Compliance Checker - Compliance rules engine.
Defines configurable rules for transaction screening and risk assessment.
"""

import json
import re
import logging
from enum import Enum
from typing import Dict, List, Optional, Tuple, Callable, Any
from dataclasses import dataclass, field
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class RuleCategory(Enum):
    """Categories of compliance rules."""
    SANCTIONS = "sanctions"
    AML = "anti_money_laundering"
    CTF = "counter_terrorist_financing"
    FRAUD = "fraud_detection"
    KYC = "know_your_customer"
    JURISDICTION = "jurisdiction_risk"


class RuleSeverity(Enum):
    """Severity levels for rule violations."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Rule:
    """Defines a single compliance rule."""
    name: str
    category: RuleCategory
    severity: RuleSeverity
    description: str
    weight: float = 10.0
    enabled: bool = True
    condition_fn: Optional[Callable] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleResult:
    """Result of evaluating a rule against a transaction."""
    rule_name: str
    triggered: bool
    details: Dict[str, Any]
    timestamp: datetime = field(default_factory=datetime.utcnow)


class RuleEngine:
    """Evaluates transactions against a set of compliance rules."""

    def __init__(self, config_file: Optional[str] = None):
        self.rules: Dict[str, Rule] = {}
        self._load_default_rules()
        if config_file:
            self.load_rules_from_file(config_file)

    def _load_default_rules(self):
        """Load the default set of compliance rules."""
        defaults = [
            Rule(
                name="large_transaction",
                category=RuleCategory.AML,
                severity=RuleSeverity.HIGH,
                description="Transaction amount exceeds reporting threshold",
                weight=20.0,
                condition_fn=lambda tx: tx.amount >= 10000.0,
            ),
            Rule(
                name="very_large_transaction",
                category=RuleCategory.AML,
                severity=RuleSeverity.CRITICAL,
                description="Transaction amount exceeds enhanced review threshold",
                weight=35.0,
                condition_fn=lambda tx: tx.amount >= 50000.0,
            ),
            Rule(
                name="high_risk_network",
                category=RuleCategory.JURISDICTION,
                severity=RuleSeverity.MEDIUM,
                description="Transaction on a high-risk or privacy-focused network",
                weight=15.0,
                condition_fn=lambda tx: tx.network.lower() in ['tornado', 'monero', 'zcash', 'secret'],
            ),
            Rule(
                name="zero_address_receiver",
                category=RuleCategory.FRAUD,
                severity=RuleSeverity.MEDIUM,
                description="Transaction sent to zero/burn address",
                weight=10.0,
                condition_fn=lambda tx: tx.to_address.lower().startswith('0x0000') and len(set(tx.to_address.lower())) < 10,
            ),
            Rule(
                name="self_transfer",
                category=RuleCategory.FRAUD,
                severity=RuleSeverity.HIGH,
                description="Sender and receiver are the same address",
                weight=25.0,
                condition_fn=lambda tx: tx.from_address.lower() == tx.to_address.lower(),
            ),
            Rule(
                name="weekend_transaction",
                category=RuleCategory.AML,
                severity=RuleSeverity.LOW,
                description="Transaction occurred during weekend (higher fraud risk)",
                weight=5.0,
                condition_fn=lambda tx: tx.timestamp.weekday() >= 5,
            ),
            Rule(
                name="off_hours_transaction",
                category=RuleCategory.AML,
                severity=RuleSeverity.LOW,
                description="Transaction occurred between midnight and 5 AM (off-hours)",
                weight=5.0,
                condition_fn=lambda tx: 0 <= tx.timestamp.hour < 5,
            ),
            Rule(
                name="unusual_currency",
                category=RuleCategory.FRAUD,
                severity=RuleSeverity.MEDIUM,
                description="Transaction uses a less common or privacy-focused currency",
                weight=10.0,
                condition_fn=lambda tx: tx.currency.upper() in ['XMR', 'ZEC', 'DASH', 'BEAM', 'GRIN'],
            ),
        ]

        for rule in defaults:
            self.rules[rule.name] = rule
        logger.info(f"Loaded {len(self.rules)} default compliance rules")

    def add_rule(self, rule: Rule):
        """Add or update a compliance rule."""
        self.rules[rule.name] = rule
        logger.info(f"Rule added/updated: {rule.name} ({rule.category.value})")

    def remove_rule(self, rule_name: str) -> bool:
        """Remove a compliance rule by name."""
        if rule_name in self.rules:
            del self.rules[rule_name]
            logger.info(f"Rule removed: {rule_name}")
            return True
        return False

    def enable_rule(self, rule_name: str) -> bool:
        """Enable a compliance rule."""
        if rule_name in self.rules:
            self.rules[rule_name].enabled = True
            return True
        return False

    def disable_rule(self, rule_name: str) -> bool:
        """Disable a compliance rule."""
        if rule_name in self.rules:
            self.rules[rule_name].enabled = False
            return True
        return False

    def load_rules_from_file(self, filepath: str):
        """Load additional rules from a JSON configuration file."""
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
            for rule_data in data.get('rules', []):
                category = RuleCategory(rule_data.get('category', 'aml'))
                severity = RuleSeverity(rule_data.get('severity', 'medium'))
                rule = Rule(
                    name=rule_data['name'],
                    category=category,
                    severity=severity,
                    description=rule_data.get('description', ''),
                    weight=rule_data.get('weight', 10.0),
                    enabled=rule_data.get('enabled', True),
                    metadata=rule_data.get('metadata', {}),
                )
                self.rules[rule.name] = rule
            logger.info(f"Loaded rules from {filepath}")
        except FileNotFoundError:
            logger.warning(f"Rules config file {filepath} not found")
        except (json.JSONDecodeError, KeyError) as e:
            logger.error(f"Error loading rules from {filepath}: {e}")

    def evaluate(self, transaction) -> List[Tuple[str, bool, Dict[str, Any]]]:
        """Evaluate a transaction against all enabled rules."""
        results = []
        for rule_name, rule in self.rules.items():
            if not rule.enabled:
                continue

            triggered = False
            details = {
                'description': rule.description,
                'category': rule.category.value,
                'severity': rule.severity.value,
                'weight': rule.weight,
            }

            try:
                if rule.condition_fn:
                    triggered = bool(rule.condition_fn(transaction))
            except Exception as e:
                logger.error(f"Error evaluating rule {rule_name}: {e}")
                details['error'] = str(e)

            results.append((rule_name, triggered, details))

        return results

    def get_rules_summary(self) -> Dict[str, Any]:
        """Get summary of all configured rules."""
        by_category = {}
        by_severity = {}
        enabled_count = 0

        for rule in self.rules.values():
            cat = rule.category.value
            sev = rule.severity.value
            by_category[cat] = by_category.get(cat, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1
            if rule.enabled:
                enabled_count += 1

        return {
            'total_rules': len(self.rules),
            'enabled': enabled_count,
            'disabled': len(self.rules) - enabled_count,
            'by_category': by_category,
            'by_severity': by_severity,
        }


class AddressRiskScorer:
    """Calculates risk scores for addresses based on historical activity."""

    RISK_FACTORS = {
        'new_address': {'weight': 15.0, 'description': 'Address less than 30 days old'},
        'mixer_interaction': {'weight': 40.0, 'description': 'Interacted with known mixer/tumbler'},
        'darknet_market': {'weight': 50.0, 'description': 'Associated with darknet marketplace'},
        'ransomware': {'weight': 60.0, 'description': 'Linked to ransomware payments'},
        'gambling': {'weight': 20.0, 'description': 'Interaction with gambling platforms'},
        'exchange_unverified': {'weight': 10.0, 'description': 'Used unverified exchange'},
        'multiple_failures': {'weight': 25.0, 'description': 'Multiple failed transaction attempts'},
        'rapid_movement': {'weight': 30.0, 'description': 'Funds moved rapidly through address'},
    }

    def __init__(self):
        self.address_risk_cache: Dict[str, dict] = {}

    def score_address(self, address: str, risk_factors: List[str]) -> Dict[str, Any]:
        """Calculate risk score for an address given its risk factors."""
        total_score = 0.0
        applied_factors = []

        for factor in risk_factors:
            if factor in self.RISK_FACTORS:
                info = self.RISK_FACTORS[factor]
                total_score += info['weight']
                applied_factors.append({
                    'factor': factor,
                    'weight': info['weight'],
                    'description': info['description'],
                })

        total_score = min(total_score, 100.0)

        result = {
            'address': address,
            'risk_score': total_score,
            'risk_factors': applied_factors,
            'timestamp': datetime.utcnow().isoformat(),
        }

        self.address_risk_cache[address.lower()] = result
        return result

    def get_cached_score(self, address: str) -> Optional[Dict[str, Any]]:
        """Get cached risk score for an address."""
        return self.address_risk_cache.get(address.lower())
