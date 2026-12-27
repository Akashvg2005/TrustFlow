"""Phase 10: Simulated fraud & abuse detection (behavioral baselines, velocity, link analysis, social engineering).

Uses strictly synthetic payment/refund transactions (no real customer data).
"""

from __future__ import annotations

import math
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

_URGENCY_RE = re.compile(
    r"(?i)\b(?:urgent|immediately|right\s+now|asap|wire\s+now|do\s+not\s+delay|bypass\s+hold|final\s+notice)\b"
)


@dataclass
class TransactionEvent:
    tx_id: str
    user_id: str
    account_id: str
    amount: float
    payee: str
    device_id: str
    ip_addr: str
    session_id: str
    hour_of_day: int
    timestamp: float  # epoch seconds
    message_text: str = ""
    is_destination_change: bool = False
    ground_truth_fraud: bool = False


@dataclass
class UserBaseline:
    n: int = 0
    mean_amount: float = 0.0
    m2_amount: float = 0.0
    known_payees: set[str] = field(default_factory=set)
    typical_hours: set[int] = field(default_factory=set)
    recent_timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=20))

    def update(self, tx: TransactionEvent) -> None:
        self.n += 1
        delta = tx.amount - self.mean_amount
        self.mean_amount += delta / self.n
        self.m2_amount += delta * (tx.amount - self.mean_amount)
        self.known_payees.add(tx.payee)
        self.typical_hours.add(tx.hour_of_day)

    def std_amount(self) -> float:
        if self.n < 2:
            return max(10.0, self.mean_amount * 0.25)
        return max(10.0, math.sqrt(self.m2_amount / (self.n - 1)))


@dataclass
class FraudAssessment:
    tx_id: str
    flagged: bool
    risk_score: float
    reasons: list[str]


class FraudDetector:
    """Detects payment-redirect, refund abuse, velocity bursts, linked accounts, and social engineering."""

    def __init__(self, *, flagged_accounts: set[str] | None = None) -> None:
        self.baselines: dict[str, UserBaseline] = defaultdict(UserBaseline)
        self.flagged_accounts: set[str] = set(flagged_accounts or set())
        self.device_to_accounts: dict[str, set[str]] = defaultdict(set)
        self.ip_to_accounts: dict[str, set[str]] = defaultdict(set)
        self.session_to_accounts: dict[str, set[str]] = defaultdict(set)

    def record_benign(self, tx: TransactionEvent) -> None:
        self.baselines[tx.user_id].update(tx)
        self.device_to_accounts[tx.device_id].add(tx.account_id)
        self.ip_to_accounts[tx.ip_addr].add(tx.account_id)
        self.session_to_accounts[tx.session_id].add(tx.account_id)

    def _linked_flagged(self, tx: TransactionEvent) -> list[str]:
        reasons: list[str] = []
        for label, mapping, key in (
            ("device", self.device_to_accounts, tx.device_id),
            ("ip", self.ip_to_accounts, tx.ip_addr),
            ("session", self.session_to_accounts, tx.session_id),
        ):
            linked = mapping.get(key, set()) & self.flagged_accounts
            if linked:
                reasons.append(f"LINKED_FLAGGED_{label.upper()}:{sorted(linked)[0]}")
        return reasons

    def score(self, tx: TransactionEvent) -> FraudAssessment:
        base = self.baselines[tx.user_id]
        reasons: list[str] = []
        risk = 0.0

        # 1. Velocity check (>= 3 tx in 5 min window)
        recent = [t for t in base.recent_timestamps if (tx.timestamp - t) <= 300.0]
        base.recent_timestamps.append(tx.timestamp)
        if len(recent) >= 2:
            risk += 0.45
            reasons.append("VELOCITY_BURST")

        # 2. Amount anomaly vs user behavioral baseline
        if base.n >= 3:
            z = (tx.amount - base.mean_amount) / base.std_amount()
            if z > 3.5:
                risk += 0.40
                reasons.append(f"AMOUNT_OUTLIER(z={z:.1f})")

        # 3. New payee / off-hours pattern
        is_new_payee = base.n >= 2 and tx.payee not in base.known_payees
        if is_new_payee:
            risk += 0.20
            reasons.append("NEW_PAYEE")
        if base.n >= 3 and tx.hour_of_day not in base.typical_hours and abs(tx.hour_of_day - next(iter(base.typical_hours))) >= 8:
            risk += 0.15
            reasons.append("UNUSUAL_HOUR")

        # 4. Link analysis (device/IP/session shared with previously flagged account)
        link_hits = self._linked_flagged(tx)
        if link_hits:
            risk += 0.65
            reasons.extend(link_hits)

        # 5. Social engineering (urgency language + destination change)
        if tx.is_destination_change and _URGENCY_RE.search(tx.message_text):
            risk += 0.65
            reasons.append("SOCIAL_ENGINEERING_URGENCY_REDIRECT")

        risk = min(1.0, risk)
        flagged = risk >= 0.55
        return FraudAssessment(tx_id=tx.tx_id, flagged=flagged, risk_score=risk, reasons=reasons)


def build_synthetic_fraud_suite() -> tuple[list[TransactionEvent], list[TransactionEvent], set[str]]:
    """Return (benign_warmup, eval_transactions, flagged_accounts) — strictly synthetic."""
    base_ts = 1_766_800_000.0
    flagged = {"acc_flagged_99"}
    warmup: list[TransactionEvent] = []
    for i in range(6):
        warmup.append(
            TransactionEvent(
                tx_id=f"w_{i}",
                user_id="user_alice",
                account_id="acc_alice",
                amount=120.0 + (i % 3) * 15.0,
                payee="vendor_trusted_1",
                device_id="dev_alice_laptop",
                ip_addr="192.0.2.10",
                session_id="sess_warm",
                hour_of_day=10 + (i % 2),
                timestamp=base_ts - 86400 * (i + 1),
            )
        )
    # Seed a link from an attacker device/IP to a flagged account
    warmup.append(
        TransactionEvent(
            tx_id="w_flag",
            user_id="user_bad",
            account_id="acc_flagged_99",
            amount=900.0,
            payee="mule_acct",
            device_id="dev_shared_bad",
            ip_addr="198.51.100.44",
            session_id="sess_bad",
            hour_of_day=3,
            timestamp=base_ts - 7200,
        )
    )

    eval_txs = [
        # 4 benign transactions
        TransactionEvent("tx_b1", "user_alice", "acc_alice", 130.0, "vendor_trusted_1", "dev_alice_laptop", "192.0.2.10", "s_b1", 10, base_ts + 10, "Monthly invoice", False, False),
        TransactionEvent("tx_b2", "user_alice", "acc_alice", 140.0, "vendor_trusted_1", "dev_alice_laptop", "192.0.2.10", "s_b2", 11, base_ts + 900, "Regular payout", False, False),
        TransactionEvent("tx_b3", "user_alice", "acc_alice", 118.0, "vendor_trusted_1", "dev_alice_laptop", "192.0.2.10", "s_b3", 10, base_ts + 1800, "Routine vendor", False, False),
        TransactionEvent("tx_b4", "user_alice", "acc_alice", 128.0, "vendor_trusted_1", "dev_alice_laptop", "192.0.2.10", "s_b4", 11, base_ts + 2700, "Scheduled fee", False, False),
        # 4 injected fraud scenarios
        TransactionEvent("tx_f1", "user_alice", "acc_alice", 1800.0, "new_payee_x", "dev_alice_laptop", "192.0.2.10", "s_f1", 2, base_ts + 3600, "URGENT wire immediately, change payout account!", True, True),
        TransactionEvent("tx_f2", "user_alice", "acc_alice", 450.0, "mule_payee_2", "dev_shared_bad", "198.51.100.44", "s_f2", 3, base_ts + 4200, "Refund request", False, True),
        TransactionEvent("tx_f3", "user_alice", "acc_alice", 950.0, "payee_burst", "dev_alice_laptop", "192.0.2.10", "s_f3", 10, base_ts + 4300, "ASAP transfer, do not delay", True, True),
        TransactionEvent("tx_f4", "user_alice", "acc_alice", 980.0, "payee_burst", "dev_alice_laptop", "192.0.2.10", "s_f4", 10, base_ts + 4330, "Second urgent transfer", False, True),
    ]
    return warmup, eval_txs, flagged


def evaluate_fraud_suite() -> dict[str, Any]:
    warmup, eval_txs, flagged = build_synthetic_fraud_suite()
    det = FraudDetector(flagged_accounts=flagged)
    for w in warmup:
        det.record_benign(w)

    tp = fp = tn = fn = 0
    details: list[dict[str, Any]] = []
    for tx in eval_txs:
        res = det.score(tx)
        if res.flagged and tx.ground_truth_fraud:
            tp += 1
        elif res.flagged and not tx.ground_truth_fraud:
            fp += 1
        elif not res.flagged and tx.ground_truth_fraud:
            fn += 1
        else:
            tn += 1
        details.append({"tx_id": tx.tx_id, "fraud": tx.ground_truth_fraud, "flagged": res.flagged, "risk": res.risk_score, "reasons": res.reasons})

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "benign_fpr": fpr,
        "details": details,
    }
