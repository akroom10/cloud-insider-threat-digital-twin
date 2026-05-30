"""
twin_engine/digital_twin.py
=============================
Digital Twin Engine — creates an expected-behavior model per user and compares
it against observed activity to surface deviations.
"""

import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
#  Data classes
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class DigitalTwin:
    """Represents the expected (normal) behavioral model for one cloud user."""
    username: str
    role: str
    privilege_level: str

    # Time expectations
    normal_hours_start: int = 8
    normal_hours_end: int   = 18

    # Geographic / infra expectations
    home_region: str        = "ap-southeast-1"
    known_ips: list         = field(default_factory=list)

    # Service & action expectations
    expected_services: list = field(default_factory=list)
    expected_actions:  list = field(default_factory=list)

    # Meta
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    last_compared: Optional[str] = None


@dataclass
class Deviation:
    """Describes a single detected deviation from the digital twin baseline."""
    deviation_type:  str
    description:     str
    severity:        str   # "low" | "medium" | "high" | "critical"
    observed_value:  str
    expected_value:  str
    risk_contribution: int


@dataclass
class ComparisonResult:
    """Result of comparing one event (or a batch) against a DigitalTwin."""
    username:    str
    event_time:  str
    event_name:  str
    event_source: str
    deviations:  list[Deviation] = field(default_factory=list)
    total_risk_score: int = 0
    threat_level: str = "LOW"


# ─────────────────────────────────────────────────────────────────────────────
#  Digital Twin Engine
# ─────────────────────────────────────────────────────────────────────────────

class DigitalTwinEngine:
    """
    Instantiates DigitalTwin objects from stored profiles and runs
    continuous comparison against incoming log events.
    """

    # Risk weight table (mirrors settings.json but embedded as fallback)
    _WEIGHTS = {
        "unusual_login_hour":       20,
        "new_service_access":       25,
        "iam_modification":         40,
        "privilege_escalation":     50,
        "multiple_failed_logins":   15,
        "unusual_region":           30,
        "log_deletion":             45,
        "billing_access":           35,
        "new_key_creation":         25,
        "backdoor_user_creation":   60,
    }

    _THRESHOLDS = {"LOW": 0, "MEDIUM": 20, "HIGH": 40, "CRITICAL": 65}

    def __init__(self, profiles: dict[str, dict], config: dict):
        scoring_cfg = config.get("risk_scoring", {})
        self._WEIGHTS = scoring_cfg.get("weights", self._WEIGHTS)
        self._THRESHOLDS = scoring_cfg.get("thresholds", self._THRESHOLDS)
        self.twins: dict[str, DigitalTwin] = {}
        self._build_twins(profiles)

    # ------------------------------------------------------------------ #
    #  Build twins
    # ------------------------------------------------------------------ #

    def _build_twins(self, profiles: dict[str, dict]):
        for username, p in profiles.items():
            twin = DigitalTwin(
                username         = username,
                role             = p.get("role", "Unknown"),
                privilege_level  = p.get("privilege_level", "standard"),
                normal_hours_start = p.get("normal_hours_start", 8),
                normal_hours_end   = p.get("normal_hours_end", 18),
                home_region      = p.get("home_region", "ap-southeast-1"),
                known_ips        = p.get("top_ips", []),
                expected_services= p.get("expected_services", []),
                expected_actions = p.get("expected_actions", []),
            )
            self.twins[username] = twin
            logger.info(f"[Twin] Created digital twin for {username}")

    def get_twin(self, username: str) -> Optional[DigitalTwin]:
        return self.twins.get(username)

    def all_twins(self) -> dict[str, DigitalTwin]:
        return self.twins

    # ------------------------------------------------------------------ #
    #  Comparison engine
    # ------------------------------------------------------------------ #

    def compare(self, event: dict) -> Optional[ComparisonResult]:
        """
        Compare a single CloudTrail event against its user's DigitalTwin.
        Returns a ComparisonResult with detected deviations and a risk score.
        """
        username = event.get("_username", "unknown")
        twin = self.twins.get(username)

        if twin is None:
            logger.debug(f"[Twin] No twin found for {username} — skipping")
            return None

        parsed_time   = event.get("_parsed_time")
        event_source  = event.get("eventSource", "unknown")
        event_name    = event.get("eventName", "unknown")
        source_ip     = event.get("sourceIPAddress", "0.0.0.0")
        aws_region    = event.get("awsRegion", "unknown")
        error_code    = event.get("errorCode")

        result = ComparisonResult(
            username     = username,
            event_time   = event.get("eventTime", ""),
            event_name   = event_name,
            event_source = event_source,
        )

        deviations = []

        # ── 1. Unusual login hour ──────────────────────────────────────
        if parsed_time:
            hour = parsed_time.hour
            if not (twin.normal_hours_start <= hour < twin.normal_hours_end):
                deviations.append(Deviation(
                    deviation_type    = "unusual_login_hour",
                    description       = f"Activity at {hour:02d}:00 — outside normal window "
                                        f"{twin.normal_hours_start}:00–{twin.normal_hours_end}:00",
                    severity          = "high" if hour < 6 or hour >= 22 else "medium",
                    observed_value    = f"{hour:02d}:00",
                    expected_value    = f"{twin.normal_hours_start}:00–{twin.normal_hours_end}:00",
                    risk_contribution = self._WEIGHTS["unusual_login_hour"],
                ))

        # ── 2. New / unexpected service ────────────────────────────────
        if event_source not in twin.expected_services:
            deviations.append(Deviation(
                deviation_type    = "new_service_access",
                description       = f"Accessed {event_source} (not in baseline)",
                severity          = "medium",
                observed_value    = event_source,
                expected_value    = str(twin.expected_services),
                risk_contribution = self._WEIGHTS["new_service_access"],
            ))

        # ── 3. IAM modifications ───────────────────────────────────────
        iam_write_actions = {
            "CreatePolicy", "DeletePolicy", "AttachUserPolicy",
            "DetachUserPolicy", "PutUserPolicy", "UpdateAssumeRolePolicy",
            "CreateRole", "DeleteRole", "AddUserToGroup",
        }
        if event_source == "iam.amazonaws.com" and event_name in iam_write_actions:
            deviations.append(Deviation(
                deviation_type    = "iam_modification",
                description       = f"IAM write action: {event_name}",
                severity          = "high",
                observed_value    = event_name,
                expected_value    = "No IAM modifications",
                risk_contribution = self._WEIGHTS["iam_modification"],
            ))

        # ── 4. Privilege escalation ────────────────────────────────────
        escalation_actions = {"AttachUserPolicy", "CreatePolicy", "PutUserPolicy", "AddUserToGroup"}
        if event_name in escalation_actions and twin.privilege_level != "admin":
            deviations.append(Deviation(
                deviation_type    = "privilege_escalation",
                description       = f"Non-admin attempting privilege escalation via {event_name}",
                severity          = "critical",
                observed_value    = event_name,
                expected_value    = "standard user — no privilege escalation",
                risk_contribution = self._WEIGHTS["privilege_escalation"],
            ))

        # ── 5. Unusual region ──────────────────────────────────────────
        if aws_region != twin.home_region and aws_region not in ("", "unknown"):
            deviations.append(Deviation(
                deviation_type    = "unusual_region",
                description       = f"Activity from {aws_region} — home region is {twin.home_region}",
                severity          = "medium",
                observed_value    = aws_region,
                expected_value    = twin.home_region,
                risk_contribution = self._WEIGHTS["unusual_region"],
            ))

        # ── 6. CloudTrail deletion (cover-tracks indicator) ────────────
        if event_source == "cloudtrail.amazonaws.com" and "Delete" in event_name:
            deviations.append(Deviation(
                deviation_type    = "log_deletion",
                description       = f"Audit log manipulation detected: {event_name}",
                severity          = "critical",
                observed_value    = event_name,
                expected_value    = "No log deletion",
                risk_contribution = self._WEIGHTS["log_deletion"],
            ))

        # ── 7. Billing console access ──────────────────────────────────
        if event_source == "billing.amazonaws.com":
            deviations.append(Deviation(
                deviation_type    = "billing_access",
                description       = "Billing console accessed — unusual for this user",
                severity          = "high",
                observed_value    = "billing.amazonaws.com",
                expected_value    = "No billing access",
                risk_contribution = self._WEIGHTS["billing_access"],
            ))

        # ── 8. New access key creation ─────────────────────────────────
        if event_name == "CreateAccessKey":
            deviations.append(Deviation(
                deviation_type    = "new_key_creation",
                description       = "New AWS access key created — potential credential theft",
                severity          = "high",
                observed_value    = "CreateAccessKey",
                expected_value    = "No access key creation",
                risk_contribution = self._WEIGHTS["new_key_creation"],
            ))

        # ── 9. Backdoor / shadow user creation ────────────────────────
        if event_name == "CreateUser":
            req = event.get("requestParameters", {}) or {}
            new_user = req.get("userName", "")
            deviations.append(Deviation(
                deviation_type    = "backdoor_user_creation",
                description       = f"Suspicious IAM user created: '{new_user}'",
                severity          = "critical",
                observed_value    = new_user,
                expected_value    = "No user creation",
                risk_contribution = self._WEIGHTS["backdoor_user_creation"],
            ))

        # ── 10. Failed login ───────────────────────────────────────────
        if error_code and "fail" in str(error_code).lower():
            deviations.append(Deviation(
                deviation_type    = "multiple_failed_logins",
                description       = "Authentication failure detected",
                severity          = "low",
                observed_value    = str(error_code),
                expected_value    = "Successful authentication",
                risk_contribution = self._WEIGHTS["multiple_failed_logins"],
            ))

        # ── Accumulate risk score ──────────────────────────────────────
        # De-duplicate by type to avoid double-counting on same event
        seen_types: set[str] = set()
        unique_deviations = []
        for dev in deviations:
            if dev.deviation_type not in seen_types:
                seen_types.add(dev.deviation_type)
                unique_deviations.append(dev)

        result.deviations = unique_deviations
        result.total_risk_score = min(100, sum(d.risk_contribution for d in unique_deviations))
        result.threat_level = self._classify_threat(result.total_risk_score)

        twin.last_compared = datetime.utcnow().isoformat()
        return result

    def compare_all(self, records: list[dict]) -> list[ComparisonResult]:
        """Compare every event in a record list. Returns only anomalous results."""
        results = []
        for event in records:
            result = self.compare(event)
            if result and result.deviations:
                results.append(result)
        logger.info(f"[Twin] {len(results)} anomalous events detected from {len(records)} total")
        return results

    # ------------------------------------------------------------------ #
    #  Helpers
    # ------------------------------------------------------------------ #

    def _classify_threat(self, score: int) -> str:
        if score >= self._THRESHOLDS.get("CRITICAL", 85):
            return "CRITICAL"
        if score >= self._THRESHOLDS.get("HIGH", 65):
            return "HIGH"
        if score >= self._THRESHOLDS.get("MEDIUM", 40):
            return "MEDIUM"
        return "LOW"

    def twins_as_dict(self) -> dict:
        return {u: asdict(t) for u, t in self.twins.items()}


# --------------------------------------------------------------------------- #
#  CLI entry point
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    import sys, json
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from collector.cloudtrail_collector import CloudTrailCollector
    from profile_builder.baseline_engine import BaselineEngine

    with open("config/settings.json") as f:
        cfg = json.load(f)

    collector = CloudTrailCollector(cfg)
    records = collector.collect()

    baseline = BaselineEngine(cfg)
    profiles = baseline.build_profiles(records)

    engine = DigitalTwinEngine(profiles, cfg)
    anomalies = engine.compare_all(records)

    for r in anomalies:
        print(f"\n[{r.threat_level}] {r.username} @ {r.event_time}")
        print(f"  Event: {r.event_name} | Score: {r.total_risk_score}")
        for d in r.deviations:
            print(f"  ↳ {d.deviation_type}: {d.description} (+{d.risk_contribution})")
