"""
detection_engine/risk_scoring.py
===================================
Risk Scoring Engine — aggregates per-event scores into per-user threat summaries
and generates structured alerts.
"""

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


@dataclass
class UserRiskSummary:
    """Aggregated risk picture for one user across all their events."""
    username:       str
    threat_level:   str
    composite_score: int
    event_count:    int
    anomaly_count:  int
    top_deviations: list  = field(default_factory=list)
    flagged_events: list  = field(default_factory=list)
    assessed_at:    str   = field(default_factory=lambda: datetime.utcnow().isoformat())


class RiskScoringEngine:
    """
    Takes ComparisonResult objects from the DigitalTwinEngine and produces:
      - Per-user composite risk scores
      - Threat level classification
      - Alert payloads ready for display or export
    """

    THREAT_ICONS = {
        "LOW":      "🟢",
        "MEDIUM":   "🟡",
        "HIGH":     "🔴",
        "CRITICAL": "⛔",
    }

    def __init__(self, config: dict):
        self.config = config
        thresholds = config.get("risk_scoring", {}).get("thresholds", {})
        self.THRESHOLDS = {
            "LOW":      thresholds.get("LOW", 20),
            "MEDIUM":   thresholds.get("MEDIUM", 40),
            "HIGH":     thresholds.get("HIGH", 65),
            "CRITICAL": thresholds.get("CRITICAL", 85),
        }

    # ------------------------------------------------------------------ #
    #  Aggregate scores
    # ------------------------------------------------------------------ #

    def aggregate(self, comparison_results) -> dict[str, UserRiskSummary]:
        """
        Group ComparisonResults by user and compute composite scores.
        comparison_results: list[ComparisonResult]
        """
        by_user: dict[str, list] = defaultdict(list)
        for r in comparison_results:
            by_user[r.username].append(r)

        summaries = {}
        for username, results in by_user.items():
            summary = self._compute_summary(username, results)
            summaries[username] = summary
            logger.info(
                f"[Risk] {username}: {summary.threat_level} "
                f"(score={summary.composite_score}, anomalies={summary.anomaly_count})"
            )

        return summaries

    def _compute_summary(self, username: str, results: list) -> UserRiskSummary:
        # Composite = average of top-3 event scores to avoid inflation from many minor events
        scores = sorted([r.total_risk_score for r in results], reverse=True)
        composite = int(sum(scores[:3]) / min(len(scores[:3]), 3)) if scores else 0

        # Count deviation types across all events
        deviation_counter: dict[str, int] = defaultdict(int)
        flagged = []

        for r in results:
            if r.total_risk_score > 0:
                flagged.append({
                    "event_time":   r.event_time,
                    "event_name":   r.event_name,
                    "event_source": r.event_source,
                    "risk_score":   r.total_risk_score,
                    "threat_level": r.threat_level,
                    "deviations":   [d.deviation_type for d in r.deviations],
                })
            for d in r.deviations:
                deviation_counter[d.deviation_type] += 1

        top_deviations = sorted(deviation_counter.items(), key=lambda x: x[1], reverse=True)[:5]

        return UserRiskSummary(
            username        = username,
            threat_level    = self._classify(composite),
            composite_score = composite,
            event_count     = len(results),
            anomaly_count   = len([r for r in results if r.deviations]),
            top_deviations  = [{"type": t, "count": c} for t, c in top_deviations],
            flagged_events  = sorted(flagged, key=lambda x: x["risk_score"], reverse=True)[:10],
        )

    def _classify(self, score: int) -> str:
        if score >= self.THRESHOLDS["CRITICAL"]:
            return "CRITICAL"
        if score >= self.THRESHOLDS["HIGH"]:
            return "HIGH"
        if score >= self.THRESHOLDS["MEDIUM"]:
            return "MEDIUM"
        return "LOW"

    # ------------------------------------------------------------------ #
    #  Alert generation
    # ------------------------------------------------------------------ #

    def generate_alerts(self, summaries: dict[str, UserRiskSummary]) -> list[dict]:
        """Generate structured alert objects for HIGH and CRITICAL users."""
        alerts = []
        for username, summary in summaries.items():
            if summary.threat_level in ("HIGH", "CRITICAL"):
                alert = self._build_alert(summary)
                alerts.append(alert)
                self._print_alert(alert)

        logger.info(f"[Risk] Generated {len(alerts)} alerts")
        return alerts

    def _build_alert(self, summary: UserRiskSummary) -> dict:
        reasons = [ev.get("deviations", []) for ev in summary.flagged_events]
        flat_reasons = list({r for sublist in reasons for r in sublist})

        return {
            "alert_id":      f"ALERT-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{summary.username}",
            "timestamp":     datetime.utcnow().isoformat(),
            "threat_level":  summary.threat_level,
            "username":      summary.username,
            "composite_score": summary.composite_score,
            "anomaly_count": summary.anomaly_count,
            "reasons":       flat_reasons,
            "flagged_events": summary.flagged_events[:5],
            "recommended_actions": self._recommend(flat_reasons),
        }

    def _recommend(self, reasons: list[str]) -> list[str]:
        recs = []
        reason_set = set(reasons)
        if "privilege_escalation" in reason_set or "iam_modification" in reason_set:
            recs.append("Immediately review and revoke elevated IAM permissions")
            recs.append("Audit all recent policy changes via IAM Access Analyzer")
        if "log_deletion" in reason_set:
            recs.append("Restore CloudTrail and enable log file integrity validation")
            recs.append("Check S3 object deletion logs for further evidence")
        if "billing_access" in reason_set:
            recs.append("Verify billing alerts are active; check for unexpected spend")
        if "new_key_creation" in reason_set:
            recs.append("Disable newly created access keys pending investigation")
        if "backdoor_user_creation" in reason_set:
            recs.append("Immediately disable and delete suspicious IAM users")
            recs.append("Run credential report to map all active users and keys")
        if "unusual_login_hour" in reason_set:
            recs.append("Verify activity with the user — check for compromised credentials")
        if "unusual_region" in reason_set:
            recs.append("Enable GuardDuty anomaly detection for cross-region activity")
        if not recs:
            recs.append("Monitor user activity closely for the next 24 hours")
        return recs

    def _print_alert(self, alert: dict):
        icon = self.THREAT_ICONS.get(alert["threat_level"], "⚠️")
        print("\n" + "═" * 60)
        print(f"{icon}  {alert['threat_level']} ALERT  {icon}")
        print("═" * 60)
        print(f"  User       : {alert['username']}")
        print(f"  Risk Score : {alert['composite_score']}/100")
        print(f"  Anomalies  : {alert['anomaly_count']}")
        print(f"  Reasons    :")
        for r in alert["reasons"]:
            print(f"    • {r.replace('_', ' ').title()}")
        print(f"  Recommended Actions:")
        for rec in alert["recommended_actions"]:
            print(f"    → {rec}")
        print("═" * 60)

    # ------------------------------------------------------------------ #
    #  Export
    # ------------------------------------------------------------------ #

    def export_alerts_json(self, alerts: list[dict], output_dir: str = "reports/output"):
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        path = f"{output_dir}/alerts_{ts}.json"
        with open(path, "w") as f:
            json.dump(alerts, f, indent=2)
        logger.info(f"[Risk] Alerts exported → {path}")
        return path

    def export_summaries_json(self, summaries: dict[str, UserRiskSummary], output_dir: str = "reports/output"):
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        path = f"{output_dir}/risk_summaries_{ts}.json"
        data = {u: asdict(s) for u, s in summaries.items()}
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        logger.info(f"[Risk] Summaries exported → {path}")
        return path


# --------------------------------------------------------------------------- #
#  CLI entry point
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from collector.cloudtrail_collector import CloudTrailCollector
    from profile_builder.baseline_engine import BaselineEngine
    from twin_engine.digital_twin import DigitalTwinEngine

    with open("config/settings.json") as f:
        cfg = json.load(f)

    records  = CloudTrailCollector(cfg).collect()
    profiles = BaselineEngine(cfg).build_profiles(records)
    anomalies = DigitalTwinEngine(profiles, cfg).compare_all(records)

    scorer   = RiskScoringEngine(cfg)
    summaries = scorer.aggregate(anomalies)
    alerts   = scorer.generate_alerts(summaries)
    scorer.export_alerts_json(alerts)
    scorer.export_summaries_json(summaries)
