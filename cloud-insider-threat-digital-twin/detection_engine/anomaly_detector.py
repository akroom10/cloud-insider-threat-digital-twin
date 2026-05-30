"""
detection_engine/anomaly_detector.py
========================================
High-level Detection Engine — orchestrates the full pipeline and produces
a unified threat intelligence report for the current run.
"""

import json
import logging
from datetime import datetime
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


class AnomalyDetector:
    """
    Orchestrates Collector → BaselineEngine → DigitalTwinEngine → RiskScoringEngine.
    Single entry point for the full detection pipeline.
    """

    def __init__(self, config: dict):
        self.config = config
        self.run_timestamp = datetime.utcnow().isoformat()
        self._records     = []
        self._profiles    = {}
        self._anomalies   = []
        self._summaries   = {}
        self._alerts      = []

    # ------------------------------------------------------------------ #
    #  Pipeline
    # ------------------------------------------------------------------ #

    def run(self) -> dict:
        """Execute the complete detection pipeline. Returns a results dict."""
        logger.info("=" * 60)
        logger.info("  Cloud Insider Threat Detection Pipeline — START")
        logger.info("=" * 60)

        self._step_collect()
        self._step_profile()
        self._step_twin()
        self._step_score()
        result = self._build_result()

        logger.info("=" * 60)
        logger.info(f"  Pipeline complete — {len(self._alerts)} alerts generated")
        logger.info("=" * 60)
        return result

    def _step_collect(self):
        from collector.cloudtrail_collector import CloudTrailCollector
        collector = CloudTrailCollector(self.config)
        self._records = collector.collect()
        logger.info(f"[1/4] Collected {len(self._records)} events")

    def _step_profile(self):
        from profile_builder.baseline_engine import BaselineEngine
        engine = BaselineEngine(self.config)
        self._profiles = engine.build_profiles(self._records)
        engine.export_profiles_json()
        logger.info(f"[2/4] Built profiles for {len(self._profiles)} users")

    def _step_twin(self):
        from twin_engine.digital_twin import DigitalTwinEngine
        engine = DigitalTwinEngine(self._profiles, self.config)
        self._anomalies = engine.compare_all(self._records)
        logger.info(f"[3/4] Digital twin comparison complete — {len(self._anomalies)} anomalous events")

    def _step_score(self):
        from detection_engine.risk_scoring import RiskScoringEngine
        scorer = RiskScoringEngine(self.config)
        self._summaries = scorer.aggregate(self._anomalies)
        self._alerts    = scorer.generate_alerts(self._summaries)
        scorer.export_alerts_json(self._alerts)
        logger.info(f"[4/4] Risk scoring complete — {len(self._alerts)} high-priority alerts")

    # ------------------------------------------------------------------ #
    #  Result packaging
    # ------------------------------------------------------------------ #

    def _build_result(self) -> dict:
        from dataclasses import asdict
        return {
            "run_timestamp":   self.run_timestamp,
            "total_events":    len(self._records),
            "total_users":     len(self._profiles),
            "anomalous_events": len(self._anomalies),
            "alerts_generated": len(self._alerts),
            "alerts":          self._alerts,
            "risk_summaries":  {u: asdict(s) for u, s in self._summaries.items()},
        }

    # ------------------------------------------------------------------ #
    #  Convenience accessors (used by the dashboard)
    # ------------------------------------------------------------------ #

    @property
    def records(self):
        return self._records

    @property
    def profiles(self):
        return self._profiles

    @property
    def summaries(self):
        return self._summaries

    @property
    def alerts(self):
        return self._alerts

    @property
    def anomalies(self):
        return self._anomalies


# --------------------------------------------------------------------------- #
#  CLI entry point
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))

    with open("config/settings.json") as f:
        cfg = json.load(f)

    detector = AnomalyDetector(cfg)
    result   = detector.run()

    print("\n📊 DETECTION RUN SUMMARY")
    print(f"  Total Events    : {result['total_events']}")
    print(f"  Users Analysed  : {result['total_users']}")
    print(f"  Anomalous Events: {result['anomalous_events']}")
    print(f"  Alerts Generated: {result['alerts_generated']}")
    print()
    for user, summary in result["risk_summaries"].items():
        icon = {"LOW": "🟢", "MEDIUM": "🟡", "HIGH": "🔴", "CRITICAL": "⛔"}.get(summary["threat_level"], "⚠️")
        print(f"  {icon} {user}: {summary['threat_level']} ({summary['composite_score']}/100)")
