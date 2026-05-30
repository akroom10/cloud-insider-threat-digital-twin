"""
collector/cloudtrail_collector.py
==================================
Activity Collection Layer — supports both AWS real mode and Mock dataset mode.
"""

import json
import os
import logging
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


class CloudTrailCollector:
    """
    Collects cloud activity events from either:
      - Mode A: Real AWS CloudTrail (requires boto3 + AWS credentials)
      - Mode B: Mock JSON log dataset (for local dev / portfolio demo)
    """

    def __init__(self, config: dict):
        self.config = config
        self.mode = config.get("mode", "mock")
        self.records: list[dict] = []

    # ------------------------------------------------------------------ #
    #  Public API
    # ------------------------------------------------------------------ #

    def collect(self) -> list[dict]:
        """Entry point — collect logs based on configured mode."""
        if self.mode == "aws":
            self.records = self._collect_from_aws()
        else:
            self.records = self._collect_from_mock()

        logger.info(f"[Collector] Loaded {len(self.records)} events (mode={self.mode})")
        return self.records

    def get_records(self) -> list[dict]:
        return self.records

    # ------------------------------------------------------------------ #
    #  Mode B — Mock dataset
    # ------------------------------------------------------------------ #

    def _collect_from_mock(self) -> list[dict]:
        log_path = Path(self.config["paths"]["sample_logs"])
        if not log_path.exists():
            logger.error(f"Mock log file not found: {log_path}")
            return []

        with open(log_path, "r") as f:
            raw = json.load(f)

        records = raw.get("Records", [])
        logger.info(f"[Mock] Parsed {len(records)} CloudTrail records from {log_path}")
        return self._normalize(records)

    # ------------------------------------------------------------------ #
    #  Mode A — Real AWS CloudTrail
    # ------------------------------------------------------------------ #

    def _collect_from_aws(self) -> list[dict]:
        try:
            import boto3
        except ImportError:
            logger.error("boto3 not installed. Run: pip install boto3")
            return []

        aws_cfg = self.config.get("aws", {})
        region = aws_cfg.get("region", "us-east-1")
        profile = aws_cfg.get("profile_name", "default")

        try:
            session = boto3.Session(profile_name=profile, region_name=region)
            client = session.client("cloudtrail")

            paginator = client.get_paginator("lookup_events")
            pages = paginator.paginate(
                LookupAttributes=[],
                PaginationConfig={"MaxItems": 500, "PageSize": 50},
            )

            records = []
            for page in pages:
                for event in page.get("Events", []):
                    records.append(self._parse_aws_event(event))

            logger.info(f"[AWS] Retrieved {len(records)} events from CloudTrail")
            return records

        except Exception as e:
            logger.error(f"[AWS] CloudTrail collection failed: {e}")
            return []

    def _parse_aws_event(self, event: dict) -> dict:
        """Normalize a real CloudTrail event into our internal schema."""
        return {
            "eventTime": event.get("EventTime", datetime.now(timezone.utc)).isoformat()
                         if isinstance(event.get("EventTime"), datetime)
                         else str(event.get("EventTime", "")),
            "eventSource": event.get("EventSource", "unknown"),
            "eventName": event.get("EventName", "unknown"),
            "userIdentity": {"userName": event.get("Username", "unknown")},
            "sourceIPAddress": event.get("CloudTrailEvent", {}).get("sourceIPAddress", "0.0.0.0")
                               if isinstance(event.get("CloudTrailEvent"), dict)
                               else "0.0.0.0",
            "awsRegion": event.get("awsRegion", "unknown"),
            "userAgent": "aws-sdk",
            "errorCode": None,
        }

    # ------------------------------------------------------------------ #
    #  Normalization helpers
    # ------------------------------------------------------------------ #

    def _normalize(self, records: list[dict]) -> list[dict]:
        """Ensure every record has required fields and parsed timestamps."""
        normalized = []
        for r in records:
            try:
                r["_parsed_time"] = datetime.fromisoformat(
                    r["eventTime"].replace("Z", "+00:00")
                )
                r["_username"] = (
                    r.get("userIdentity", {}).get("userName", "unknown")
                    or "unknown"
                )
                normalized.append(r)
            except Exception as e:
                logger.warning(f"Skipping malformed record: {e}")

        return normalized

    # ------------------------------------------------------------------ #
    #  Utility
    # ------------------------------------------------------------------ #

    def events_by_user(self) -> dict[str, list[dict]]:
        """Group collected records by username."""
        grouped: dict[str, list[dict]] = {}
        for r in self.records:
            user = r.get("_username", "unknown")
            grouped.setdefault(user, []).append(r)
        return grouped

    def summary(self) -> dict:
        grouped = self.events_by_user()
        return {
            "total_events": len(self.records),
            "unique_users": len(grouped),
            "users": {u: len(evts) for u, evts in grouped.items()},
        }


# --------------------------------------------------------------------------- #
#  CLI entry point
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))

    with open("config/settings.json") as f:
        cfg = json.load(f)

    collector = CloudTrailCollector(cfg)
    collector.collect()
    print(json.dumps(collector.summary(), indent=2))
