"""
profile_builder/baseline_engine.py
====================================
Builds and stores behavioral baseline profiles for every cloud user.
Profiles are persisted to SQLite and also exported as JSON digital twins.
"""

import json
import sqlite3
import logging
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Pre-defined user archetypes used as starting priors (bootstrapped if no history)
USER_ARCHETYPES = {
    "Ahmed_Developer": {
        "role": "Developer",
        "normal_hours": (8, 18),
        "home_region": "ap-southeast-1",
        "expected_services": ["ec2.amazonaws.com", "s3.amazonaws.com"],
        "expected_actions": ["RunInstances", "DescribeInstances", "ListBuckets", "GetObject", "PutObject"],
        "privilege_level": "standard",
    },
    "Sarah_Admin": {
        "role": "Cloud Admin",
        "normal_hours": (8, 19),
        "home_region": "ap-southeast-1",
        "expected_services": ["iam.amazonaws.com", "cloudwatch.amazonaws.com", "s3.amazonaws.com"],
        "expected_actions": ["ListUsers", "CreatePolicy", "GetMetricData", "PutObject"],
        "privilege_level": "admin",
    },
    "Dev_Carlos": {
        "role": "Backend Developer",
        "normal_hours": (9, 18),
        "home_region": "ap-southeast-1",
        "expected_services": ["lambda.amazonaws.com", "dynamodb.amazonaws.com"],
        "expected_actions": ["InvokeFunction", "GetItem", "UpdateFunctionCode"],
        "privilege_level": "standard",
    },
}


class BaselineEngine:
    """
    Analyses collected log records and builds a behavioral profile per user.
    Profiles are stored in SQLite for persistence across runs.
    """

    def __init__(self, config: dict):
        self.config = config
        db_path = Path(config["paths"]["profiles_db"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self._init_db()

    # ------------------------------------------------------------------ #
    #  Database bootstrap
    # ------------------------------------------------------------------ #

    def _init_db(self):
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS profiles (
                username        TEXT PRIMARY KEY,
                role            TEXT,
                privilege_level TEXT,
                normal_hours_start INTEGER,
                normal_hours_end   INTEGER,
                home_region     TEXT,
                expected_services TEXT,
                expected_actions  TEXT,
                top_ips         TEXT,
                event_count     INTEGER DEFAULT 0,
                last_updated    TEXT
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS activity_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT,
                event_time  TEXT,
                event_source TEXT,
                event_name  TEXT,
                source_ip   TEXT,
                aws_region  TEXT,
                error_code  TEXT
            )
        """)
        self.conn.commit()

    # ------------------------------------------------------------------ #
    #  Profile building
    # ------------------------------------------------------------------ #

    def build_profiles(self, records: list[dict]) -> dict[str, dict]:
        """
        Process all log records, derive behavioral stats, and upsert profiles.
        Returns a dict of {username: profile_dict}.
        """
        self._store_activity(records)

        grouped: dict[str, list[dict]] = defaultdict(list)
        for r in records:
            grouped[r["_username"]].append(r)

        profiles = {}
        for username, events in grouped.items():
            profile = self._derive_profile(username, events)
            self._upsert_profile(profile)
            profiles[username] = profile
            logger.info(f"[Profile] Built profile for {username} ({len(events)} events)")

        return profiles

    def _derive_profile(self, username: str, events: list[dict]) -> dict:
        archetype = USER_ARCHETYPES.get(username, {})

        login_hours = [
            e["_parsed_time"].hour for e in events
        ]
        services = [e.get("eventSource", "unknown") for e in events]
        actions = [e.get("eventName", "unknown") for e in events]
        ips = [e.get("sourceIPAddress", "0.0.0.0") for e in events]
        regions = [e.get("awsRegion", "unknown") for e in events]

        hour_counter = Counter(login_hours)
        service_counter = Counter(services)
        action_counter = Counter(actions)
        ip_counter = Counter(ips)
        region_counter = Counter(regions)

        normal_start = archetype.get("normal_hours", (8, 18))[0]
        normal_end = archetype.get("normal_hours", (8, 18))[1]

        if login_hours:
            observed_start = min(login_hours)
            observed_end = max(login_hours)
            normal_start = min(normal_start, observed_start)
            normal_end = max(normal_end, observed_end)

        top_services = [s for s, _ in service_counter.most_common(5)]
        top_actions = [a for a, _ in action_counter.most_common(10)]
        top_ips = [ip for ip, _ in ip_counter.most_common(3)]
        home_region = region_counter.most_common(1)[0][0] if region_counter else archetype.get("home_region", "unknown")

        return {
            "username": username,
            "role": archetype.get("role", "Unknown"),
            "privilege_level": archetype.get("privilege_level", "standard"),
            "normal_hours_start": normal_start,
            "normal_hours_end": normal_end,
            "home_region": home_region,
            "expected_services": top_services or archetype.get("expected_services", []),
            "expected_actions": top_actions or archetype.get("expected_actions", []),
            "top_ips": top_ips,
            "event_count": len(events),
            "last_updated": datetime.utcnow().isoformat(),
        }

    def _upsert_profile(self, profile: dict):
        self.conn.execute("""
            INSERT INTO profiles
                (username, role, privilege_level, normal_hours_start, normal_hours_end,
                 home_region, expected_services, expected_actions, top_ips, event_count, last_updated)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(username) DO UPDATE SET
                role=excluded.role,
                privilege_level=excluded.privilege_level,
                normal_hours_start=excluded.normal_hours_start,
                normal_hours_end=excluded.normal_hours_end,
                home_region=excluded.home_region,
                expected_services=excluded.expected_services,
                expected_actions=excluded.expected_actions,
                top_ips=excluded.top_ips,
                event_count=excluded.event_count,
                last_updated=excluded.last_updated
        """, (
            profile["username"],
            profile["role"],
            profile["privilege_level"],
            profile["normal_hours_start"],
            profile["normal_hours_end"],
            profile["home_region"],
            json.dumps(profile["expected_services"]),
            json.dumps(profile["expected_actions"]),
            json.dumps(profile["top_ips"]),
            profile["event_count"],
            profile["last_updated"],
        ))
        self.conn.commit()

    def _store_activity(self, records: list[dict]):
        rows = [
            (
                r["_username"],
                r.get("eventTime", ""),
                r.get("eventSource", ""),
                r.get("eventName", ""),
                r.get("sourceIPAddress", ""),
                r.get("awsRegion", ""),
                r.get("errorCode") or "",
            )
            for r in records
        ]
        self.conn.executemany(
            "INSERT INTO activity_log (username,event_time,event_source,event_name,source_ip,aws_region,error_code) VALUES (?,?,?,?,?,?,?)",
            rows,
        )
        self.conn.commit()

    # ------------------------------------------------------------------ #
    #  Read-back helpers
    # ------------------------------------------------------------------ #

    def get_all_profiles(self) -> dict[str, dict]:
        cur = self.conn.execute("SELECT * FROM profiles")
        cols = [d[0] for d in cur.description]
        profiles = {}
        for row in cur.fetchall():
            p = dict(zip(cols, row))
            p["expected_services"] = json.loads(p["expected_services"] or "[]")
            p["expected_actions"] = json.loads(p["expected_actions"] or "[]")
            p["top_ips"] = json.loads(p["top_ips"] or "[]")
            profiles[p["username"]] = p
        return profiles

    def get_profile(self, username: str) -> dict | None:
        cur = self.conn.execute("SELECT * FROM profiles WHERE username=?", (username,))
        cols = [d[0] for d in cur.description]
        row = cur.fetchone()
        if not row:
            return None
        p = dict(zip(cols, row))
        p["expected_services"] = json.loads(p["expected_services"] or "[]")
        p["expected_actions"] = json.loads(p["expected_actions"] or "[]")
        p["top_ips"] = json.loads(p["top_ips"] or "[]")
        return p

    def export_profiles_json(self, output_path: str = "data/profiles/profiles.json"):
        profiles = self.get_all_profiles()
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(profiles, f, indent=2)
        logger.info(f"[Profile] Exported {len(profiles)} profiles → {output_path}")


# --------------------------------------------------------------------------- #
#  CLI entry point
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from collector.cloudtrail_collector import CloudTrailCollector

    with open("config/settings.json") as f:
        cfg = json.load(f)

    collector = CloudTrailCollector(cfg)
    records = collector.collect()

    engine = BaselineEngine(cfg)
    profiles = engine.build_profiles(records)
    engine.export_profiles_json()

    for user, profile in profiles.items():
        print(f"\n{'='*50}")
        print(f"User: {user}")
        print(f"  Role: {profile['role']} | Privilege: {profile['privilege_level']}")
        print(f"  Normal Hours: {profile['normal_hours_start']}:00–{profile['normal_hours_end']}:00")
        print(f"  Home Region: {profile['home_region']}")
        print(f"  Top Services: {profile['expected_services']}")
        print(f"  Events Processed: {profile['event_count']}")
