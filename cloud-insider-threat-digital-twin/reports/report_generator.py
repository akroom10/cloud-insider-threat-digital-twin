"""
reports/report_generator.py
==============================
Generates investigation reports in console, JSON, and HTML formats.
"""

import json
import logging
from datetime import datetime
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


THREAT_COLOR = {
    "LOW":      "#22c55e",
    "MEDIUM":   "#f59e0b",
    "HIGH":     "#ef4444",
    "CRITICAL": "#7c3aed",
}

THREAT_BG = {
    "LOW":      "#052e16",
    "MEDIUM":   "#451a03",
    "HIGH":     "#3b0202",
    "CRITICAL": "#2e1065",
}


class ReportGenerator:

    def __init__(self, config: dict):
        self.config = config
        self.output_dir = Path(config["paths"].get("reports_output", "reports/output"))
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    #  JSON report
    # ------------------------------------------------------------------ #

    def generate_json(self, summaries: dict, alerts: list) -> str:
        report = {
            "report_metadata": {
                "generated_at": datetime.utcnow().isoformat(),
                "report_type":  "Cloud Insider Threat Investigation",
                "version":      "1.0",
            },
            "executive_summary": self._exec_summary(summaries, alerts),
            "user_risk_summaries": {u: self._summary_dict(s) for u, s in summaries.items()},
            "active_alerts": alerts,
        }
        ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        path = self.output_dir / f"report_{ts}.json"
        with open(path, "w") as f:
            json.dump(report, f, indent=2)
        logger.info(f"[Report] JSON report → {path}")
        return str(path)

    # ------------------------------------------------------------------ #
    #  HTML report
    # ------------------------------------------------------------------ #

    def generate_html(self, summaries: dict, alerts: list) -> str:
        ts    = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        fpath = datetime.utcnow().strftime("%Y%m%d_%H%M%S")

        rows = ""
        for user, s in summaries.items():
            color  = THREAT_COLOR.get(s.threat_level, "#fff")
            badge  = f'<span style="color:{color};font-weight:700;">{s.threat_level}</span>'
            rows  += f"""
            <tr>
              <td>{user}</td>
              <td>{badge}</td>
              <td>{s.composite_score}/100</td>
              <td>{s.anomaly_count}</td>
              <td>{s.event_count}</td>
              <td>{s.assessed_at[:19]}</td>
            </tr>"""

        alert_cards = ""
        for a in alerts:
            color  = THREAT_COLOR.get(a["threat_level"], "#fff")
            bg     = THREAT_BG.get(a["threat_level"], "#111")
            reas   = "".join(f"<li>{r.replace('_',' ').title()}</li>" for r in a["reasons"])
            recs   = "".join(f"<li>{r}</li>" for r in a["recommended_actions"])
            alert_cards += f"""
            <div class="alert-card" style="border-left:4px solid {color};background:{bg};">
              <div class="alert-header" style="color:{color};">
                ⛔ {a['threat_level']} ALERT — {a['username']}
                <span class="score-badge">Score: {a['composite_score']}/100</span>
              </div>
              <div class="alert-body">
                <div class="col">
                  <strong>Detection Reasons:</strong>
                  <ul>{reas}</ul>
                </div>
                <div class="col">
                  <strong>Recommended Actions:</strong>
                  <ul>{recs}</ul>
                </div>
              </div>
              <div class="alert-meta">Alert ID: {a['alert_id']} | {a['timestamp'][:19]}</div>
            </div>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Cloud Insider Threat Report</title>
<style>
  :root {{
    --bg: #0a0f1a;
    --card: #111827;
    --border: #1f2937;
    --text: #e2e8f0;
    --muted: #6b7280;
    --accent: #38bdf8;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Courier New', monospace;
    background: var(--bg);
    color: var(--text);
    padding: 2rem;
    line-height: 1.6;
  }}
  h1 {{ font-size: 1.8rem; color: var(--accent); margin-bottom: .25rem; }}
  .meta {{ color: var(--muted); font-size: .85rem; margin-bottom: 2rem; }}
  h2 {{ color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: .5rem; margin: 2rem 0 1rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .9rem; }}
  th {{ background: #1f2937; color: var(--accent); padding: .6rem 1rem; text-align: left; }}
  td {{ padding: .6rem 1rem; border-bottom: 1px solid var(--border); }}
  tr:hover td {{ background: #1a2130; }}
  .alert-card {{ border-radius: 6px; margin-bottom: 1.5rem; padding: 1.25rem; }}
  .alert-header {{ font-size: 1.1rem; font-weight: 700; display: flex; justify-content: space-between; margin-bottom: 1rem; }}
  .score-badge {{ background: rgba(255,255,255,.08); padding: .2rem .7rem; border-radius: 20px; font-size: .85rem; }}
  .alert-body {{ display: flex; gap: 2rem; }}
  .col {{ flex: 1; }}
  ul {{ padding-left: 1.2rem; margin-top: .4rem; }}
  li {{ margin-bottom: .3rem; font-size: .9rem; }}
  .alert-meta {{ margin-top: 1rem; font-size: .75rem; color: var(--muted); border-top: 1px solid rgba(255,255,255,.05); padding-top: .75rem; }}
  .footer {{ margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--border); color: var(--muted); font-size: .8rem; }}
</style>
</head>
<body>
  <h1>🛡️ Cloud Insider Threat Investigation Report</h1>
  <p class="meta">Generated: {ts} | System: Cloud Insider Threat Digital Twin v1.0</p>

  <h2>User Risk Overview</h2>
  <table>
    <thead><tr>
      <th>Username</th><th>Threat Level</th><th>Risk Score</th>
      <th>Anomalies</th><th>Total Events</th><th>Last Assessed</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>

  <h2>Active Alerts</h2>
  {alert_cards if alert_cards else '<p style="color:#6b7280">No high-severity alerts for this run.</p>'}

  <div class="footer">
    ⚠️ This report is for educational and portfolio demonstration purposes only.
    Not intended for use with real production AWS environments without proper authorisation.
  </div>
</body>
</html>"""

        path = self.output_dir / f"report_{fpath}.html"
        with open(path, "w") as f:
            f.write(html)
        logger.info(f"[Report] HTML report → {path}")
        return str(path)

    # ------------------------------------------------------------------ #
    #  Console report
    # ------------------------------------------------------------------ #

    def print_console(self, summaries: dict, alerts: list):
        icons = {"LOW": "🟢", "MEDIUM": "🟡", "HIGH": "🔴", "CRITICAL": "⛔"}
        print("\n" + "═" * 65)
        print("   CLOUD INSIDER THREAT — INVESTIGATION REPORT")
        print(f"   Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
        print("═" * 65)

        print("\n📋 USER RISK SUMMARIES\n")
        for user, s in summaries.items():
            icon = icons.get(s.threat_level, "⚠️")
            print(f"  {icon} {user}")
            print(f"     Threat Level : {s.threat_level}")
            print(f"     Risk Score   : {s.composite_score}/100")
            print(f"     Anomalies    : {s.anomaly_count} / {s.event_count} events")
            if s.top_deviations:
                print(f"     Top Issues   : {', '.join(d['type'] for d in s.top_deviations[:3])}")
            print()

        if alerts:
            print(f"\n🚨 ACTIVE ALERTS ({len(alerts)})\n")
            for a in alerts:
                print(f"  [{a['threat_level']}] {a['username']}  Score={a['composite_score']}")
                for rec in a["recommended_actions"][:2]:
                    print(f"    → {rec}")
                print()

        print("═" * 65 + "\n")

    # ------------------------------------------------------------------ #
    #  Helpers
    # ------------------------------------------------------------------ #

    def _exec_summary(self, summaries: dict, alerts: list) -> dict:
        counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for s in summaries.values():
            counts[s.threat_level] = counts.get(s.threat_level, 0) + 1
        return {
            "total_users_analysed": len(summaries),
            "threat_distribution":  counts,
            "alerts_generated":     len(alerts),
            "critical_users": [u for u, s in summaries.items() if s.threat_level == "CRITICAL"],
            "high_users":     [u for u, s in summaries.items() if s.threat_level == "HIGH"],
        }

    def _summary_dict(self, s) -> dict:
        from dataclasses import asdict
        return asdict(s)


# --------------------------------------------------------------------------- #
#  CLI entry point
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from detection_engine.anomaly_detector import AnomalyDetector

    with open("config/settings.json") as f:
        cfg = json.load(f)

    detector = AnomalyDetector(cfg)
    detector.run()

    gen = ReportGenerator(cfg)
    gen.print_console(detector.summaries, detector.alerts)
    gen.generate_json(detector.summaries, detector.alerts)
    gen.generate_html(detector.summaries, detector.alerts)
