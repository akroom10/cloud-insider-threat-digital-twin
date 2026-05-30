"""
dashboard/app.py
==================
Streamlit dashboard for the Cloud Insider Threat Digital Twin.
Run with: streamlit run dashboard/app.py
"""

import json
import sys
import streamlit as st
import pandas as pd
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

# ─── Page config ────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Cloud Insider Threat Digital Twin",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom CSS ─────────────────────────────────────────────────────────────
st.markdown("""
<style>
  [data-testid="stAppViewContainer"] { background-color: #0a0f1a; }
  [data-testid="stSidebar"] { background-color: #111827; }
  .main .block-container { padding-top: 1.5rem; }
  .metric-card {
    background: #1e293b; border: 1px solid #334155;
    border-radius: 8px; padding: 1rem 1.25rem;
  }
  .threat-badge {
    display: inline-block; padding: 4px 12px;
    border-radius: 20px; font-weight: 700; font-size: 0.8rem;
  }
  .LOW     { background: #052e16; color: #22c55e; }
  .MEDIUM  { background: #451a03; color: #f59e0b; }
  .HIGH    { background: #450a0a; color: #ef4444; }
  .CRITICAL{ background: #2e1065; color: #a855f7; }
</style>
""", unsafe_allow_html=True)


# ─── Load and run the pipeline (cached) ─────────────────────────────────────
@st.cache_data(ttl=60)
def run_pipeline():
    cfg_path = Path(__file__).parent.parent / "config" / "settings.json"
    with open(cfg_path) as f:
        cfg = json.load(f)

    from detection_engine.anomaly_detector import AnomalyDetector
    detector = AnomalyDetector(cfg)
    detector.run()

    return {
        "records":   detector.records,
        "profiles":  detector.profiles,
        "summaries": {u: s.__dict__ for u, s in detector.summaries.items()},
        "alerts":    detector.alerts,
        "anomalies": [
            {
                "username":    a.username,
                "event_time":  a.event_time,
                "event_name":  a.event_name,
                "event_source": a.event_source,
                "risk_score":  a.total_risk_score,
                "threat_level": a.threat_level,
                "deviations":  [d.deviation_type for d in a.deviations],
            }
            for a in detector.anomalies
        ],
    }


# ─── Sidebar ─────────────────────────────────────────────────────────────────
with st.sidebar:
    st.image("https://img.shields.io/badge/Cloud-Security-blue?style=flat-square", width=200)
    st.title("🛡️ Threat Digital Twin")
    st.caption("Cloud Insider Threat Detection System")
    st.divider()

    if st.button("🔄 Re-run Detection Pipeline", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

    st.subheader("Navigation")
    page = st.radio("", ["Overview", "User Profiles", "Anomaly Timeline", "Alerts", "Digital Twins"], label_visibility="collapsed")
    st.divider()
    st.caption(f"Last updated: {datetime.utcnow().strftime('%H:%M:%S')} UTC")

# ─── Load data ───────────────────────────────────────────────────────────────
with st.spinner("Running detection pipeline…"):
    data = run_pipeline()

records   = data["records"]
profiles  = data["profiles"]
summaries = data["summaries"]
alerts    = data["alerts"]
anomalies = data["anomalies"]

THREAT_COLOR = {"LOW": "#22c55e", "MEDIUM": "#f59e0b", "HIGH": "#ef4444", "CRITICAL": "#a855f7"}
THREAT_EMOJI = {"LOW": "🟢", "MEDIUM": "🟡", "HIGH": "🔴", "CRITICAL": "⛔"}


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: OVERVIEW
# ═══════════════════════════════════════════════════════════════════════════════
if page == "Overview":
    st.title("☁️ Cloud Insider Threat Dashboard")
    st.caption("Real-time behavioral analytics & digital twin comparison engine")

    # KPI row
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Events",    len(records))
    col2.metric("Users Monitored", len(profiles))
    col3.metric("Anomalies Found", len(anomalies))
    col4.metric("Active Alerts",   len(alerts), delta=f"{len(alerts)} HIGH/CRITICAL" if alerts else "None", delta_color="inverse")

    st.divider()

    # User risk table
    st.subheader("User Risk Overview")
    if summaries:
        rows = []
        for user, s in summaries.items():
            rows.append({
                "User":           user,
                "Threat Level":   s["threat_level"],
                "Risk Score":     s["composite_score"],
                "Anomalies":      s["anomaly_count"],
                "Events":         s["event_count"],
            })
        df = pd.DataFrame(rows).sort_values("Risk Score", ascending=False)

        def color_threat(val):
            colors = {"LOW": "color: #22c55e", "MEDIUM": "color: #f59e0b",
                      "HIGH": "color: #ef4444", "CRITICAL": "color: #a855f7"}
            return colors.get(val, "")

        styled = df.style.applymap(color_threat, subset=["Threat Level"])
        st.dataframe(styled, use_container_width=True, hide_index=True)

    # Risk score bar chart
    st.subheader("Risk Score Distribution")
    if summaries:
        chart_data = {u: s["composite_score"] for u, s in summaries.items()}
        chart_df = pd.DataFrame.from_dict(chart_data, orient="index", columns=["Risk Score"])
        st.bar_chart(chart_df, color="#ef4444")

    # Event source distribution
    st.subheader("Event Source Breakdown")
    if records:
        sources = pd.Series([r.get("eventSource", "unknown") for r in records]).value_counts()
        st.bar_chart(sources, color="#38bdf8")


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: USER PROFILES
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "User Profiles":
    st.title("👤 Behavioral Baseline Profiles")
    st.caption("Digital twin behavioral fingerprints derived from historical activity")

    selected_user = st.selectbox("Select User", list(profiles.keys()))
    if selected_user:
        p = profiles[selected_user]
        s = summaries.get(selected_user, {})

        col_a, col_b = st.columns([1, 2])
        with col_a:
            threat = s.get("threat_level", "LOW")
            score  = s.get("composite_score", 0)
            st.markdown(f"""
            <div class='metric-card'>
              <h3 style='color:#94a3b8;margin:0 0 .5rem'>{selected_user}</h3>
              <p style='margin:0'><b>Role:</b> {p.get('role','—')}</p>
              <p style='margin:0'><b>Privilege:</b> {p.get('privilege_level','—').title()}</p>
              <p style='margin:0'><b>Home Region:</b> {p.get('home_region','—')}</p>
              <p style='margin:.5rem 0 0'><b>Normal Hours:</b>
                {p.get('normal_hours_start',8):02d}:00 – {p.get('normal_hours_end',18):02d}:00</p>
              <hr style='border-color:#334155;margin:.75rem 0'>
              <span class='threat-badge {threat}'>{THREAT_EMOJI.get(threat,"")} {threat}</span>
              <span style='margin-left:8px;font-size:1.1rem;font-weight:700;color:{THREAT_COLOR.get(threat,"#fff")};'>{score}/100</span>
            </div>
            """, unsafe_allow_html=True)

        with col_b:
            st.subheader("Expected Services")
            svcs = p.get("expected_services", [])
            if svcs:
                for svc in svcs:
                    st.code(svc, language=None)
            else:
                st.caption("No services recorded")

            st.subheader("Expected Actions (Top 5)")
            actions = p.get("expected_actions", [])[:5]
            for a in actions:
                st.markdown(f"• `{a}`")

        st.subheader("Top Known IP Addresses")
        ips = p.get("top_ips", [])
        if ips:
            st.table(pd.DataFrame({"Known IP": ips}))
        else:
            st.caption("No IP history available")


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: ANOMALY TIMELINE
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "Anomaly Timeline":
    st.title("⏱️ Anomaly Timeline")
    st.caption("Chronological view of detected behavioral deviations")

    if not anomalies:
        st.info("No anomalies detected in the current dataset.")
    else:
        user_filter = st.multiselect("Filter by user", list(set(a["username"] for a in anomalies)), default=None)
        level_filter = st.multiselect("Filter by threat level", ["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=["HIGH", "CRITICAL"])

        filtered = [
            a for a in anomalies
            if (not user_filter or a["username"] in user_filter)
            and (not level_filter or a["threat_level"] in level_filter)
        ]

        df = pd.DataFrame(filtered)
        if not df.empty:
            df["deviations"] = df["deviations"].apply(lambda x: ", ".join(x) if x else "")
            df = df.sort_values("event_time", ascending=False)
            st.dataframe(
                df[["event_time","username","event_name","event_source","risk_score","threat_level","deviations"]],
                use_container_width=True,
                hide_index=True,
            )
            st.caption(f"Showing {len(filtered)} anomalous events")
        else:
            st.info("No events match the selected filters.")


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: ALERTS
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "Alerts":
    st.title("🚨 Active Alerts")
    st.caption("High and critical severity security alerts requiring investigation")

    if not alerts:
        st.success("✅ No HIGH or CRITICAL alerts generated. System normal.")
    else:
        for alert in sorted(alerts, key=lambda x: x["composite_score"], reverse=True):
            tl    = alert["threat_level"]
            color = THREAT_COLOR.get(tl, "#fff")
            with st.expander(f"{THREAT_EMOJI.get(tl,'')} [{tl}] {alert['username']} — Risk Score: {alert['composite_score']}/100", expanded=True):
                col1, col2 = st.columns(2)
                with col1:
                    st.markdown("**Detection Reasons:**")
                    for r in alert.get("reasons", []):
                        st.markdown(f"• {r.replace('_',' ').title()}")
                with col2:
                    st.markdown("**Recommended Actions:**")
                    for rec in alert.get("recommended_actions", []):
                        st.markdown(f"→ {rec}")
                st.caption(f"Alert ID: {alert['alert_id']} | {alert['timestamp'][:19]} UTC")


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: DIGITAL TWINS
# ═══════════════════════════════════════════════════════════════════════════════
elif page == "Digital Twins":
    st.title("🤖 Digital Twin Models")
    st.caption("Expected behavioral models — the baseline each user is compared against")

    for user, p in profiles.items():
        s     = summaries.get(user, {})
        score = s.get("composite_score", 0)
        tl    = s.get("threat_level", "LOW")

        with st.expander(f"{THREAT_EMOJI.get(tl,'')} {user} ({tl} — {score}/100)"):
            st.json({
                "username":         user,
                "role":             p.get("role"),
                "privilege_level":  p.get("privilege_level"),
                "normal_hours":     f"{p.get('normal_hours_start',8):02d}:00 – {p.get('normal_hours_end',18):02d}:00",
                "home_region":      p.get("home_region"),
                "expected_services": p.get("expected_services"),
                "expected_actions":  p.get("expected_actions"),
                "known_ips":         p.get("top_ips"),
                "risk_score":        score,
                "threat_level":      tl,
            })

    st.divider()
    st.caption("🛈 Digital twins are rebuilt each time the detection pipeline runs. As more logs are ingested, baseline profiles become more accurate.")
