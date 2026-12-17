"""Interactive Streamlit SOC dashboard for security log triage."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from detection_rules import DEMO_SUSPICIOUS_IPS, SEVERITY_ORDER
from log_analyzer import analyze_logs, load_logs
from report_generator import generate_report, render_json_report, render_markdown_report

ROOT = Path(__file__).resolve().parent
SAMPLE_CSV = ROOT / "sample_logs" / "security_logs.csv"
SEVERITY_COLORS = {
    "Critical": "#ff4d6d",
    "High": "#ff8c42",
    "Medium": "#f2c14e",
    "Low": "#49dcb1",
}

st.set_page_config(
    page_title="SOC | Threat Intelligence Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown(
    """
    <style>
    :root { color-scheme: dark; }
    .stApp { background: linear-gradient(145deg, #08111f 0%, #0c1726 55%, #101b2c 100%); }
    [data-testid="stSidebar"] { background: #0a1320; border-right: 1px solid #1c2b40; }
    .block-container { padding-top: 1.7rem; max-width: 1540px; }
    h1, h2, h3 { letter-spacing: -0.035em; }
    .eyebrow { color: #49dcb1; font-size: .75rem; font-weight: 700;
               letter-spacing: .16em; text-transform: uppercase; }
    .subtle { color: #93a4b8; }
    div[data-testid="stMetric"] { background: #111f31; border: 1px solid #203148;
        padding: 18px 20px; border-radius: 12px; }
    div[data-testid="stMetricLabel"] { color: #a7b5c7; }
    div[data-testid="stMetricValue"] { color: #f2f6fc; }
    div[data-testid="stMetricDelta"] { color: #49dcb1; }
    [data-testid="stTabs"] button { font-weight: 600; }
    </style>
    """,
    unsafe_allow_html=True,
)


def _plot_layout(figure: go.Figure, height: int = 320) -> go.Figure:
    figure.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#c8d3e1", "family": "Inter, sans-serif"},
        margin={"l": 8, "r": 8, "t": 28, "b": 8},
        legend={"bgcolor": "rgba(0,0,0,0)"},
        xaxis={"gridcolor": "#203148", "zerolinecolor": "#203148"},
        yaxis={"gridcolor": "#203148", "zerolinecolor": "#203148"},
    )
    return figure


@st.cache_data(show_spinner=False)
def _load_sample(path: str) -> pd.DataFrame:
    return load_logs(path)


with st.sidebar:
    st.markdown("## 🛡️ SOC Console")
    st.caption("SECURITY OPERATIONS · LOG TRIAGE")
    st.divider()
    uploaded_file = st.file_uploader("Load security logs", type=("csv", "json"))
    st.caption("CSV or JSON · Use the included demo dataset by default.")
    st.divider()
    st.markdown("**Detection configuration**")
    brute_threshold = st.slider("Failed logins / rolling window", 3, 15, 5)
    window_minutes = st.slider("Window size (minutes)", 1, 60, 10)
    configured_iocs = st.text_area(
        "Known demo indicators (comma-separated)",
        value=", ".join(sorted(DEMO_SUSPICIOUS_IPS)),
        help="These are fictional documentation-only IP addresses, not live threat intelligence.",
    )
    ioc_set = {entry.strip() for entry in configured_iocs.split(",") if entry.strip()}
    st.divider()
    st.caption("DEMO MODE · Rule-based analysis · No external threat-intel lookups")

try:
    if uploaded_file is None:
        logs = _load_sample(str(SAMPLE_CSV))
        source_label = "Bundled synthetic dataset"
    else:
        logs = load_logs(uploaded_file, uploaded_file.name)
        source_label = f"Uploaded · {uploaded_file.name}"
    alerts = analyze_logs(
        logs,
        known_suspicious_ips=ioc_set,
        brute_force_threshold=brute_threshold,
        brute_force_window_minutes=window_minutes,
    )
except (OSError, UnicodeDecodeError, ValueError, pd.errors.ParserError) as error:
    st.error(f"Could not analyze this log file: {error}")
    st.stop()

st.markdown('<div class="eyebrow">Security Operations Center · Live Triage View</div>', unsafe_allow_html=True)
title_col, status_col = st.columns([4, 1])
with title_col:
    st.title("Threat Detection Dashboard")
    st.markdown(
        f'<span class="subtle">{source_label} &nbsp;·&nbsp; '
        f'{len(logs):,} events &nbsp;·&nbsp; timestamps normalized to UTC</span>',
        unsafe_allow_html=True,
    )
with status_col:
    st.success("ANALYSIS READY", icon="✅")

critical_high = int(alerts["severity"].isin(["Critical", "High"]).sum()) if not alerts.empty else 0
failed_count = int(
    logs["status"].isin({"failed", "failure", "denied"}).sum()
)
suspicious_count = (
    int(alerts.loc[alerts["rule_id"].eq("NET-001"), "source_ip"].nunique())
    if not alerts.empty
    else 0
)
metric_cols = st.columns(4)
metric_cols[0].metric("Events analyzed", f"{len(logs):,}", "Loaded records")
metric_cols[1].metric("Detection alerts", f"{len(alerts):,}", "Across all rules")
metric_cols[2].metric("Critical / High", f"{critical_high:,}", "Needs analyst review")
metric_cols[3].metric("Flagged source IPs", f"{suspicious_count:,}", f"{failed_count:,} failed logins")

left, right = st.columns([1.55, 1], gap="large")
with left:
    st.subheader("Event activity")
    activity = (
        logs.set_index("timestamp")
        .resample("1h")
        .size()
        .rename("Events")
        .reset_index()
    )
    trend = px.area(
        activity,
        x="timestamp",
        y="Events",
        color_discrete_sequence=["#49dcb1"],
        labels={"timestamp": "Time (UTC)"},
    )
    trend.update_traces(line={"width": 2}, fillcolor="rgba(73,220,177,0.12)")
    _plot_layout(trend, 330)
    st.plotly_chart(trend, use_container_width=True)
with right:
    st.subheader("Alert severity")
    if alerts.empty:
        st.info("No alerts were generated for the current rules and data.")
    else:
        severity_counts = (
            alerts["severity"].value_counts().reindex(SEVERITY_ORDER, fill_value=0)
            .rename_axis("Severity").reset_index(name="Alerts")
        )
        donut = px.pie(
            severity_counts.loc[severity_counts["Alerts"] > 0],
            values="Alerts",
            names="Severity",
            hole=0.68,
            color="Severity",
            color_discrete_map=SEVERITY_COLORS,
        )
        donut.update_traces(textinfo="label+percent", marker={"line": {"color": "#0c1726", "width": 3}})
        _plot_layout(donut, 330)
        donut.update_layout(showlegend=False)
        st.plotly_chart(donut, use_container_width=True)

chart_left, chart_right = st.columns(2, gap="large")
with chart_left:
    st.subheader("Top source IPs")
    top_ips = logs["source_ip"].value_counts().head(8).rename_axis("Source IP").reset_index(name="Events")
    ip_chart = px.bar(
        top_ips.sort_values("Events"),
        x="Events",
        y="Source IP",
        orientation="h",
        color="Events",
        color_continuous_scale=["#255a72", "#49dcb1"],
    )
    ip_chart.update_layout(coloraxis_showscale=False)
    _plot_layout(ip_chart, 290)
    st.plotly_chart(ip_chart, use_container_width=True)
with chart_right:
    st.subheader("Detection rules")
    if alerts.empty:
        st.info("No detections to chart.")
    else:
        rule_counts = alerts["title"].value_counts().rename_axis("Detection").reset_index(name="Alerts")
        rule_chart = px.bar(
            rule_counts,
            x="Alerts",
            y="Detection",
            orientation="h",
            color="Alerts",
            color_continuous_scale=["#255a72", "#58a6ff"],
        )
        rule_chart.update_layout(coloraxis_showscale=False)
        _plot_layout(rule_chart, 290)
        st.plotly_chart(rule_chart, use_container_width=True)

st.divider()
alerts_tab, investigation_tab, report_tab = st.tabs(
    ["🚨 Alert queue", "🔎 Incident investigation", "📄 Incident report"]
)
with alerts_tab:
    st.subheader("Prioritized detections")
    if alerts.empty:
        st.success("No detections match the current configuration.")
    else:
        filter_col, search_col = st.columns([1, 2])
        selected_severities = filter_col.multiselect(
            "Severity",
            options=list(SEVERITY_ORDER),
            default=list(SEVERITY_ORDER),
        )
        search = search_col.text_input("Search alerts", placeholder="IP, user, rule, or MITRE technique")
        filtered = alerts.loc[alerts["severity"].isin(selected_severities)].copy()
        if search.strip():
            searchable = filtered.astype(str).apply(
                lambda column: column.str.contains(search.strip(), case=False, regex=False)
            ).any(axis=1)
            filtered = filtered.loc[searchable]
        display_alerts = filtered[
            ["timestamp", "severity", "title", "source_ip", "username", "mitre_id", "mitre_tactic", "details"]
        ].copy()
        display_alerts["timestamp"] = display_alerts["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        st.dataframe(
            display_alerts,
            use_container_width=True,
            hide_index=True,
            height=390,
            column_config={
                "severity": st.column_config.TextColumn("Severity"),
                "mitre_id": st.column_config.TextColumn("ATT&CK"),
            },
        )
with investigation_tab:
    st.subheader("Incident investigation timeline")
    if alerts.empty:
        st.info("An incident timeline will appear when a detection is available.")
    else:
        choices = alerts.drop_duplicates("alert_id").copy()
        choices["label"] = choices.apply(
            lambda row: f"[{row['severity']}] {row['title']} · {row['source_ip']} · {row['timestamp']:%Y-%m-%d %H:%M} UTC",
            axis=1,
        )
        chosen = st.selectbox("Select a detection", choices.index, format_func=lambda index: choices.loc[index, "label"])
        incident = choices.loc[chosen]
        st.markdown(
            f"**{incident['title']}** · `{incident['source_ip']}` · "
            f"{incident['details']} · **ATT&CK {incident['mitre_id']}**"
        )
        related = logs.loc[logs["source_ip"].astype(str).eq(str(incident["source_ip"]))].sort_values("timestamp")
        timeline = related[
            ["timestamp", "event_type", "status", "username", "country", "city", "device", "resource", "details"]
        ].copy()
        if len(timeline) > 250:
            timeline = timeline.tail(250)
        timeline["timestamp"] = timeline["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        st.caption(f"{len(related):,} related events from this source IP, oldest first (up to 250 shown).")
        st.dataframe(timeline, use_container_width=True, hide_index=True, height=400)
with report_tab:
    report = generate_report(logs, alerts)
    st.subheader("Automated incident report")
    summary = report["summary"]
    st.write(
        f"Analyzed **{summary['events_analyzed']:,}** events and produced "
        f"**{summary['alerts_generated']:,}** alerts."
    )
    recommendations = report["remediation_recommendations"]
    if recommendations:
        st.markdown("**Security remediation recommendations**")
        for recommendation in recommendations:
            st.markdown(f"- {recommendation}")
    else:
        st.info("No rule-specific remediation was generated. Continue routine monitoring.")
    download_col, _ = st.columns([1, 3])
    download_col.download_button(
        "Download Markdown report",
        data=render_markdown_report(report),
        file_name="soc_incident_report.md",
        mime="text/markdown",
        use_container_width=True,
    )
    download_col.download_button(
        "Download JSON report",
        data=render_json_report(report),
        file_name="soc_incident_report.json",
        mime="application/json",
        use_container_width=True,
    )
    st.caption(str(report["data_scope_note"]))

st.caption(
    "Demo heuristics are intended for portfolio and analyst-training use. "
    "Validate findings against authoritative identity, endpoint, and network telemetry."
)
