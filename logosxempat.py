import streamlit as st
import json
import random
from datetime import datetime, timedelta
import pandas as pd

# ── Page config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="DepAlert – Dependency Expiry Monitor",
    page_icon="🚨",
    layout="wide",
)

# ── Styling ───────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    .main { background-color: #0f1117; }
    .stMetric { background: #1e2130; border-radius: 10px; padding: 10px; }
    .risk-critical { color: #ff4b4b; font-weight: bold; }
    .risk-high     { color: #ffa500; font-weight: bold; }
    .risk-medium   { color: #ffd700; font-weight: bold; }
    .risk-low      { color: #00cc88; font-weight: bold; }
    .badge-critical{ background:#ff4b4b22; border:1px solid #ff4b4b;
                     border-radius:6px; padding:2px 8px; color:#ff4b4b; font-size:12px; }
    .badge-high    { background:#ffa50022; border:1px solid #ffa500;
                     border-radius:6px; padding:2px 8px; color:#ffa500; font-size:12px; }
    .badge-medium  { background:#ffd70022; border:1px solid #ffd700;
                     border-radius:6px; padding:2px 8px; color:#ffd700; font-size:12px; }
    .badge-low     { background:#00cc8822; border:1px solid #00cc88;
                     border-radius:6px; padding:2px 8px; color:#00cc88; font-size:12px; }
</style>
""", unsafe_allow_html=True)

# ── Mock dependency data ──────────────────────────────────────────────────────
MOCK_DEPS = {
    "npm": [
        {"name": "react",          "current": "17.0.2", "latest": "18.3.1", "eol_days": 12,  "cve": 2, "ecosystem": "npm"},
        {"name": "lodash",         "current": "4.17.19","latest": "4.17.21","eol_days": 45,  "cve": 1, "ecosystem": "npm"},
        {"name": "express",        "current": "4.17.1", "latest": "4.19.2", "eol_days": 90,  "cve": 0, "ecosystem": "npm"},
        {"name": "webpack",        "current": "4.46.0", "latest": "5.91.0", "eol_days": 5,   "cve": 3, "ecosystem": "npm"},
        {"name": "axios",          "current": "0.21.1", "latest": "1.7.2",  "eol_days": 180, "cve": 0, "ecosystem": "npm"},
        {"name": "moment",         "current": "2.29.1", "latest": "2.30.1", "eol_days": -30, "cve": 1, "ecosystem": "npm"},
        {"name": "typescript",     "current": "4.9.5",  "latest": "5.5.3",  "eol_days": 120, "cve": 0, "ecosystem": "npm"},
        {"name": "jest",           "current": "27.5.1", "latest": "29.7.0", "eol_days": 60,  "cve": 0, "ecosystem": "npm"},
    ],
    "PyPI": [
        {"name": "django",         "current": "3.2.18", "latest": "5.0.6",  "eol_days": 20,  "cve": 2, "ecosystem": "PyPI"},
        {"name": "requests",       "current": "2.28.0", "latest": "2.32.3", "eol_days": 200, "cve": 0, "ecosystem": "PyPI"},
        {"name": "numpy",          "current": "1.23.5", "latest": "2.0.0",  "eol_days": 75,  "cve": 0, "ecosystem": "PyPI"},
        {"name": "flask",          "current": "2.1.3",  "latest": "3.0.3",  "eol_days": 30,  "cve": 1, "ecosystem": "PyPI"},
        {"name": "sqlalchemy",     "current": "1.4.46", "latest": "2.0.31", "eol_days": 10,  "cve": 2, "ecosystem": "PyPI"},
        {"name": "celery",         "current": "5.2.7",  "latest": "5.4.0",  "eol_days": 150, "cve": 0, "ecosystem": "PyPI"},
    ],
    "Maven": [
        {"name": "spring-boot",    "current": "2.7.18", "latest": "3.3.1",  "eol_days": 8,   "cve": 3, "ecosystem": "Maven"},
        {"name": "log4j",          "current": "2.17.2", "latest": "2.23.1", "eol_days": 365, "cve": 0, "ecosystem": "Maven"},
        {"name": "jackson-databind","current":"2.13.5", "latest": "2.17.1", "eol_days": 55,  "cve": 1, "ecosystem": "Maven"},
        {"name": "hibernate",      "current": "5.6.15", "latest": "6.5.2",  "eol_days": 25,  "cve": 1, "ecosystem": "Maven"},
    ],
}

def get_risk(eol_days, cve_count):
    if eol_days < 0 or cve_count >= 3:
        return "CRITICAL"
    if eol_days <= 14 or cve_count >= 2:
        return "HIGH"
    if eol_days <= 60 or cve_count >= 1:
        return "MEDIUM"
    return "LOW"

def risk_badge(risk):
    return f'<span class="badge-{risk.lower()}">{risk}</span>'

def days_label(d):
    if d < 0:
        return f"⚠️ Expired {abs(d)}d ago"
    return f"{d} days"

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.image("https://img.icons8.com/fluency/96/bug.png", width=60)
    st.title("DepAlert")
    st.caption("Dependency Expiry Monitor")
    st.divider()

    st.subheader("📂 Connect Repo")
    repo_url = st.text_input("GitHub / GitLab URL", placeholder="https://github.com/org/repo")
    ecosystems = st.multiselect(
        "Ecosystems to scan",
        ["npm", "PyPI", "Maven"],
        default=["npm", "PyPI", "Maven"],
    )
    scan_btn = st.button("🔍 Scan Dependencies", use_container_width=True, type="primary")

    st.divider()
    st.subheader("🔔 Alert Settings")
    alert_threshold = st.slider("Alert me when EOL is within (days)", 7, 180, 60)
    notify_slack = st.toggle("Slack notifications", value=True)
    notify_email = st.toggle("Email notifications", value=False)
    if notify_email:
        st.text_input("Email address", placeholder="dev@company.com")

    st.divider()
    st.caption("v1.0.0 · DepAlert Demo")

# ── Main ──────────────────────────────────────────────────────────────────────
st.title("🚨 DepAlert — Dependency Expiry Monitor")
st.caption(f"Last scanned: {datetime.now().strftime('%B %d, %Y  %H:%M')}  •  Repo: {repo_url or 'demo-project'}")

# Flatten deps for selected ecosystems
all_deps = []
for eco in (ecosystems if ecosystems else ["npm", "PyPI", "Maven"]):
    for d in MOCK_DEPS.get(eco, []):
        d = d.copy()
        d["risk"] = get_risk(d["eol_days"], d["cve"])
        d["eol_label"] = days_label(d["eol_days"])
        all_deps.append(d)

# ── KPI cards ─────────────────────────────────────────────────────────────────
total      = len(all_deps)
critical   = sum(1 for d in all_deps if d["risk"] == "CRITICAL")
high       = sum(1 for d in all_deps if d["risk"] == "HIGH")
expiring   = sum(1 for d in all_deps if 0 <= d["eol_days"] <= alert_threshold)
with_cve   = sum(1 for d in all_deps if d["cve"] > 0)

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("📦 Total Dependencies", total)
c2.metric("🔴 Critical",  critical,  delta="needs immediate action", delta_color="inverse")
c3.metric("🟠 High Risk", high)
c4.metric("⏰ Expiring Soon", expiring)
c5.metric("🛡️ CVEs Found", with_cve)

st.divider()

# ── Filters ───────────────────────────────────────────────────────────────────
col_f1, col_f2, col_f3 = st.columns(3)
filter_risk = col_f1.multiselect("Filter by Risk", ["CRITICAL","HIGH","MEDIUM","LOW"],
                                  default=["CRITICAL","HIGH","MEDIUM","LOW"])
filter_eco  = col_f2.multiselect("Filter by Ecosystem", ["npm","PyPI","Maven"],
                                  default=ecosystems or ["npm","PyPI","Maven"])
search_term = col_f3.text_input("🔎 Search package name", "")

filtered = [
    d for d in all_deps
    if d["risk"] in filter_risk
    and d["ecosystem"] in filter_eco
    and search_term.lower() in d["name"].lower()
]

# Sort: CRITICAL first
order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
filtered.sort(key=lambda d: (order[d["risk"]], d["eol_days"]))

# ── Dependency table ──────────────────────────────────────────────────────────
st.subheader(f"📋 Dependencies ({len(filtered)} shown)")

header = st.columns([2.5, 1, 1, 1, 1.2, 1.5, 2])
for col, label in zip(header, ["Package","Ecosystem","Current","Latest","EOL","CVEs","Risk"]):
    col.markdown(f"**{label}**")

st.markdown("---")

for d in filtered:
    row = st.columns([2.5, 1, 1, 1, 1.2, 1.5, 2])
    row[0].markdown(f"**{d['name']}**")
    row[1].markdown(d["ecosystem"])
    row[2].markdown(f"`{d['current']}`")
    row[3].markdown(f"`{d['latest']}`")
    eol_color = "🔴" if d["eol_days"] < 0 else ("🟠" if d["eol_days"] <= 14 else ("🟡" if d["eol_days"] <= 60 else "🟢"))
    row[4].markdown(f"{eol_color} {d['eol_label']}")
    cve_str = f"🛡️ {d['cve']} CVE{'s' if d['cve'] != 1 else ''}" if d["cve"] > 0 else "✅ None"
    row[5].markdown(cve_str)
    row[6].markdown(risk_badge(d["risk"]), unsafe_allow_html=True)

st.divider()

# ── Charts ────────────────────────────────────────────────────────────────────
chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.subheader("📊 Risk Distribution")
    risk_counts = pd.DataFrame([
        {"Risk Level": r, "Count": sum(1 for d in all_deps if d["risk"] == r)}
        for r in ["CRITICAL","HIGH","MEDIUM","LOW"]
    ])
    st.bar_chart(risk_counts.set_index("Risk Level"), color="#ff4b4b")

with chart_col2:
    st.subheader("🗂️ Dependencies by Ecosystem")
    eco_counts = pd.DataFrame([
        {"Ecosystem": e, "Count": sum(1 for d in all_deps if d["ecosystem"] == e)}
        for e in ["npm","PyPI","Maven"]
    ])
    st.bar_chart(eco_counts.set_index("Ecosystem"), color="#00cc88")

st.divider()

# ── Action panel ──────────────────────────────────────────────────────────────
st.subheader("⚡ Recommended Actions")

critical_deps = [d for d in all_deps if d["risk"] == "CRITICAL"]
if critical_deps:
    st.error(f"🚨 **{len(critical_deps)} CRITICAL issue(s) require immediate attention:**")
    for d in critical_deps:
        reason = []
        if d["eol_days"] < 0:
            reason.append(f"already expired {abs(d['eol_days'])} days ago")
        elif d["eol_days"] <= 14:
            reason.append(f"expires in {d['eol_days']} days")
        if d["cve"] > 0:
            reason.append(f"{d['cve']} active CVE(s)")
        st.markdown(f"- **{d['name']}** ({d['ecosystem']}) — {', '.join(reason)}. "
                    f"Upgrade from `{d['current']}` → `{d['latest']}`")
else:
    st.success("✅ No critical dependencies found.")

high_deps = [d for d in all_deps if d["risk"] == "HIGH"]
if high_deps:
    st.warning(f"⚠️ **{len(high_deps)} HIGH risk dependencies — plan upgrades this sprint:**")
    for d in high_deps:
        st.markdown(f"- **{d['name']}** ({d['ecosystem']}) — EOL in {d['eol_label']}. "
                    f"Target version: `{d['latest']}`")

# ── Export ────────────────────────────────────────────────────────────────────
st.divider()
st.subheader("📤 Export Report")
df_export = pd.DataFrame([{
    "Package":    d["name"],
    "Ecosystem":  d["ecosystem"],
    "Current":    d["current"],
    "Latest":     d["latest"],
    "EOL (days)": d["eol_days"],
    "CVEs":       d["cve"],
    "Risk":       d["risk"],
} for d in all_deps])

st.download_button(
    label="⬇️ Download CSV Report",
    data=df_export.to_csv(index=False),
    file_name=f"depalert_report_{datetime.now().strftime('%Y%m%d')}.csv",
    mime="text/csv",
    use_container_width=True,
)