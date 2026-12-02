"""Small shared visual helpers."""
import streamlit as st

# key -> (icon, label, text colour, background)
# Dark text on a light tint, so it reads on the light page.
THREAT_LEVELS = {
    "CRITICAL": ("🔴", "Critical threat", "#7A1420", "#F9D9DD"),
    "HIGH": ("🟠", "High threat", "#7A3A0D", "#FCE3CF"),
    "MEDIUM": ("🟡", "Medium threat", "#6B4A05", "#FBEFC8"),
    "LOW": ("🔵", "Low threat", "#12466E", "#D9EAF8"),
    "UNKNOWN": ("⚪", "Severity unknown, needs review", "#3F4C5E", "#E4E9F0"),
    "CONTAINED": ("🟢", "All incidents contained", "#11603B", "#D5F1E2"),
    "NO_DATA": ("⚪", "No data connected", "#3F4C5E", "#E4E9F0"),
}

SEVERITY_ICONS = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Unknown": "⚪"}


def threat_badge(level_key: str):
    icon, label, colour, background = THREAT_LEVELS.get(level_key, THREAT_LEVELS["UNKNOWN"])
    st.markdown(
        f'<div style="padding:0.7rem 1rem;border-radius:10px;background:{background};color:{colour};'
        f'font-weight:600;font-size:1.05rem;border-left:5px solid {colour};">'
        f'{icon} {label}</div>',
        unsafe_allow_html=True,
    )


def severity_label(severity: str) -> str:
    return f"{SEVERITY_ICONS.get(severity, '⚪')} {severity}"
