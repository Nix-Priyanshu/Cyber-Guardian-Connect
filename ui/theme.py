"""Visual theme for CyberGuardian Connect: one CSS injection + a header band."""
import streamlit as st

INK = "#12233A"      # deep navy: sidebar, header, headings
PAPER = "#F2F5F9"    # page background
TEAL = "#0F8B8D"     # primary action / "healthy"
AMBER = "#E8A33D"    # warning
RED = "#C8453B"      # critical

_CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap');

.stApp, .stMarkdown, .stMarkdown p, label, button, input, textarea, summary {{
    font-family: 'IBM Plex Sans', system-ui, sans-serif;
}}
/* keep Streamlit's icon font intact (otherwise icons show as words like "keyboard_double") */
span[data-testid="stIconMaterial"], .material-symbols-rounded, .material-icons {{
    font-family: 'Material Symbols Rounded', 'Material Icons' !important;
}}
h1, h2, h3, h4 {{
    font-family: 'Space Grotesk', 'IBM Plex Sans', sans-serif !important;
    color: {INK};
    letter-spacing: -0.01em;
}}

/* page frame */
.stApp {{ background: {PAPER}; }}
.block-container {{ padding-top: 1.5rem; max-width: 1280px; }}
header[data-testid="stHeader"] {{ background: transparent; }}

/* header band */
.cg-hero {{
    display: flex; align-items: center; gap: 1.1rem;
    background: {INK}; color: #fff;
    border-radius: 14px; padding: 1.3rem 1.6rem; margin-bottom: 1.2rem;
    border-bottom: 4px solid {TEAL};
}}
.cg-hero svg {{ flex: none; }}
.cg-hero h1 {{ color: #fff !important; margin: 0; padding: 0; font-size: 1.9rem; line-height: 1.15; }}
.cg-hero p  {{ margin: .25rem 0 0; color: #B9C6D8; font-size: .98rem; max-width: 62ch; }}
.cg-status {{
    margin-left: auto; display: flex; align-items: center; gap: .5rem;
    font-size: .88rem; color: #DCE6F2; white-space: nowrap;
}}
.cg-dot {{
    width: 9px; height: 9px; border-radius: 50%; background: #3FD0A8;
    box-shadow: 0 0 0 0 rgba(63,208,168,.6); animation: cg-pulse 2.4s infinite;
}}
@keyframes cg-pulse {{
    70% {{ box-shadow: 0 0 0 9px rgba(63,208,168,0); }}
    100% {{ box-shadow: 0 0 0 0 rgba(63,208,168,0); }}
}}
@media (prefers-reduced-motion: reduce) {{ .cg-dot {{ animation: none; }} }}
@media (max-width: 760px) {{ .cg-status {{ display: none; }} .cg-hero h1 {{ font-size: 1.5rem; }} }}

/* tabs: underline style */
div[data-baseweb="tab-list"] {{ gap: .4rem; border-bottom: 1px solid #D5DEEA; }}
button[data-baseweb="tab"] {{
    height: 3rem; padding: 0 1rem; border-radius: 8px 8px 0 0;
    color: #4A5D75; font-weight: 500;
}}
button[data-baseweb="tab"][aria-selected="true"] {{ color: {INK}; font-weight: 600; background: #fff; }}
div[data-baseweb="tab-highlight"] {{ background: {TEAL}; height: 3px; }}
div[data-baseweb="tab-border"] {{ display: none; }}

/* metrics: left edge shows status, only these get the accent */
div[data-testid="stMetric"] {{
    background: #fff; border: 1px solid #DDE5EF; border-left: 5px solid {TEAL};
    border-radius: 10px; padding: .9rem 1.1rem;
}}
div[data-testid="stMetricLabel"] p {{ color: #4A5D75; font-size: .9rem; }}
div[data-testid="stMetricValue"] {{
    font-family: 'IBM Plex Sans', sans-serif; color: {INK}; font-weight: 600;
    line-height: 1.25;
}}
div[data-testid="stMetricValue"], div[data-testid="stMetricValue"] * {{
    font-size: 1.6rem !important;
}}
/* let long values like "Medium" or a date wrap instead of ending in "..." */
div[data-testid="stMetricValue"] > div {{
    white-space: normal !important; overflow: visible !important; text-overflow: clip !important;
}}

/* buttons */
.stButton > button, .stDownloadButton > button, div[data-testid="stFormSubmitButton"] > button {{
    border-radius: 9px; font-weight: 600; padding: .5rem 1.1rem;
    border: 1px solid #C3D0E0; background: #fff; color: {INK};
    transition: background .15s, border-color .15s, color .15s;
}}
.stButton > button:hover, .stDownloadButton > button:hover {{ border-color: {TEAL}; color: {TEAL}; }}
.stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"],
div[data-testid="stFormSubmitButton"] > button[kind="primary"] {{
    background: {TEAL}; color: #fff; border-color: {TEAL};
}}
.stButton > button[kind="primary"]:hover {{ background: #0B7173; color: #fff; }}
button:focus-visible {{ outline: 3px solid {AMBER} !important; outline-offset: 2px; }}

/* inputs, uploaders, expanders, tables */
div[data-baseweb="input"], div[data-baseweb="select"] > div, textarea {{ border-radius: 9px !important; }}
section[data-testid="stFileUploaderDropzone"] {{
    background: #fff; border: 2px dashed #9FB3CB; border-radius: 12px;
}}
details {{ background: #fff; border: 1px solid #DDE5EF !important; border-radius: 10px !important; }}
div[data-testid="stDataFrame"] {{
    border: 1px solid #DDE5EF; border-radius: 10px; overflow: hidden;
}}
div[data-testid="stChatMessage"] {{
    background: #fff; border: 1px solid #DDE5EF; border-radius: 12px;
}}
div[data-testid="stAlert"] {{ border-radius: 10px; }}
/* alerts in the main area: dark text on the tinted background (pink-on-pink was unreadable) */
div[data-testid="stAlert"] *, div[data-testid="stAlertContainer"] *,
div[data-testid="stNotification"] *, div[role="alert"] *,
div[data-testid="stAlert"] p, div[data-testid="stAlertContainer"] p,
div[data-testid="stAlert"] strong, div[data-testid="stAlertContainer"] strong {{
    color: {INK} !important; font-weight: 600;
}}

/* sidebar */
section[data-testid="stSidebar"] {{ background: {INK}; }}
section[data-testid="stSidebar"] .stMarkdown, section[data-testid="stSidebar"] .stMarkdown *,
section[data-testid="stSidebar"] label, section[data-testid="stSidebar"] label * {{ color: #DCE6F2 !important; }}
/* notice boxes in the sidebar have a light tint, so they need dark text (placed after the rule above) */
section[data-testid="stSidebar"] div[data-testid="stAlert"] *,
section[data-testid="stSidebar"] div[data-testid="stAlertContainer"] * {{ color: {INK} !important; }}
section[data-testid="stSidebar"] div[data-testid="stCaptionContainer"] * {{ color: #9FB3CB; }}
/* text typed into sidebar inputs/selects must stay dark on their white fields */
section[data-testid="stSidebar"] input,
section[data-testid="stSidebar"] textarea,
section[data-testid="stSidebar"] div[data-baseweb="select"] * {{ color: {INK} !important; }}
section[data-testid="stSidebar"] input::placeholder {{ color: #6B7C93 !important; }}
section[data-testid="stSidebar"] h1, section[data-testid="stSidebar"] h2,
section[data-testid="stSidebar"] h3 {{ color: #fff !important; }}
section[data-testid="stSidebar"] .stButton > button {{
    background: transparent; color: #fff; border: 1px solid #3B516E;
}}
section[data-testid="stSidebar"] .stButton > button:hover {{ border-color: #3FD0A8; color: #3FD0A8; }}
section[data-testid="stSidebar"] hr {{ border-color: #2A3F5C; }}
</style>
"""

_SHIELD = f"""
<svg width="52" height="52" viewBox="0 0 52 52" fill="none" aria-hidden="true">
  <path d="M26 3 6 10v14c0 12 8.5 21 20 25 11.5-4 20-13 20-25V10L26 3Z"
        fill="{TEAL}" fill-opacity=".22" stroke="#3FD0A8" stroke-width="2.2" stroke-linejoin="round"/>
  <path d="m17 26 6.5 6.5L36 20" stroke="#fff" stroke-width="3.4"
        stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def inject_theme() -> None:
    """Call once, right after st.set_page_config()."""
    st.markdown(_CSS, unsafe_allow_html=True)


def render_hero() -> None:
    """Header band shown above the tabs."""
    # One unindented line: indented/multi-line HTML gets rendered as a code block by markdown.
    shield = " ".join(_SHIELD.split())
    html = (
        '<div class="cg-hero">'
        f"{shield}"
        "<div><h1>CyberGuardian Connect</h1>"
        "<p>Connect a security app or upload a report, then review incidents, "
        "ask the copilot, and download a PDF.</p></div>"
        '<div class="cg-status"><span class="cg-dot"></span>Signed in</div>'
        "</div>"
    )
    st.markdown(html, unsafe_allow_html=True)
