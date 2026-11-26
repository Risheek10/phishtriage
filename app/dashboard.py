"""P4: Streamlit dashboard. Run with: streamlit run app/dashboard.py"""
import streamlit as st
import pandas as pd
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))

from phishtriage.db import list_results, init_db

st.set_page_config(
    page_title="PhishTriage Dashboard",
    layout="wide"
)

st.title("PhishTriage")

init_db()

rows = list_results()

if not rows:
    st.info("No results available.")
    st.stop()

df = pd.DataFrame(rows)

st.metric(
    "Emails Analyzed",
    len(df)
)

st.dataframe(df, use_container_width=True)

st.subheader("Risk Distribution")

counts = df["level"].value_counts()

st.bar_chart(counts)
