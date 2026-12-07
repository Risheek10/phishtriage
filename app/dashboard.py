"""P4: Streamlit dashboard. Run with: streamlit run app/dashboard.py"""
import tempfile
import streamlit as st
import pandas as pd
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))

from phishtriage.db import list_results, init_db
from phishtriage.pipeline import run_email

st.set_page_config(
    page_title="PhishTriage Dashboard",
    layout="wide"
)

st.title("PhishTriage")

init_db()

st.header("Analyze Email")

uploaded_file = st.file_uploader(
    "Upload a .eml file",
    type=["eml"]
)

if uploaded_file:
    with tempfile.NamedTemporaryFile(
        delete=False,
        suffix=".eml"
    ) as tmp:
        tmp.write(uploaded_file.read())
        tmp_path = tmp.name

    try:
        verdict = run_email(tmp_path)

        st.success("Analysis Complete")

        col1, col2 = st.columns(2)

        with col1:
            st.metric("Score", verdict.score)

        with col2:
            st.metric("Classification", verdict.level)

        st.subheader("Suggested Action")
        st.write(verdict.suggested_action)

        st.subheader("Reasons")
        for reason in verdict.reasons:
            st.write(f"• {reason}")

    except Exception as e:
        st.error(f"Analysis failed: {e}")
        st.exception(e)

st.divider()

st.header("Historical Results")

rows = list_results()

if rows:
    df = pd.DataFrame(rows)

    st.metric(
        "Emails Analyzed",
        len(df)
    )

    st.dataframe(df, use_container_width=True)

    if "level" in df.columns:
        st.subheader("Risk Distribution")
        counts = df["level"].value_counts()
        st.bar_chart(counts)
else:
    st.info("No results available.")