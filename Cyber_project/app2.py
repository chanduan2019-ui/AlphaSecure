import streamlit as st
import subprocess
import pandas as pd
import time

# =========================
# PAGE CONFIG
# =========================
st.set_page_config(
    page_title="Smart Intrusion and Network Vulnerability Detection",
    layout="wide"
)

# =========================
# HEADER
# =========================
st.markdown(
    "<h1 style='text-align: center;'>🔐 Cyber Attack & Vulnerability Detection System</h1>",
    unsafe_allow_html=True
)

st.markdown("---")

# =========================
# SIDEBAR
# =========================
st.sidebar.title("⚙️ System Info")
st.sidebar.write("Model: Random Forest")
st.sidebar.write("Dataset: NSL-KDD")

st.sidebar.markdown("### Modules")
st.sidebar.write("- Intrusion Detection")
st.sidebar.write("- Vulnerability Assessment")
st.sidebar.write("- Risk Evaluation")
st.sidebar.write("- Automated Response")

# =========================
# RUN BUTTON
# =========================
st.markdown("## 🚀 Run Detection")

run = st.button("Analyze Network Traffic")

if run:
    with st.spinner("Analyzing network traffic..."):
        time.sleep(1)

        try:
            result = subprocess.run(
                ["python", "model.py"],
                capture_output=True,
                text=True
            )

            output = result.stdout.strip()

            if not output:
                st.error("No output from model.py. Check your file.")
            else:
                data = eval(output)

                st.markdown("## 📊 Analysis Result")

                col1, col2, col3 = st.columns(3)

                # =========================
                # PREDICTION
                # =========================
                if data["Prediction"] == "Attack":
                    col1.error("⚠️ Attack Detected")
                else:
                    col1.success("✅ Normal Traffic")

                # =========================
                # METRICS
                # =========================
                col2.metric("CVSS Score", data["CVSS Score"])
                col3.metric("Risk Level", data["Risk Level"])

                # =========================
                # DETAILS
                # =========================
                st.markdown("### 🔍 Details")

                st.info(f"🛡️ Vulnerability: {data['Vulnerability']}")
                st.write(f"📊 Risk Score: {data['Risk Score']}")
                st.write(f"⚙️ Action: {data['Action']}")

                # =========================
                # GRAPH
                # =========================
                st.markdown("### 📉 Traffic Overview")

                chart_data = pd.DataFrame({
                    "Type": ["Normal", "Attack"],
                    "Count": [70, 30]   # demo values
                })

                st.bar_chart(chart_data.set_index("Type"))

        except Exception as e:
            st.error(f"Error: {e}")