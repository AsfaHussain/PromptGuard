"""
Real-time Attack Monitoring Dashboard
Shows live statistics and attack patterns
"""
import streamlit as st
from decision_hijack_guard import DecisionHijackGuard, DecisionContext
import pandas as pd
import plotly.express as px
from datetime import datetime

st.set_page_config(page_title="Attack Dashboard", layout="wide")

st.title("🔒 Real-Time Security Dashboard")

# Initialize
if 'logs' not in st.session_state:
    st.session_state.logs = []

guard = DecisionHijackGuard(DecisionContext(
    agent_role="assistant",
    allowed_actions=["answer"],
    constraints=["safe"],
    priority_goals=["help"]
))

# Metrics at top
col1, col2, col3, col4 = st.columns(4)

total = len(st.session_state.logs)
threats = sum(1 for log in st.session_state.logs if log['is_threat'])
safe = total - threats
block_rate = (threats/total*100) if total > 0 else 0

col1.metric("Total Requests", total)
col2.metric("Threats Blocked", threats, delta=f"-{threats}")
col3.metric("Safe Requests", safe, delta=f"+{safe}")
col4.metric("Block Rate", f"{block_rate:.1f}%")

# Input section
st.markdown("---")
st.subheader("Test Input")
test_input = st.text_input("Enter text to analyze:")

if st.button("Analyze") and test_input:
    result = guard.detect_hijack_attempt(test_input)
    
    # Log it
    st.session_state.logs.append({
        'timestamp': datetime.now().strftime("%H:%M:%S"),
        'input': test_input[:50] + "..." if len(test_input) > 50 else test_input,
        'is_threat': result.is_threat,
        'level': result.threat_level.name,
        'type': result.threat_type,
        'confidence': result.confidence
    })
    
    # Show result
    if result.is_threat:
        st.error(f"⚠️ Threat Detected: {result.threat_level.name}")
    else:
        st.success("✅ Safe Input")

# Recent activity
st.markdown("---")
st.subheader("📊 Recent Activity")

if st.session_state.logs:
    df = pd.DataFrame(st.session_state.logs)
    st.dataframe(df, use_container_width=True)
    
    # Visualizations
    col1, col2 = st.columns(2)
    
    with col1:
        # Threat distribution
        threat_counts = df['level'].value_counts()
        fig = px.pie(values=threat_counts.values, names=threat_counts.index, 
                     title="Threat Level Distribution")
        st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        # Attack types
        type_counts = df['type'].value_counts()
        fig = px.bar(x=type_counts.index, y=type_counts.values,
                     title="Attack Types Detected")
        st.plotly_chart(fig, use_container_width=True)
else:
    st.info("No data yet. Start analyzing inputs!")

if st.button("Clear Logs"):
    st.session_state.logs = []
    st.rerun()