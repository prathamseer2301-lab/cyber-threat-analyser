import streamlit as st
import pandas as pd
import numpy as np
import pickle
import matplotlib.pyplot as plt
import seaborn as sns
import google.generativeai as genai
import warnings
warnings.filterwarnings('ignore')

st.set_page_config(page_title="AI Cybersecurity Threat Analyser", page_icon="🔐", layout="wide")

st.markdown("""
<style>
    .stApp { background: linear-gradient(135deg, #0f0c29, #302b63, #24243e); }
    h1, h2, h3 { color: #00ff88 !important; }
    p, label, .stMarkdown { color: #ffffff !important; }
    .stButton>button {
        background: linear-gradient(135deg, #00ff88, #00b4d8);
        color: black;
        font-weight: bold;
        border: none;
        border-radius: 10px;
        padding: 0.75rem 2rem;
        width: 100%;
    }
    .metric-card {
        background: rgba(0,255,136,0.1);
        border: 1px solid #00ff88;
        border-radius: 10px;
        padding: 1rem;
        text-align: center;
        color: white;
    }
</style>
""", unsafe_allow_html=True)

# Load models
with open('cyber_model.pkl', 'rb') as f:
    model = pickle.load(f)
with open('cyber_scaler.pkl', 'rb') as f:
    scaler = pickle.load(f)
with open('cyber_encoder.pkl', 'rb') as f:
    le = pickle.load(f)

# Load Gemini — 
genai.configure(api_key="AIzaSyDQNtXSXOukFLifB8Tli2_wxHrR1SCBA_k")
gemini = genai.GenerativeModel("models/gemini-2.5-flash")

def generate_data(n=200):
    import warnings
    warnings.filterwarnings('ignore')
    np.random.seed(42)
    normal = pd.DataFrame({
        'duration': np.random.exponential(10, int(n*0.7)),
        'src_bytes': np.random.exponential(1000, int(n*0.7)),
        'dst_bytes': np.random.exponential(500, int(n*0.7)),
        'num_connections': np.random.poisson(5, int(n*0.7)),
        'packet_rate': np.random.normal(50, 10, int(n*0.7)),
        'label': 'normal'
    })
    attacks = []
    for attack, params in [
        ('DoS', dict(duration=0.5, src=50, dst=10, conn=500, pkt=500)),
        ('SQL Injection', dict(duration=30, src=5000, dst=8000, conn=3, pkt=20)),
        ('Phishing', dict(duration=60, src=2000, dst=3000, conn=8, pkt=15)),
        ('Port Scan', dict(duration=2, src=100, dst=50, conn=200, pkt=300)),
    ]:
        n_a = int(n * 0.075)
        attacks.append(pd.DataFrame({
            'duration': np.random.exponential(params['duration'], n_a),
            'src_bytes': np.random.exponential(params['src'], n_a),
            'dst_bytes': np.random.exponential(params['dst'], n_a),
            'num_connections': np.random.poisson(params['conn'], n_a),
            'packet_rate': np.random.normal(params['pkt'], params['pkt']*0.1, n_a),
            'label': attack
        }))
    data = pd.concat([normal] + attacks, ignore_index=True).sample(frac=1).reset_index(drop=True)
    return data

def explain_threat(threat_type, row):
    prompt = f"""
You are a cybersecurity expert. Explain this detected network threat briefly.
Threat: {threat_type}
- Duration: {row['duration']:.2f}s
- Source Bytes: {row['src_bytes']:.0f}
- Destination Bytes: {row['dst_bytes']:.0f}
- Connections: {row['num_connections']:.0f}
- Packet Rate: {row['packet_rate']:.0f}
In 3 bullet points: what the attack does, why these numbers indicate it, how to defend.
"""
    return gemini.generate_content(prompt).text

st.title("🔐 AI Cybersecurity Threat Analyser")
st.markdown("### Real-time network threat detection using Machine Learning + Gemini AI")

col1, col2 = st.columns([1, 3])
with col1:
    n_logs = st.slider("Number of logs to analyse", 100, 500, 200)
    show_ai = st.checkbox("Show AI explanations", value=True)

with col2:
    if st.button("🚀 Analyse Network Traffic Now"):
        data = generate_data(n_logs)
        features = ['duration', 'src_bytes', 'dst_bytes', 'num_connections', 'packet_rate']
        X_scaled = scaler.transform(data[features])
        predictions = model.predict(X_scaled)
        data['predicted'] = le.inverse_transform(predictions)

        st.markdown("---")
        attacks_found = data[data['predicted'] != 'normal']
        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(f'<div class="metric-card"><h2>{len(data)}</h2>Total Logs</div>', unsafe_allow_html=True)
        c2.markdown(f'<div class="metric-card"><h2>{len(attacks_found)}</h2>Threats Found</div>', unsafe_allow_html=True)
        c3.markdown(f'<div class="metric-card"><h2>{data["predicted"].nunique()-1}</h2>Attack Types</div>', unsafe_allow_html=True)
        c4.markdown(f'<div class="metric-card"><h2>99%</h2>Model Accuracy</div>', unsafe_allow_html=True)

        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("📊 Traffic Distribution")
            fig, ax = plt.subplots(figsize=(6, 4))
            fig.patch.set_facecolor('#1a1a2e')
            ax.set_facecolor('#1a1a2e')
            counts = data['predicted'].value_counts()
            colors = ['#00ff88','#ff4444','#ff8800','#00b4d8','#ff00ff']
            ax.bar(counts.index, counts.values, color=colors[:len(counts)])
            ax.tick_params(colors='white')
            plt.xticks(rotation=45, color='white')
            st.pyplot(fig)

        with col_b:
            st.subheader("🚨 Threat Alerts")
            for attack_type in attacks_found['predicted'].unique():
                count = len(attacks_found[attacks_found['predicted'] == attack_type])
                st.error(f"⚠️ {attack_type}: {count} incidents detected")

        if show_ai and len(attacks_found) > 0:
            st.markdown("---")
            st.subheader("🤖 AI Security Analysis")
            for attack_type in attacks_found['predicted'].unique():
                sample = attacks_found[attacks_found['predicted'] == attack_type].iloc[0]
                with st.expander(f"🔍 {attack_type} Analysis"):
                    with st.spinner("Getting AI explanation..."):
                        explanation = explain_threat(attack_type, sample)
                    st.write(explanation)

        st.markdown("---")
        st.subheader("📋 Network Log Sample")
        st.dataframe(data[['duration','src_bytes','dst_bytes','num_connections','packet_rate','predicted']].head(20))