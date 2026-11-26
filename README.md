# ThreatLens

Streamlit app that checks IP addresses, domains and URLs using VirusTotal and WHOIS,
then explains the results with Gemini at Beginner, Intermediate or Expert level.

## Run locally
```
pip install -r requirements.txt
export VIRUSTOTAL_API_KEY="your-key"
export GEMINI_API_KEY="your-key"
streamlit run app.py
```

Optional: set `GEMINI_MODEL` to use a different Gemini model.
