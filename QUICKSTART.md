# 🚀 Quick Start Guide

## Fastest Way to Run

```bash
./run.sh
```

This will automatically:
1. Create a virtual environment
2. Install all dependencies
3. Run the complete analysis
4. Generate the threat report

## Manual Installation

If you prefer to install manually:

```bash
# Install dependencies
pip install -r requirements.txt

# Run the system
python3 main.py
```

## What Gets Created

After running, you'll have:
- **insider_threat.db** - SQLite database with all analysis results
- Console output with threat rankings and identified insider threats

## Understanding the Output

### Risk Levels
- 🔴 **CRITICAL** (Score > 80): Immediate action required
- 🟠 **HIGH** (Score > 50): Serious threat, investigate
- 🟡 **MEDIUM** (Score > 25): Monitor closely
- 🟢 **LOW** (Score > 10): Minor concerns
- ⚪ **MINIMAL** (Score ≤ 10): Normal behavior

### Sample Output

```
🚨 THREAT ASSESSMENT RANKINGS:

🔴 #1 Alice
   Risk Level: CRITICAL
   Threat Score: 87.45/100
   High-Risk Messages: 5
   Detected Patterns:
      • data_theft: 3 occurrences
      • collusion: 4 occurrences
      • job_poaching: 2 occurrences
```

## Exploring the Database

```bash
# Open the database
sqlite3 insider_threat.db

# View threat rankings
SELECT person, threat_score, risk_level 
FROM threat_assessment 
ORDER BY threat_score DESC;

# Find most suspicious messages
SELECT sender, message, suspicion_score 
FROM messages 
WHERE suspicion_score > 0.6 
ORDER BY suspicion_score DESC 
LIMIT 10;

# See detected patterns
SELECT m.sender, m.message, sp.pattern_type, sp.confidence
FROM messages m
JOIN suspicious_patterns sp ON m.id = sp.message_id
ORDER BY sp.confidence DESC;
```

## The Sample Scenario

The included logs tell a story:
1. **Alice, Bob, and Charlie** are coworkers
2. **Normal conversations** about work projects
3. **Bob** mentions a job opportunity at TechCorp
4. **Alice** escalates - tries to recruit Charlie to steal company data
5. **Charlie** reports this to Bob
6. **Bob and Charlie** decide to report Alice to compliance

The system correctly identifies **Alice** as the insider threat!

## Customizing for Your Data

1. Replace files in `logs/` with your own conversation logs
2. Follow the format: `[YYYY-MM-DD HH:MM:SS] PersonName: Message`
3. Run `python3 main.py` again
4. Review the new threat rankings

## Troubleshooting

### Import Errors
```bash
pip install -r requirements.txt --upgrade
```

### CUDA/GPU Errors
The system works fine on CPU. If you see GPU warnings, they're safe to ignore.

### Model Download
First run downloads ~500MB of RoBERTa models from Hugging Face and caches them in the `models/` directory. This only happens once - subsequent runs load instantly from the local cache.

## Next Steps

- Review the full **README.md** for architecture details
- Examine the code in `analyze_logs.py` and `detect_threats.py`
- Customize threat patterns and scoring weights
- Add your own conversation logs
- Query the database for deeper insights

## Performance

- **Sample dataset** (25+ logs, ~200+ messages, 6 people): ~45 seconds (first run), ~15 seconds (subsequent runs)
- **Medium dataset** (100 logs): ~3-4 minutes
- **Large dataset** (1000+ logs): 15-25 minutes

Model loading is the slowest part on first run (cached afterward). The RoBERTa model provides better accuracy than DistilBERT but requires more memory (~800MB).

