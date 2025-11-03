# 🕵️ Insider Threat Detection System

A proof-of-concept system for detecting suspicious conversations and insider threats in communication logs using NLP and graph-based machine learning.

## 📋 Overview

This system analyzes conversation logs (similar to Slack/Teams messages) to identify:
- **Data theft attempts** - attempts to steal or leak confidential data
- **Collusion** - secret coordination between employees
- **Insider trading** - suspicious financial discussions
- **Sabotage** - malicious intent to harm systems
- **Job poaching** - recruitment activities

## 🏗️ Architecture

The system uses a two-phase approach:

### Phase 1: NLP-Based Analysis
- Parses conversation logs from multiple people
- Uses **RoBERTa-base** (powerful transformer model, ~500MB) for sentiment analysis
- Fine-tuned on Twitter sentiment data for better detection
- Performs keyword-based pattern matching for threat detection
- Calculates suspicion scores for each message (0-1 scale)
- Stores all data in SQLite database

### Phase 2: Graph-Based Threat Detection
- Builds communication network graph using NetworkX
- Calculates centrality metrics (degree, betweenness, eigenvector)
- Analyzes communication patterns for anomalies
- Combines NLP scores with graph metrics
- Identifies and ranks potential insider threats

## 📁 Project Structure

```
forensics/
├── logs/                          # Conversation log files (25+ conversations)
│   ├── alice_bob_*.log            # Alice & Bob conversations
│   ├── alice_charlie_*.log        # Alice & Charlie conversations
│   ├── alice_david_*.log          # Alice & David conversations
│   ├── alice_eve_*.log            # Alice & Eve conversations
│   ├── bob_charlie_*.log          # Bob & Charlie conversations
│   ├── bob_eve_*.log              # Bob & Eve conversations
│   ├── charlie_eve_*.log          # Charlie & Eve conversations
│   ├── charlie_frank_*.log        # Charlie & Frank conversations
│   ├── david_charlie_*.log        # David & Charlie conversations
│   ├── david_frank_*.log          # David & Frank conversations
│   ├── eve_frank_*.log            # Eve & Frank conversations
│   ├── frank_bob_*.log            # Frank & Bob conversations
│   └── ... (25+ total conversations)
├── models/                        # NLP models cache (auto-created)
│   └── cardiffnlp/twitter-roberta-base-sentiment/
├── analyze_logs.py                # Phase 1: NLP analysis
├── detect_threats.py              # Phase 2: Graph analysis & detection
├── main.py                        # Main runner script
├── requirements.txt               # Python dependencies
├── README.md                      # This file
└── insider_threat.db             # SQLite database (generated)
```

## 🚀 Installation & Usage

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

This will install:
- `torch` - PyTorch for deep learning
- `transformers` - Hugging Face transformers (BERT models)
- `scikit-learn` - Machine learning utilities
- `networkx` - Graph analysis
- `numpy` - Numerical computing

**Note:** On first run, the NLP model (~500MB) will be downloaded and cached in the `models/` directory. Subsequent runs will use the cached model instantly.

### 2. Run the Analysis

Simply run the main script:

```bash
python main.py
```

Or run phases separately:

```bash
# Phase 1: Analyze logs
python analyze_logs.py

# Phase 2: Detect threats
python detect_threats.py
```

## 📊 Output

The system generates:

1. **Console Report** - Real-time analysis with:
   - Suspicion scores for each conversation
   - Detected threat patterns
   - Network metrics
   - Ranked list of potential threats
   - Primary insider threat identification

2. **SQLite Database** (`insider_threat.db`) with tables:
   - `conversations` - Log file metadata
   - `messages` - Individual messages with suspicion scores
   - `suspicious_patterns` - Detected threat patterns
   - `communication_graph` - Network edge data
   - `threat_assessment` - Final threat rankings

## 🗂️ Database Schema

### Query Examples

```bash
# Open database
sqlite3 insider_threat.db

# View all conversations
SELECT * FROM conversations;

# Find high-suspicion messages
SELECT sender, message, suspicion_score 
FROM messages 
WHERE suspicion_score > 0.5 
ORDER BY suspicion_score DESC;

# View threat patterns
SELECT * FROM suspicious_patterns;

# See final threat rankings
SELECT * FROM threat_assessment ORDER BY threat_score DESC;
```

## 🔍 How It Works

### Suspicion Scoring

Each message receives a suspicion score (0-1) based on:

1. **Keyword Matching (70% weight)**
   - Searches for suspicious terms related to data theft, collusion, etc.
   - Each keyword match increases the score
   
2. **Sentiment Analysis (30% weight)**
   - Uses RoBERTa-base (fine-tuned for sentiment) to analyze message sentiment
   - Negative sentiment contributes to higher suspicion
   - More accurate than DistilBERT at detecting subtle negative sentiment

### Threat Detection

Final threat scores combine:
- Average suspicion across all messages (50 pts max)
- Maximum single message suspicion (30 pts max)
- Pattern matching scores (weighted by threat type)
- Communication anomaly detection (based on frequency)
- Network centrality metrics

Risk levels:
- **CRITICAL**: Score > 80
- **HIGH**: Score > 50
- **MEDIUM**: Score > 25
- **LOW**: Score > 10
- **MINIMAL**: Score ≤ 10

## 📝 Log File Format

Logs should follow this format:

```
[YYYY-MM-DD HH:MM:SS] PersonName: Message content
[2025-01-15 09:23:45] Alice: Hey Bob, did you finish the report?
[2025-01-15 09:24:12] Bob: Yeah, just submitted it this morning.
```

## 🎯 Example Results

Based on the sample logs (25+ conversations, 6 people), the system identifies:
- **Alice** as the primary insider threat (CRITICAL risk)
  - Attempting to recruit others for data theft
  - Soliciting insider trading
  - Offering incentives for confidential information
  - Multiple collusion attempts
- **Eve** as a secondary threat (HIGH risk)
  - Attempting unauthorized access
  - Colluding with Alice for data theft
  - Requesting credentials improperly
- **Bob, Charlie, David & Frank** as normal employees
  - Appropriately reporting suspicious activity
  - Following security protocols
  - Normal work communications

## 🔧 Customization

### Adding New Threat Patterns

Edit `analyze_logs.py` and modify the `suspicious_keywords` dictionary:

```python
self.suspicious_keywords = {
    'your_pattern': ['keyword1', 'keyword2', ...],
}
```

### Adjusting Scoring Weights

Modify weights in `detect_threats.py`:

```python
threat_weights = {
    'data_theft': 10,
    'collusion': 8,
    # Add your weights
}
```

## ⚠️ Limitations

This is a **proof-of-concept**:
- Uses RoBERTa-base model (~500MB) for better accuracy
- Simple keyword matching (real systems use more sophisticated NLP)
- Limited to English text
- No temporal pattern analysis
- No user behavior baseline comparison

## 🚀 Future Enhancements

- Multi-language support
- Advanced transformer models (RoBERTa, GPT)
- Temporal anomaly detection
- User behavior profiling
- Real-time monitoring
- Web-based dashboard
- Alert system integration

## 📄 License

This is a proof-of-concept for educational purposes.

## 👤 Author

Created as a demonstration of NLP + Graph ML for insider threat detection.

