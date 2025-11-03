#!/usr/bin/env python3
"""
Insider Threat Detection - Log Analysis Script
Processes conversation logs using NLP to detect suspicious patterns
"""

import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path
import warnings
warnings.filterwarnings('ignore')

# NLP and ML imports
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import torch
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


class LogAnalyzer:
    def __init__(self, logs_dir='logs', db_path='insider_threat.db', fresh_start=False):
        self.logs_dir = logs_dir
        self.db_path = db_path
        self.fresh_start = fresh_start
        self.setup_database()
        self.setup_model()
        
    def setup_database(self):
        """Initialize SQLite database with required tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Enable foreign keys and cascade deletes
        cursor.execute('PRAGMA foreign_keys = ON')
        
        # Clear database if fresh start requested
        if self.fresh_start:
            print("🔄 Starting fresh analysis (clearing existing data)...")
            cursor.execute('DELETE FROM suspicious_patterns')
            cursor.execute('DELETE FROM messages')
            cursor.execute('DELETE FROM communication_graph')
            cursor.execute('DELETE FROM conversations')
            conn.commit()
            print("✓ Database cleared")
        
        # Conversations table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS conversations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                log_file TEXT NOT NULL UNIQUE,
                person1 TEXT NOT NULL,
                person2 TEXT NOT NULL,
                timestamp DATETIME,
                last_analyzed DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Messages table with CASCADE delete
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id INTEGER NOT NULL,
                sender TEXT NOT NULL,
                message TEXT NOT NULL,
                timestamp DATETIME,
                suspicion_score REAL,
                sentiment_score REAL,
                FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
            )
        ''')
        
        # Suspicious patterns table with CASCADE delete
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS suspicious_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id INTEGER NOT NULL,
                pattern_type TEXT,
                confidence REAL,
                detected_keywords TEXT,
                FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE
            )
        ''')
        
        # Communication graph table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS communication_graph (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                person1 TEXT NOT NULL,
                person2 TEXT NOT NULL,
                message_count INTEGER,
                avg_suspicion_score REAL,
                max_suspicion_score REAL,
                suspicious_topics TEXT,
                UNIQUE(person1, person2)
            )
        ''')
        
        conn.commit()
        conn.close()
        print(f"✓ Database initialized: {self.db_path}")
        
    def setup_model(self):
        """Load pre-trained NLP model for sentiment/threat analysis"""
        # Using RoBERTa-base - more powerful than DistilBERT (~500MB)
        # Fine-tuned for sentiment analysis on Twitter data
        model_name = "cardiffnlp/twitter-roberta-base-sentiment"
        model_cache_dir = Path("models")
        model_cache_dir.mkdir(exist_ok=True)
        
        model_path = model_cache_dir / model_name
        
        # Check if model is already cached locally
        if model_path.exists() and (model_path / "config.json").exists():
            print(f"Loading NLP model from local cache ({model_path})...")
            self.tokenizer = AutoTokenizer.from_pretrained(str(model_path), local_files_only=True)
            self.model = AutoModelForSequenceClassification.from_pretrained(str(model_path), local_files_only=True)
        else:
            print(f"Downloading NLP model (this only happens once)...")
            print(f"Model will be cached in: {model_path}")
            # Download from Hugging Face and save locally
            self.tokenizer = AutoTokenizer.from_pretrained(model_name)
            self.model = AutoModelForSequenceClassification.from_pretrained(model_name)
            
            # Save to local cache
            self.tokenizer.save_pretrained(str(model_path))
            self.model.save_pretrained(str(model_path))
            print(f"✓ Model downloaded and cached successfully")
        
        self.model.eval()
        
        # Define suspicious keywords and patterns
        self.suspicious_keywords = {
            'data_theft': ['steal', 'copy', 'download', 'extract', 'database', 'confidential', 
                          'export', 'backup', 'leak', 'share data', 'client list', 'credentials'],
            'collusion': ['secret', 'don\'t tell', 'between us', 'keep quiet', 'privately',
                         'off the record', 'confidential', 'hush', 'cover up'],
            'insider_trading': ['stock', 'shares', 'insider', 'investment', 'merger', 
                               'acquisition', 'deal', 'announcement'],
            'sabotage': ['delete', 'destroy', 'corrupt', 'damage', 'break', 'sabotage',
                        'ruin', 'harm'],
            'job_poaching': ['competitor', 'another company', 'offer', 'recruit', 'salary',
                            'signing bonus', 'job opportunity', 'switch jobs']
        }
        
        print("✓ NLP model loaded successfully")
        
    def parse_log_file(self, log_path):
        """Parse a log file and extract messages"""
        messages = []
        pattern = r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] ([^:]+): (.+)'
        
        with open(log_path, 'r') as f:
            for line in f:
                match = re.match(pattern, line.strip())
                if match:
                    timestamp_str, sender, message = match.groups()
                    timestamp = datetime.strptime(timestamp_str, '%Y-%m-%d %H:%M:%S')
                    messages.append({
                        'timestamp': timestamp,
                        'sender': sender.strip(),
                        'message': message.strip()
                    })
        
        return messages
    
    def calculate_suspicion_score(self, text):
        """Calculate suspicion score using NLP and keyword matching"""
        # Keyword-based scoring
        keyword_score = 0
        detected_patterns = []
        detected_keywords = []
        
        text_lower = text.lower()
        
        for pattern_type, keywords in self.suspicious_keywords.items():
            for keyword in keywords:
                if keyword in text_lower:
                    keyword_score += 1
                    detected_patterns.append(pattern_type)
                    detected_keywords.append(keyword)
        
        # Normalize keyword score (0-1 range)
        keyword_score = min(keyword_score / 5.0, 1.0)
        
        # Sentiment analysis using transformer model
        try:
            inputs = self.tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
            with torch.no_grad():
                outputs = self.model(**inputs)
                probs = torch.nn.functional.softmax(outputs.logits, dim=-1)
                # RoBERTa sentiment model: LABEL_0=negative, LABEL_1=neutral, LABEL_2=positive
                # Use negative sentiment probability for suspicion scoring
                negative_prob = probs[0][0].item()  # Negative sentiment
                neutral_prob = probs[0][1].item()   # Neutral sentiment
                positive_prob = probs[0][2].item()  # Positive sentiment
                # Higher negative sentiment = higher suspicion
                # Lower positive sentiment = higher suspicion
                sentiment_score = negative_prob + (1 - positive_prob) * 0.5
                sentiment_score = min(sentiment_score, 1.0)
        except Exception as e:
            sentiment_score = 0.5
        
        # Combined suspicion score (weighted average)
        suspicion_score = (keyword_score * 0.7) + (sentiment_score * 0.3)
        
        return suspicion_score, sentiment_score, detected_patterns, detected_keywords
    
    def analyze_conversation(self, log_path):
        """Analyze a single conversation log file"""
        log_file = os.path.basename(log_path)
        print(f"\nAnalyzing: {log_file}")
        
        messages = self.parse_log_file(log_path)
        if not messages:
            print(f"  ⚠ No messages found in {log_file}")
            return
        
        # Extract participants from filename (e.g., alice_bob_1.log)
        filename = os.path.splitext(log_file)[0]
        parts = filename.split('_')
        if len(parts) >= 2:
            person1, person2 = parts[0].capitalize(), parts[1].capitalize()
        else:
            person1, person2 = "Unknown", "Unknown"
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Enable foreign keys
        cursor.execute('PRAGMA foreign_keys = ON')
        
        # Check if conversation already exists and delete old data if so
        cursor.execute('SELECT id FROM conversations WHERE log_file = ?', (log_file,))
        existing = cursor.fetchone()
        
        if existing:
            # Delete old conversation and cascade will delete messages/patterns
            print(f"  ↻ Updating existing conversation (removing old data)...")
            cursor.execute('DELETE FROM conversations WHERE log_file = ?', (log_file,))
        
        # Insert conversation
        cursor.execute('''
            INSERT INTO conversations (log_file, person1, person2, timestamp)
            VALUES (?, ?, ?, ?)
        ''', (log_file, person1, person2, messages[0]['timestamp']))
        
        conversation_id = cursor.lastrowid
        
        # Analyze each message
        total_suspicion = 0
        for msg in messages:
            suspicion_score, sentiment_score, patterns, keywords = self.calculate_suspicion_score(msg['message'])
            total_suspicion += suspicion_score
            
            # Insert message
            cursor.execute('''
                INSERT INTO messages (conversation_id, sender, message, timestamp, suspicion_score, sentiment_score)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (conversation_id, msg['sender'], msg['message'], msg['timestamp'], suspicion_score, sentiment_score))
            
            message_id = cursor.lastrowid
            
            # Insert suspicious patterns if detected
            if patterns and suspicion_score > 0.3:
                for pattern_type in set(patterns):
                    cursor.execute('''
                        INSERT INTO suspicious_patterns (message_id, pattern_type, confidence, detected_keywords)
                        VALUES (?, ?, ?, ?)
                    ''', (message_id, pattern_type, suspicion_score, ', '.join(keywords)))
        
        avg_suspicion = total_suspicion / len(messages)
        max_suspicion = max([msg.get('suspicion_score', 0) for msg in messages] + [suspicion_score])
        
        # Collect unique patterns for topics
        all_patterns = []
        for msg in messages:
            _, _, patterns, _ = self.calculate_suspicion_score(msg['message'])
            if patterns:
                all_patterns.extend(patterns)
        
        # Update communication graph
        cursor.execute('''
            INSERT OR REPLACE INTO communication_graph 
            (person1, person2, message_count, avg_suspicion_score, max_suspicion_score, suspicious_topics)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (person1, person2, len(messages), avg_suspicion, max_suspicion, ', '.join(set(all_patterns)) if all_patterns else ''))
        
        conn.commit()
        conn.close()
        
        print(f"  ✓ Processed {len(messages)} messages")
        print(f"  ✓ Average suspicion score: {avg_suspicion:.3f}")
        if avg_suspicion > 0.3:
            print(f"  ⚠ WARNING: High suspicion level detected!")
    
    def analyze_all_logs(self):
        """Process all log files in the logs directory"""
        log_files = list(Path(self.logs_dir).glob('*.log'))
        
        if not log_files:
            print(f"No log files found in {self.logs_dir}")
            return
        
        print(f"\n{'='*60}")
        print(f"Starting analysis of {len(log_files)} log files")
        print(f"{'='*60}")
        
        for log_path in sorted(log_files):
            self.analyze_conversation(str(log_path))
        
        print(f"\n{'='*60}")
        print(f"Analysis complete! Results stored in {self.db_path}")
        print(f"{'='*60}\n")
        
        self.print_summary()
    
    def print_summary(self):
        """Print a summary of the analysis"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        print("\n📊 ANALYSIS SUMMARY")
        print("=" * 60)
        
        # Total stats
        cursor.execute("SELECT COUNT(*) FROM conversations")
        conv_count = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM messages")
        msg_count = cursor.fetchone()[0]
        
        print(f"Total conversations analyzed: {conv_count}")
        print(f"Total messages processed: {msg_count}")
        
        # Suspicious conversations
        cursor.execute('''
            SELECT c.log_file, cg.avg_suspicion_score, cg.max_suspicion_score
            FROM conversations c
            JOIN communication_graph cg ON (c.person1 = cg.person1 AND c.person2 = cg.person2)
            WHERE cg.avg_suspicion_score > 0.3
            ORDER BY cg.avg_suspicion_score DESC
        ''')
        
        suspicious = cursor.fetchall()
        if suspicious:
            print(f"\n⚠️  HIGH RISK CONVERSATIONS: {len(suspicious)}")
            for log_file, avg_score, max_score in suspicious:
                print(f"  • {log_file}: avg={avg_score:.3f}, max={max_score:.3f}")
        
        # Pattern detection
        cursor.execute('''
            SELECT pattern_type, COUNT(*) as count, AVG(confidence) as avg_confidence
            FROM suspicious_patterns
            GROUP BY pattern_type
            ORDER BY count DESC
        ''')
        
        patterns = cursor.fetchall()
        if patterns:
            print(f"\n🔍 DETECTED THREAT PATTERNS:")
            for pattern, count, confidence in patterns:
                print(f"  • {pattern}: {count} occurrences (confidence: {confidence:.3f})")
        
        conn.close()


def main():
    analyzer = LogAnalyzer()
    analyzer.analyze_all_logs()


if __name__ == '__main__':
    main()

