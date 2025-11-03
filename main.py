#!/usr/bin/env python3
"""
Insider Threat Detection System - Main Runner
Complete POC for detecting suspicious conversations and insider threats
"""

import os
import sys
import argparse
from pathlib import Path

# ASCII Art Banner
BANNER = """
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🕵️  INSIDER THREAT DETECTION SYSTEM                         ║
║                                                               ║
║   Analyzing communication logs for suspicious patterns        ║
║   Using NLP + Graph-based Machine Learning                    ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"""


def check_dependencies():
    """Check if required dependencies are installed"""
    required = ['transformers', 'torch', 'sklearn', 'networkx', 'numpy']
    missing = []
    
    for module in required:
        try:
            __import__(module)
        except ImportError:
            missing.append(module)
    
    if missing:
        print("⚠️  Missing dependencies detected!")
        print(f"   Please install: {', '.join(missing)}")
        print("\n   Run: pip install -r requirements.txt")
        return False
    return True


def check_logs_directory():
    """Check if logs directory exists and has files"""
    logs_dir = Path('logs')
    if not logs_dir.exists():
        print("⚠️  Error: 'logs' directory not found!")
        return False
    
    log_files = list(logs_dir.glob('*.log'))
    if not log_files:
        print("⚠️  Error: No .log files found in 'logs' directory!")
        return False
    
    print(f"✓ Found {len(log_files)} log files to analyze")
    return True


def main():
    parser = argparse.ArgumentParser(description='Insider Threat Detection System')
    parser.add_argument('--fresh', action='store_true', 
                       help='Start fresh analysis (clear existing database)')
    parser.add_argument('--update', action='store_true', default=True,
                       help='Update existing conversations (default behavior)')
    args = parser.parse_args()
    
    # Determine mode
    fresh_start = args.fresh
    
    print(BANNER)
    print("Initializing Insider Threat Detection System...\n")
    
    if fresh_start:
        print("⚠️  FRESH START MODE: Existing database will be cleared\n")
    else:
        print("📝 UPDATE MODE: Existing conversations will be updated\n")
    
    # Check dependencies
    print("Step 1: Checking dependencies...")
    if not check_dependencies():
        sys.exit(1)
    print("✓ All dependencies installed\n")
    
    # Check logs
    print("Step 2: Checking log files...")
    if not check_logs_directory():
        sys.exit(1)
    print()
    
    # Phase 1: Analyze logs with NLP
    print("=" * 70)
    print("PHASE 1: NLP-BASED LOG ANALYSIS")
    print("=" * 70)
    print("Analyzing conversations using transformer models...")
    print("This will classify messages as normal vs suspicious\n")
    
    try:
        from analyze_logs import LogAnalyzer
        analyzer = LogAnalyzer(fresh_start=fresh_start)
        analyzer.analyze_all_logs()
    except Exception as e:
        print(f"❌ Error during log analysis: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    
    # Phase 2: Graph-based threat detection
    print("\n" + "=" * 70)
    print("PHASE 2: GRAPH-BASED THREAT DETECTION")
    print("=" * 70)
    print("Analyzing communication networks and identifying threats...\n")
    
    try:
        from detect_threats import ThreatDetector
        detector = ThreatDetector()
        detector.generate_report()
    except Exception as e:
        print(f"❌ Error during threat detection: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    
    # Completion
    print("\n" + "=" * 70)
    print("✅ ANALYSIS COMPLETE")
    print("=" * 70)
    print("\n📁 Results saved to: insider_threat.db")
    print("📊 Database contains:")
    print("   • Analyzed conversations and messages")
    print("   • Suspicion scores for each message")
    print("   • Detected threat patterns")
    print("   • Communication graph data")
    print("   • Final threat assessment rankings")
    print("\n💡 You can query the database using:")
    print("   sqlite3 insider_threat.db")
    print("\n" + "=" * 70)


if __name__ == '__main__':
    main()

