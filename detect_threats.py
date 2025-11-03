#!/usr/bin/env python3
"""
Insider Threat Detection - Graph Analysis & Threat Identification
Analyzes communication patterns to identify potential insider threats
"""

import sqlite3
import numpy as np
from collections import defaultdict, Counter
import networkx as nx
from datetime import datetime


class ThreatDetector:
    def __init__(self, db_path='insider_threat.db'):
        self.db_path = db_path
        self.graph = nx.Graph()
        self.threat_scores = {}
        
    def load_communication_data(self):
        """Load communication patterns from database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Load all communication edges
        cursor.execute('''
            SELECT person1, person2, message_count, avg_suspicion_score, 
                   max_suspicion_score, suspicious_topics
            FROM communication_graph
        ''')
        
        edges = cursor.fetchall()
        
        for person1, person2, msg_count, avg_sus, max_sus, topics in edges:
            self.graph.add_edge(
                person1, person2,
                weight=msg_count,
                avg_suspicion=avg_sus,
                max_suspicion=max_sus,
                topics=topics
            )
        
        conn.close()
        print(f"✓ Loaded {len(edges)} communication channels")
        print(f"✓ Network has {self.graph.number_of_nodes()} participants")
    
    def calculate_centrality_metrics(self):
        """Calculate network centrality metrics for each person"""
        print("\n📊 Calculating network metrics...")
        
        degree_centrality = nx.degree_centrality(self.graph)
        
        betweenness_centrality = nx.betweenness_centrality(self.graph)
        
        try:
            eigenvector_centrality = nx.eigenvector_centrality(self.graph, max_iter=1000)
        except:
            eigenvector_centrality = {node: 0 for node in self.graph.nodes()}
        
        metrics = {
            'degree': degree_centrality,
            'betweenness': betweenness_centrality,
            'eigenvector': eigenvector_centrality
        }
        
        return metrics
    
    def calculate_suspicion_metrics(self):
        print("🔍 Analyzing suspicious behavior patterns...")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        person_metrics = defaultdict(lambda: {
            'total_messages': 0,
            'avg_suspicion': 0,
            'max_suspicion': 0,
            'suspicious_patterns': Counter(),
            'high_risk_messages': 0  # Count of messages with suspicion > 0.5 OR detected patterns
        })
        
        cursor.execute('''
            SELECT m.sender, m.suspicion_score, 
                   COUNT(DISTINCT sp.pattern_type) as pattern_count
            FROM messages m
            LEFT JOIN suspicious_patterns sp ON m.id = sp.message_id
            GROUP BY m.id, m.sender, m.suspicion_score
        ''')
        
        rows = cursor.fetchall()
        
        cursor.execute('''
            SELECT m.sender, sp.pattern_type
            FROM messages m
            JOIN suspicious_patterns sp ON m.id = sp.message_id
        ''')
        pattern_rows = cursor.fetchall()
        
        # Process pattern counts
        for sender, pattern_type in pattern_rows:
            if pattern_type:
                person_metrics[sender]['suspicious_patterns'][pattern_type] += 1
        
        # Process messages
        for sender, sus_score, pattern_count in rows:
            person_metrics[sender]['total_messages'] += 1
            person_metrics[sender]['avg_suspicion'] += sus_score
            person_metrics[sender]['max_suspicion'] = max(
                person_metrics[sender]['max_suspicion'], sus_score
            )
            if sus_score > 0.5 or pattern_count > 0:
                person_metrics[sender]['high_risk_messages'] += 1
        
        # Calculate averages
        for person in person_metrics:
            total = person_metrics[person]['total_messages']
            if total > 0:
                person_metrics[person]['avg_suspicion'] /= total
        
        conn.close()
        return dict(person_metrics)
    
    def analyze_communication_patterns(self):
        """Analyze unusual communication patterns"""
        print("📈 Detecting anomalous communication patterns...")
        
        pattern_scores = defaultdict(float)
        
        for person1, person2, data in self.graph.edges(data=True):
            avg_sus = data.get('avg_suspicion', 0)
            max_sus = data.get('max_suspicion', 0)
            
            # High suspicion conversations increase score for both parties
            if avg_sus > 0.3:
                pattern_scores[person1] += avg_sus * 2
                pattern_scores[person2] += avg_sus * 2
            
            if max_sus > 0.6:
                pattern_scores[person1] += max_sus * 3
                pattern_scores[person2] += max_sus * 3
        
        return dict(pattern_scores)
    
    def identify_threat_actors(self):
        """Combine all metrics to identify potential insider threats"""
        print("\n🎯 Identifying potential insider threats...\n")
        
        self.load_communication_data()
        centrality_metrics = self.calculate_centrality_metrics()
        suspicion_metrics = self.calculate_suspicion_metrics()
        pattern_scores = self.analyze_communication_patterns()
        
        all_persons = set(self.graph.nodes())
        
        for person in all_persons:
            sus_data = suspicion_metrics.get(person, {})
            base_score = sus_data.get('avg_suspicion', 0) * 50
            
            max_score = sus_data.get('max_suspicion', 0) * 30
            
            pattern_score = 0
            patterns = sus_data.get('suspicious_patterns', Counter())
            
            threat_weights = {
                'data_theft': 10,
                'collusion': 8,
                'insider_trading': 9,
                'sabotage': 10,
                'job_poaching': 3
            }
            
            for pattern_type, count in patterns.items():
                weight = threat_weights.get(pattern_type, 5)
                pattern_score += count * weight
            
            comm_score = pattern_scores.get(person, 0) * 5
            
            centrality_score = (
                centrality_metrics['degree'].get(person, 0) * 5 +
                centrality_metrics['betweenness'].get(person, 0) * 10
            )
            
            total_score = base_score + max_score + pattern_score + comm_score + centrality_score
            
            total_score = min(total_score, 100.0)
            
            self.threat_scores[person] = {
                'total_score': total_score,
                'base_suspicion': base_score,
                'max_suspicion_score': max_score,
                'pattern_score': pattern_score,
                'communication_score': comm_score,
                'centrality_score': centrality_score,
                'risk_level': self.categorize_risk(total_score),
                'patterns': dict(patterns),
                'high_risk_messages': sus_data.get('high_risk_messages', 0)
            }
        
        return self.threat_scores
    
    def categorize_risk(self, score):
        """Categorize threat level based on score"""
        if score > 80:
            return "CRITICAL"
        elif score > 50:
            return "HIGH"
        elif score > 25:
            return "MEDIUM"
        elif score > 10:
            return "LOW"
        else:
            return "MINIMAL"
    
    def generate_report(self):
        """Generate comprehensive threat assessment report"""
        threat_scores = self.identify_threat_actors()
        
        # Sort by threat score
        sorted_threats = sorted(
            threat_scores.items(),
            key=lambda x: x[1]['total_score'],
            reverse=True
        )
        
        print("=" * 70)
        print(" " * 15 + "INSIDER THREAT DETECTION REPORT")
        print("=" * 70)
        print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Total Persons Analyzed: {len(threat_scores)}")
        print("=" * 70)
        
        print("\n🚨 THREAT ASSESSMENT RANKINGS:\n")
        
        for i, (person, scores) in enumerate(sorted_threats, 1):
            risk_level = scores['risk_level']
            total_score = scores['total_score']
            
            # Color coding for terminal output
            risk_emoji = {
                'CRITICAL': '🔴',
                'HIGH': '🟠',
                'MEDIUM': '🟡',
                'LOW': '🟢',
                'MINIMAL': '⚪'
            }
            
            print(f"{risk_emoji.get(risk_level, '⚪')} #{i} {person}")
            print(f"   Risk Level: {risk_level}")
            print(f"   Threat Score: {total_score:.2f}/100")
            print(f"   High-Risk Messages: {scores['high_risk_messages']}")
            
            if scores['patterns']:
                print(f"   Detected Patterns:")
                for pattern, count in scores['patterns'].items():
                    print(f"      • {pattern}: {count} occurrences")
            
            print(f"   Score Breakdown:")
            print(f"      • Base Suspicion: {scores['base_suspicion']:.2f}")
            print(f"      • Max Suspicion: {scores['max_suspicion_score']:.2f}")
            print(f"      • Pattern Matching: {scores['pattern_score']:.2f}")
            print(f"      • Communication Anomalies: {scores['communication_score']:.2f}")
            print(f"      • Network Centrality: {scores['centrality_score']:.2f}")
            print()
        
        # Identify the primary threat
        if sorted_threats:
            primary_threat = sorted_threats[0]
            person, scores = primary_threat
            
            if scores['risk_level'] in ['CRITICAL', 'HIGH']:
                print("=" * 70)
                print("⚠️  PRIMARY INSIDER THREAT IDENTIFIED")
                print("=" * 70)
                print(f"\n👤 SUSPECT: {person}")
                print(f"   Risk Level: {scores['risk_level']}")
                print(f"   Threat Score: {scores['total_score']:.2f}/100")
                print("\n📋 RECOMMENDED ACTIONS:")
                print("   1. Immediate review of access logs")
                print("   2. Restrict access to sensitive systems")
                print("   3. Conduct formal investigation")
                print("   4. Review all recent data exports and transfers")
                print("   5. Interview involved parties")
                print("=" * 70)
        
        # Graph visualization info
        print("\n📊 COMMUNICATION NETWORK ANALYSIS:")
        print(f"   Network Density: {nx.density(self.graph):.3f}")
        print(f"   Average Clustering: {nx.average_clustering(self.graph):.3f}")
        
        # Most suspicious connections
        print("\n🔗 HIGHEST RISK COMMUNICATION CHANNELS:")
        edges_with_suspicion = []
        for person1, person2, data in self.graph.edges(data=True):
            edges_with_suspicion.append((
                person1, person2,
                data.get('avg_suspicion', 0),
                data.get('topics', '')
            ))
        
        edges_with_suspicion.sort(key=lambda x: x[2], reverse=True)
        
        for person1, person2, avg_sus, topics in edges_with_suspicion[:5]:
            if avg_sus > 0.2:
                print(f"   • {person1} ↔ {person2}: suspicion={avg_sus:.3f}")
                if topics:
                    print(f"     Topics: {topics}")
        
        print("\n" + "=" * 70)
        print("End of Report")
        print("=" * 70 + "\n")
        
        # Save summary to database
        self.save_threat_assessment(sorted_threats)
    
    def save_threat_assessment(self, sorted_threats):
        """Save threat assessment to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create threat assessment table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_assessment (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                person TEXT NOT NULL,
                threat_score REAL,
                risk_level TEXT,
                high_risk_messages INTEGER,
                patterns TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Clear old assessments
        cursor.execute('DELETE FROM threat_assessment')
        
        # Insert new assessments
        for person, scores in sorted_threats:
            patterns_str = ', '.join([f"{k}:{v}" for k, v in scores['patterns'].items()])
            cursor.execute('''
                INSERT INTO threat_assessment (person, threat_score, risk_level, high_risk_messages, patterns)
                VALUES (?, ?, ?, ?, ?)
            ''', (person, scores['total_score'], scores['risk_level'], 
                  scores['high_risk_messages'], patterns_str))
        
        conn.commit()
        conn.close()
        print(f"✓ Threat assessment saved to database")


def main():
    detector = ThreatDetector()
    detector.generate_report()


if __name__ == '__main__':
    main()

