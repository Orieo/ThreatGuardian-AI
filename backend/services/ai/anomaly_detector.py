"""
ThreatGuardian AI - Anomaly Detection Service
Uses machine learning to detect unusual system behavior
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN
import joblib
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
import os

logger = logging.getLogger(__name__)


class AnomalyDetector:
    """
    Multi-layered anomaly detection using:
    1. Isolation Forest for outlier detection
    2. DBSCAN for cluster-based anomalies
    3. Statistical methods for time-series anomalies
    """
    
    def __init__(self, model_path: str = "ml_models/"):
        self.model_path = model_path
        self.isolation_forest = None
        self.scaler = None
        self.dbscan = None
        self.baseline_stats = {}
        self.is_trained = False
        
        # Load models if they exist
        self._load_models()
    
    def _load_models(self):
        """Load pre-trained models from disk"""
        try:
            if_path = os.path.join(self.model_path, "isolation_forest.pkl")
            scaler_path = os.path.join(self.model_path, "scaler.pkl")
            baseline_path = os.path.join(self.model_path, "baseline_stats.pkl")
            
            if all(os.path.exists(p) for p in [if_path, scaler_path, baseline_path]):
                self.isolation_forest = joblib.load(if_path)
                self.scaler = joblib.load(scaler_path)
                self.baseline_stats = joblib.load(baseline_path)
                self.is_trained = True
                logger.info("✓ Loaded pre-trained anomaly detection models")
            else:
                logger.info("No pre-trained models found, will train on first use")
        except Exception as e:
            logger.error(f"Error loading models: {e}")
    
    def _save_models(self):
        """Save trained models to disk"""
        try:
            os.makedirs(self.model_path, exist_ok=True)
            
            joblib.dump(self.isolation_forest, os.path.join(self.model_path, "isolation_forest.pkl"))
            joblib.dump(self.scaler, os.path.join(self.model_path, "scaler.pkl"))
            joblib.dump(self.baseline_stats, os.path.join(self.model_path, "baseline_stats.pkl"))
            
            logger.info("✓ Saved anomaly detection models")
        except Exception as e:
            logger.error(f"Error saving models: {e}")
    
    def train(self, training_data: pd.DataFrame):
        """
        Train anomaly detection models on clean baseline data
        
        Args:
            training_data: DataFrame with system metrics (clean data only)
        """
        logger.info("Training anomaly detection models...")
        
        # Feature engineering
        features = self._extract_features(training_data)
        
        if len(features) < 10:
            logger.warning("Insufficient training data, need at least 10 samples")
            return False
        
        # Train scaler
        self.scaler = StandardScaler()
        scaled_features = self.scaler.fit_transform(features)
        
        # Train Isolation Forest
        self.isolation_forest = IsolationForest(
            contamination=0.1,  # Expect 10% anomalies
            random_state=42,
            n_estimators=100
        )
        self.isolation_forest.fit(scaled_features)
        
        # Calculate baseline statistics
        self.baseline_stats = {
            'mean': features.mean().to_dict(),
            'std': features.std().to_dict(),
            'min': features.min().to_dict(),
            'max': features.max().to_dict(),
            'percentile_95': features.quantile(0.95).to_dict(),
            'percentile_99': features.quantile(0.99).to_dict(),
        }
        
        self.is_trained = True
        self._save_models()
        
        logger.info(f"✓ Trained on {len(features)} samples")
        return True
    
    def _extract_features(self, data: pd.DataFrame) -> pd.DataFrame:
        """
        Extract relevant features for anomaly detection
        
        Features include:
        - Process metrics (CPU, memory, count)
        - Network metrics (connections, bandwidth)
        - Behavioral patterns (new processes, suspicious ports)
        """
        features = pd.DataFrame()
        
        # Process features
        if 'cpu_percent' in data.columns:
            features['cpu_avg'] = data.groupby('timestamp')['cpu_percent'].mean()
            features['cpu_max'] = data.groupby('timestamp')['cpu_percent'].max()
            features['cpu_std'] = data.groupby('timestamp')['cpu_percent'].std().fillna(0)
        
        if 'memory_mb' in data.columns:
            features['memory_avg'] = data.groupby('timestamp')['memory_mb'].mean()
            features['memory_max'] = data.groupby('timestamp')['memory_mb'].max()
        
        if 'pid' in data.columns:
            features['process_count'] = data.groupby('timestamp')['pid'].nunique()
            features['new_processes'] = data.groupby('timestamp')['pid'].count()
        
        # Network features
        if 'remote_ip' in data.columns:
            features['unique_ips'] = data.groupby('timestamp')['remote_ip'].nunique()
            features['connection_count'] = data.groupby('timestamp')['remote_ip'].count()
        
        if 'remote_port' in data.columns:
            features['unique_ports'] = data.groupby('timestamp')['remote_port'].nunique()
            # Suspicious ports (common malware ports)
            suspicious_ports = [4444, 5555, 6666, 7777, 8888, 31337]
            features['suspicious_port_count'] = data.groupby('timestamp')['remote_port'].apply(
                lambda x: sum(1 for port in x if port in suspicious_ports)
            )
        
        if 'bytes_sent' in data.columns and 'bytes_received' in data.columns:
            features['total_bandwidth'] = data.groupby('timestamp')[['bytes_sent', 'bytes_received']].sum().sum(axis=1)
        
        return features.fillna(0)
    
    def detect_process_anomaly(self, process_data: Dict) -> Tuple[bool, float, str]:
        """
        Detect if a process exhibits anomalous behavior
        
        Returns:
            (is_anomaly, confidence_score, reason)
        """
        if not self.is_trained:
            return False, 0.0, "Model not trained"
        
        try:
            # Extract features
            features = pd.DataFrame([{
                'cpu_percent': process_data.get('cpu_percent', 0),
                'memory_mb': process_data.get('memory_mb', 0),
                'runtime_seconds': process_data.get('runtime_seconds', 0),
            }])
            
            # Scale features
            scaled_features = self.scaler.transform(features)
            
            # Predict anomaly
            prediction = self.isolation_forest.predict(scaled_features)[0]
            anomaly_score = self.isolation_forest.score_samples(scaled_features)[0]
            
            is_anomaly = prediction == -1
            confidence = abs(anomaly_score)
            
            # Determine reason
            reason = self._explain_process_anomaly(process_data)
            
            return is_anomaly, confidence, reason
            
        except Exception as e:
            logger.error(f"Error detecting process anomaly: {e}")
            return False, 0.0, str(e)
    
    def detect_network_anomaly(self, network_data: Dict) -> Tuple[bool, float, str]:
        """
        Detect if network connection exhibits anomalous behavior
        
        Returns:
            (is_anomaly, confidence_score, reason)
        """
        if not self.is_trained:
            return False, 0.0, "Model not trained"
        
        try:
            # Check for known suspicious patterns
            anomalies = []
            confidence = 0.0
            
            # Suspicious ports
            suspicious_ports = [4444, 5555, 6666, 7777, 8888, 31337, 1337]
            if network_data.get('remote_port') in suspicious_ports:
                anomalies.append(f"Suspicious port: {network_data['remote_port']}")
                confidence += 0.3
            
            # Excessive bandwidth
            if network_data.get('bytes_sent', 0) + network_data.get('bytes_received', 0) > 100_000_000:  # 100MB
                anomalies.append("Excessive bandwidth usage")
                confidence += 0.2
            
            # Connection to non-standard ports
            if network_data.get('remote_port', 0) > 49152:  # Dynamic/private ports
                anomalies.append("Connection to dynamic port range")
                confidence += 0.1
            
            # Check against baseline
            if self.baseline_stats:
                connection_count = network_data.get('connection_count', 0)
                if connection_count > self.baseline_stats.get('percentile_99', {}).get('connection_count', float('inf')):
                    anomalies.append("Unusual connection count")
                    confidence += 0.2
            
            is_anomaly = len(anomalies) > 0
            reason = "; ".join(anomalies) if anomalies else "Normal behavior"
            
            return is_anomaly, min(confidence, 1.0), reason
            
        except Exception as e:
            logger.error(f"Error detecting network anomaly: {e}")
            return False, 0.0, str(e)
    
    def _explain_process_anomaly(self, process_data: Dict) -> str:
        """Generate human-readable explanation for process anomaly"""
        reasons = []
        
        # Check CPU usage
        cpu = process_data.get('cpu_percent', 0)
        if cpu > self.baseline_stats.get('percentile_95', {}).get('cpu_avg', 100):
            reasons.append(f"High CPU usage ({cpu:.1f}%)")
        
        # Check memory usage
        memory = process_data.get('memory_mb', 0)
        if memory > self.baseline_stats.get('percentile_95', {}).get('memory_avg', float('inf')):
            reasons.append(f"High memory usage ({memory:.1f}MB)")
        
        # Check for suspicious process names
        name = process_data.get('name', '').lower()
        suspicious_keywords = ['mimikatz', 'netcat', 'nc.exe', 'psexec', 'powershell', 'cmd.exe']
        if any(keyword in name for keyword in suspicious_keywords):
            reasons.append(f"Suspicious process name: {name}")
        
        # Check for no digital signature (if available)
        if not process_data.get('is_signed', True):
            reasons.append("Unsigned executable")
        
        return "; ".join(reasons) if reasons else "Statistical anomaly detected"
    
    def detect_behavioral_anomaly(self, system_snapshot: Dict) -> List[Dict]:
        """
        Detect behavioral anomalies in system-wide activity
        
        Returns list of detected anomalies with details
        """
        anomalies = []
        
        try:
            # Check for process injection patterns
            parent_child_pairs = system_snapshot.get('process_relationships', [])
            for pair in parent_child_pairs:
                if self._is_suspicious_parent_child(pair):
                    anomalies.append({
                        'type': 'process_injection',
                        'severity': 'high',
                        'description': f"Suspicious parent-child relationship: {pair}"
                    })
            
            # Check for lateral movement indicators
            network_connections = system_snapshot.get('network_connections', [])
            smb_connections = [conn for conn in network_connections if conn.get('remote_port') in [445, 139]]
            if len(smb_connections) > 10:
                anomalies.append({
                    'type': 'lateral_movement',
                    'severity': 'critical',
                    'description': f"Excessive SMB connections ({len(smb_connections)})"
                })
            
            # Check for data exfiltration patterns
            high_bandwidth_conns = [
                conn for conn in network_connections 
                if (conn.get('bytes_sent', 0) + conn.get('bytes_received', 0)) > 50_000_000
            ]
            if len(high_bandwidth_conns) > 5:
                anomalies.append({
                    'type': 'data_exfiltration',
                    'severity': 'high',
                    'description': f"Potential data exfiltration: {len(high_bandwidth_conns)} high-bandwidth connections"
                })
            
        except Exception as e:
            logger.error(f"Error in behavioral anomaly detection: {e}")
        
        return anomalies
    
    def _is_suspicious_parent_child(self, relationship: Dict) -> bool:
        """Check if parent-child process relationship is suspicious"""
        parent = relationship.get('parent', '').lower()
        child = relationship.get('child', '').lower()
        
        # Suspicious patterns
        suspicious_patterns = [
            ('explorer.exe', 'powershell.exe'),
            ('winword.exe', 'cmd.exe'),
            ('excel.exe', 'powershell.exe'),
            ('outlook.exe', 'cmd.exe'),
        ]
        
        for parent_pattern, child_pattern in suspicious_patterns:
            if parent_pattern in parent and child_pattern in child:
                return True
        
        return False


# Example usage
if __name__ == "__main__":
    detector = AnomalyDetector()
    
    # Example process data
    process = {
        'cpu_percent': 85.0,
        'memory_mb': 512.0,
        'name': 'suspicious.exe',
        'runtime_seconds': 3600
    }
    
    is_anomaly, confidence, reason = detector.detect_process_anomaly(process)
    print(f"Anomaly: {is_anomaly}, Confidence: {confidence:.2f}, Reason: {reason}")