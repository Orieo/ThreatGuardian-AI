"""
ThreatGuardian AI - Process Monitoring Service
Continuously scans running processes and detects threats
"""

import psutil
import hashlib
import logging
import asyncio
from datetime import datetime
from typing import List, Dict, Optional
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


class ProcessMonitor:
    """Monitor running processes and detect threats"""
    
    def __init__(self, db_session, anomaly_detector=None, ioc_checker=None):
        self.db_session = db_session
        self.anomaly_detector = anomaly_detector
        self.ioc_checker = ioc_checker
        self.is_running = False
        
    def get_file_hash(self, file_path: str) -> Optional[str]:
        """Calculate SHA256 hash of a file"""
        try:
            sha256_hash = hashlib.sha256()
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except:
            return None
    
    def check_process_against_iocs(self, process_info: Dict, db: Session) -> tuple:
        """Check process against IOC database"""
        from backend.models.threat import IOC
        
        # Check process name
        iocs = db.query(IOC).filter(
            IOC.type == 'process',
            IOC.is_active == True
        ).all()
        
        for ioc in iocs:
            if ioc.value.lower() in process_info['name'].lower():
                return True, ioc.threat_name, ioc.confidence, ioc.severity
        
        # Check hash if available
        if process_info.get('hash_sha256'):
            hash_ioc = db.query(IOC).filter(
                IOC.type == 'hash',
                IOC.value == process_info['hash_sha256'],
                IOC.is_active == True
            ).first()
            
            if hash_ioc:
                return True, hash_ioc.threat_name, 95, hash_ioc.severity
        
        return False, None, 0, None
    
    def calculate_threat_score(self, process_info: Dict, ioc_match: bool, confidence: int) -> int:
        """Calculate threat score (0-100)"""
        score = 0
        
        # IOC match adds high score
        if ioc_match:
            score += confidence
        
        # High CPU usage
        if process_info['cpu_percent'] > 80:
            score += 15
        
        # High memory usage
        if process_info['memory_mb'] > 1000:
            score += 10
        
        # Suspicious process names
        suspicious_keywords = ['mimikatz', 'netcat', 'nc.exe', 'psexec', 'procdump', 
                              'pwdump', 'fgdump', 'crackmapexec', 'metasploit', 'meterpreter']
        
        for keyword in suspicious_keywords:
            if keyword in process_info['name'].lower():
                score += 40
                break
        
        # Process running from temp directory
        if process_info['path'] and any(temp in process_info['path'].lower() 
                                       for temp in ['\\temp\\', '\\tmp\\', 'appdata\\local\\temp']):
            score += 20
        
        # No executable path (suspicious)
        if not process_info['path']:
            score += 10
        
        return min(score, 100)
    
    def determine_threat_level(self, threat_score: int) -> str:
        """Determine threat level based on score"""
        if threat_score >= 90:
            return 'critical'
        elif threat_score >= 70:
            return 'high'
        elif threat_score >= 40:
            return 'medium'
        elif threat_score >= 20:
            return 'low'
        else:
            return 'info'
    
    def scan_processes(self) -> List[Dict]:
        """Scan all running processes"""
        from backend.models.threat import Process as ProcessModel
        
        processes = []
        
        for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_info', 'create_time']):
            try:
                # Get process info
                info = proc.info
                
                # Get executable path
                try:
                    exe_path = proc.exe()
                except:
                    exe_path = None
                
                # Get command line
                try:
                    cmdline = ' '.join(proc.cmdline())
                except:
                    cmdline = None
                
                # Get parent PID
                try:
                    parent_pid = proc.ppid()
                except:
                    parent_pid = None
                
                # Calculate memory in MB
                memory_mb = info['memory_info'].rss / (1024 * 1024) if info.get('memory_info') else 0
                
                # Get file hash (only for suspicious processes to save time)
                file_hash = None
                
                process_info = {
                    'pid': info['pid'],
                    'name': info['name'],
                    'path': exe_path,
                    'cmdline': cmdline,
                    'username': info.get('username'),
                    'parent_pid': parent_pid,
                    'cpu_percent': info.get('cpu_percent', 0.0),
                    'memory_mb': memory_mb,
                    'hash_sha256': file_hash,
                    'started_at': datetime.fromtimestamp(info['create_time']) if info.get('create_time') else None
                }
                
                # Check against IOCs
                ioc_match, threat_name, confidence, severity = self.check_process_against_iocs(
                    process_info, self.db_session
                )
                
                # Calculate threat score
                threat_score = self.calculate_threat_score(process_info, ioc_match, confidence)
                
                # Only store suspicious processes in database
                is_suspicious = threat_score >= 40  # Threshold for suspicion
                
                if is_suspicious or ioc_match:
                    # Get hash for suspicious processes
                    if exe_path and not file_hash:
                        file_hash = self.get_file_hash(exe_path)
                        process_info['hash_sha256'] = file_hash
                    
                    threat_level = self.determine_threat_level(threat_score)
                    
                    # Generate detection reason
                    reasons = []
                    if ioc_match:
                        reasons.append(f"Matches IOC: {threat_name}")
                    if process_info['cpu_percent'] > 80:
                        reasons.append("High CPU usage")
                    if process_info['memory_mb'] > 1000:
                        reasons.append("High memory usage")
                    if any(keyword in process_info['name'].lower() 
                          for keyword in ['mimikatz', 'netcat', 'psexec']):
                        reasons.append("Known malicious tool name")
                    if exe_path and any(temp in exe_path.lower() 
                                       for temp in ['\\temp\\', '\\tmp\\', 'appdata\\local\\temp']):
                        reasons.append("Running from temporary directory")
                    
                    detection_reason = "; ".join(reasons) if reasons else "Behavioral anomaly detected"
                    
                    # Check if process already exists in DB
                    existing = self.db_session.query(ProcessModel).filter(
                        ProcessModel.pid == process_info['pid']
                    ).first()
                    
                    if existing:
                        # Update existing
                        existing.cpu_percent = process_info['cpu_percent']
                        existing.memory_mb = process_info['memory_mb']
                        existing.last_seen = datetime.now()
                        existing.threat_score = threat_score
                        existing.is_suspicious = is_suspicious
                    else:
                        # Create new record
                        db_process = ProcessModel(
                            pid=process_info['pid'],
                            name=process_info['name'],
                            path=process_info['path'],
                            cmdline=process_info['cmdline'],
                            username=process_info['username'],
                            parent_pid=process_info['parent_pid'],
                            hash_sha256=process_info['hash_sha256'],
                            cpu_percent=process_info['cpu_percent'],
                            memory_mb=process_info['memory_mb'],
                            is_suspicious=is_suspicious,
                            threat_score=threat_score,
                            threat_level=threat_level,
                            detection_reason=detection_reason,
                            started_at=process_info['started_at']
                        )
                        self.db_session.add(db_process)
                
                # Add to list (all processes, not just suspicious)
                process_info['is_suspicious'] = is_suspicious
                process_info['threat_score'] = threat_score
                processes.append(process_info)
                
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        
        # Commit all changes
        try:
            self.db_session.commit()
        except Exception as e:
            logger.error(f"Error saving processes to database: {e}")
            self.db_session.rollback()
        
        return processes
    
    async def continuous_scan(self, interval: int = 30):
        """Continuously scan processes at specified interval"""
        self.is_running = True
        logger.info(f"🔍 Starting continuous process monitoring (interval: {interval}s)")
        
        while self.is_running:
            try:
                logger.info("🔍 Scanning processes...")
                processes = self.scan_processes()
                
                suspicious_count = sum(1 for p in processes if p['is_suspicious'])
                logger.info(f"✓ Scanned {len(processes)} processes, {suspicious_count} suspicious")
                
                # Wait for next scan
                await asyncio.sleep(interval)
                
            except Exception as e:
                logger.error(f"Error in continuous scan: {e}")
                await asyncio.sleep(interval)
    
    def stop(self):
        """Stop continuous scanning"""
        self.is_running = False
        logger.info("⏹️ Stopping process monitoring")


# Example usage
if __name__ == "__main__":
    from backend.core.database import SessionLocal
    
    db = SessionLocal()
    monitor = ProcessMonitor(db)
    
    print("Scanning processes...")
    processes = monitor.scan_processes()
    
    print(f"\nTotal processes: {len(processes)}")
    print(f"Suspicious processes: {sum(1 for p in processes if p['is_suspicious'])}")
    
    # Show suspicious ones
    suspicious = [p for p in processes if p['is_suspicious']]
    if suspicious:
        print("\n⚠️ Suspicious processes detected:")
        for proc in suspicious:
            print(f"  - {proc['name']} (PID: {proc['pid']}) - Score: {proc['threat_score']}")