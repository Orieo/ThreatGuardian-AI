"""
ThreatGuardian AI - Automated Response Engine
Handles threat containment and remediation with rollback support
"""

import psutil
import os
import shutil
import logging
import json
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from enum import Enum
import subprocess
import platform

logger = logging.getLogger(__name__)


class ResponseResult(Enum):
    """Response action result codes"""
    SUCCESS = "success"
    FAILED = "failed"
    PARTIAL = "partial"
    ROLLED_BACK = "rolled_back"
    REQUIRES_APPROVAL = "requires_approval"


class ResponseEngine:
    """
    Automated threat response with safety controls and rollback
    """
    
    def __init__(self, quarantine_dir: str = "data/quarantine/"):
        self.quarantine_dir = quarantine_dir
        self.is_windows = platform.system() == "Windows"
        self.action_history = []
        
        # Create quarantine directory
        os.makedirs(self.quarantine_dir, exist_ok=True)
        
        logger.info(f"✓ Response engine initialized (Platform: {platform.system()})")
    
    def kill_process(self, pid: int, force: bool = False) -> Tuple[ResponseResult, Dict]:
        """
        Terminate a suspicious process
        
        Args:
            pid: Process ID to kill
            force: Use SIGKILL (True) or SIGTERM (False)
        
        Returns:
            (result, details)
        """
        try:
            process = psutil.Process(pid)
            process_info = {
                'name': process.name(),
                'exe': process.exe(),
                'cmdline': ' '.join(process.cmdline()),
                'username': process.username(),
                'pid': pid,
                'timestamp': datetime.now().isoformat()
            }
            
            # Save process state for rollback
            rollback_data = {
                'action': 'kill_process',
                'process_info': process_info,
                'can_restore': False  # Cannot restore killed processes
            }
            
            # Terminate process
            if force:
                process.kill()  # SIGKILL
                logger.info(f"✓ Force killed process: {process_info['name']} (PID: {pid})")
            else:
                process.terminate()  # SIGTERM
                process.wait(timeout=5)  # Wait for graceful shutdown
                logger.info(f"✓ Terminated process: {process_info['name']} (PID: {pid})")
            
            # Record action
            self.action_history.append({
                'action': 'kill_process',
                'pid': pid,
                'result': ResponseResult.SUCCESS.value,
                'timestamp': datetime.now().isoformat(),
                'rollback_data': rollback_data
            })
            
            return ResponseResult.SUCCESS, {
                'message': f"Process {pid} terminated successfully",
                'process_info': process_info,
                'rollback_data': rollback_data
            }
            
        except psutil.NoSuchProcess:
            logger.warning(f"Process {pid} not found (may have already exited)")
            return ResponseResult.FAILED, {
                'error': 'Process not found',
                'pid': pid
            }
        except psutil.AccessDenied:
            logger.error(f"Access denied when trying to kill process {pid}")
            return ResponseResult.FAILED, {
                'error': 'Access denied - may require administrator privileges',
                'pid': pid
            }
        except Exception as e:
            logger.error(f"Error killing process {pid}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e),
                'pid': pid
            }
    
    def suspend_process(self, pid: int) -> Tuple[ResponseResult, Dict]:
        """
        Suspend a process (can be resumed later)
        
        Args:
            pid: Process ID to suspend
        
        Returns:
            (result, details)
        """
        try:
            process = psutil.Process(pid)
            process_info = {
                'name': process.name(),
                'pid': pid,
                'status': process.status()
            }
            
            # Suspend process
            process.suspend()
            logger.info(f"✓ Suspended process: {process_info['name']} (PID: {pid})")
            
            # Save rollback data
            rollback_data = {
                'action': 'suspend_process',
                'pid': pid,
                'can_restore': True,
                'restore_action': 'resume_process'
            }
            
            self.action_history.append({
                'action': 'suspend_process',
                'pid': pid,
                'result': ResponseResult.SUCCESS.value,
                'timestamp': datetime.now().isoformat(),
                'rollback_data': rollback_data
            })
            
            return ResponseResult.SUCCESS, {
                'message': f"Process {pid} suspended successfully",
                'process_info': process_info,
                'rollback_data': rollback_data
            }
            
        except Exception as e:
            logger.error(f"Error suspending process {pid}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e),
                'pid': pid
            }
    
    def resume_process(self, pid: int) -> Tuple[ResponseResult, Dict]:
        """
        Resume a suspended process
        
        Args:
            pid: Process ID to resume
        
        Returns:
            (result, details)
        """
        try:
            process = psutil.Process(pid)
            process.resume()
            logger.info(f"✓ Resumed process: {process.name()} (PID: {pid})")
            
            return ResponseResult.SUCCESS, {
                'message': f"Process {pid} resumed successfully",
                'pid': pid
            }
            
        except Exception as e:
            logger.error(f"Error resuming process {pid}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e),
                'pid': pid
            }
    
    def block_ip_address(self, ip_address: str, duration_minutes: int = 60) -> Tuple[ResponseResult, Dict]:
        """
        Block an IP address using firewall rules
        
        Args:
            ip_address: IP to block
            duration_minutes: How long to block (0 = permanent)
        
        Returns:
            (result, details)
        """
        try:
            if self.is_windows:
                # Windows firewall rule
                rule_name = f"ThreatGuardian_Block_{ip_address.replace('.', '_')}"
                cmd = [
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}',
                    'dir=out',
                    'action=block',
                    f'remoteip={ip_address}'
                ]
                
                result = subprocess.run(cmd, capture_output=True, text=True, check=True)
                logger.info(f"✓ Blocked IP: {ip_address} (Windows Firewall)")
                
                rollback_data = {
                    'action': 'block_ip',
                    'ip_address': ip_address,
                    'rule_name': rule_name,
                    'can_restore': True,
                    'restore_command': f"netsh advfirewall firewall delete rule name={rule_name}"
                }
            else:
                # Linux iptables
                cmd = ['iptables', '-A', 'OUTPUT', '-d', ip_address, '-j', 'DROP']
                result = subprocess.run(cmd, capture_output=True, text=True, check=True)
                logger.info(f"✓ Blocked IP: {ip_address} (iptables)")
                
                rollback_data = {
                    'action': 'block_ip',
                    'ip_address': ip_address,
                    'can_restore': True,
                    'restore_command': f"iptables -D OUTPUT -d {ip_address} -j DROP"
                }
            
            self.action_history.append({
                'action': 'block_ip',
                'ip_address': ip_address,
                'result': ResponseResult.SUCCESS.value,
                'timestamp': datetime.now().isoformat(),
                'rollback_data': rollback_data
            })
            
            return ResponseResult.SUCCESS, {
                'message': f"IP {ip_address} blocked successfully",
                'ip_address': ip_address,
                'duration': duration_minutes,
                'rollback_data': rollback_data
            }
            
        except subprocess.CalledProcessError as e:
            logger.error(f"Error blocking IP {ip_address}: {e.stderr}")
            return ResponseResult.FAILED, {
                'error': e.stderr,
                'ip_address': ip_address
            }
        except Exception as e:
            logger.error(f"Error blocking IP {ip_address}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e),
                'ip_address': ip_address
            }
    
    def unblock_ip_address(self, ip_address: str) -> Tuple[ResponseResult, Dict]:
        """
        Remove IP block (rollback)
        
        Args:
            ip_address: IP to unblock
        
        Returns:
            (result, details)
        """
        try:
            if self.is_windows:
                rule_name = f"ThreatGuardian_Block_{ip_address.replace('.', '_')}"
                cmd = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}']
                subprocess.run(cmd, capture_output=True, text=True, check=True)
            else:
                cmd = ['iptables', '-D', 'OUTPUT', '-d', ip_address, '-j', 'DROP']
                subprocess.run(cmd, capture_output=True, text=True, check=True)
            
            logger.info(f"✓ Unblocked IP: {ip_address}")
            return ResponseResult.SUCCESS, {
                'message': f"IP {ip_address} unblocked successfully"
            }
            
        except Exception as e:
            logger.error(f"Error unblocking IP {ip_address}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e)
            }
    
    def quarantine_file(self, file_path: str) -> Tuple[ResponseResult, Dict]:
        """
        Move suspicious file to quarantine
        
        Args:
            file_path: Path to file to quarantine
        
        Returns:
            (result, details)
        """
        try:
            if not os.path.exists(file_path):
                return ResponseResult.FAILED, {
                    'error': 'File not found',
                    'file_path': file_path
                }
            
            # Create unique quarantine name
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.basename(file_path)
            quarantine_path = os.path.join(self.quarantine_dir, f"{timestamp}_{filename}")
            
            # Move file to quarantine
            shutil.move(file_path, quarantine_path)
            logger.info(f"✓ Quarantined file: {file_path} -> {quarantine_path}")
            
            # Save metadata
            metadata = {
                'original_path': file_path,
                'quarantine_path': quarantine_path,
                'timestamp': timestamp,
                'file_size': os.path.getsize(quarantine_path),
                'can_restore': True
            }
            
            metadata_path = quarantine_path + ".json"
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            rollback_data = {
                'action': 'quarantine_file',
                'original_path': file_path,
                'quarantine_path': quarantine_path,
                'can_restore': True
            }
            
            self.action_history.append({
                'action': 'quarantine_file',
                'file_path': file_path,
                'result': ResponseResult.SUCCESS.value,
                'timestamp': datetime.now().isoformat(),
                'rollback_data': rollback_data
            })
            
            return ResponseResult.SUCCESS, {
                'message': f"File quarantined successfully",
                'original_path': file_path,
                'quarantine_path': quarantine_path,
                'rollback_data': rollback_data
            }
            
        except Exception as e:
            logger.error(f"Error quarantining file {file_path}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e),
                'file_path': file_path
            }
    
    def restore_quarantined_file(self, quarantine_path: str) -> Tuple[ResponseResult, Dict]:
        """
        Restore a quarantined file to its original location (rollback)
        
        Args:
            quarantine_path: Path to quarantined file
        
        Returns:
            (result, details)
        """
        try:
            metadata_path = quarantine_path + ".json"
            
            if not os.path.exists(metadata_path):
                return ResponseResult.FAILED, {
                    'error': 'Metadata not found',
                    'quarantine_path': quarantine_path
                }
            
            # Load metadata
            with open(metadata_path, 'r') as f:
                metadata = json.load(f)
            
            original_path = metadata['original_path']
            
            # Restore file
            shutil.move(quarantine_path, original_path)
            os.remove(metadata_path)
            
            logger.info(f"✓ Restored file: {quarantine_path} -> {original_path}")
            
            return ResponseResult.SUCCESS, {
                'message': f"File restored successfully",
                'original_path': original_path
            }
            
        except Exception as e:
            logger.error(f"Error restoring file {quarantine_path}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e)
            }
    
    def rollback_action(self, action_id: str) -> Tuple[ResponseResult, Dict]:
        """
        Rollback a previous response action
        
        Args:
            action_id: ID of action to rollback
        
        Returns:
            (result, details)
        """
        # Find action in history
        action = next((a for a in self.action_history if a.get('id') == action_id), None)
        
        if not action:
            return ResponseResult.FAILED, {
                'error': f"Action {action_id} not found in history"
            }
        
        rollback_data = action.get('rollback_data', {})
        
        if not rollback_data.get('can_restore', False):
            return ResponseResult.FAILED, {
                'error': "Action cannot be rolled back",
                'action': action
            }
        
        try:
            action_type = rollback_data['action']
            
            if action_type == 'suspend_process':
                return self.resume_process(rollback_data['pid'])
            
            elif action_type == 'block_ip':
                return self.unblock_ip_address(rollback_data['ip_address'])
            
            elif action_type == 'quarantine_file':
                return self.restore_quarantined_file(rollback_data['quarantine_path'])
            
            else:
                return ResponseResult.FAILED, {
                    'error': f"Unknown action type: {action_type}"
                }
                
        except Exception as e:
            logger.error(f"Error rolling back action {action_id}: {e}")
            return ResponseResult.FAILED, {
                'error': str(e)
            }
    
    def get_action_history(self, limit: int = 100) -> List[Dict]:
        """Get recent action history"""
        return self.action_history[-limit:]


# Example usage
if __name__ == "__main__":
    engine = ResponseEngine()
    
    # Example: Suspend a process
    result, details = engine.suspend_process(1234)
    print(f"Result: {result}, Details: {details}")
    
    # Example: Block an IP
    result, details = engine.block_ip_address("192.168.1.100")
    print(f"Result: {result}, Details: {details}")