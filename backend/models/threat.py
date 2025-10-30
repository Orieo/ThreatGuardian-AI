"""
ThreatGuardian AI - Database Models
Comprehensive models for threat hunting and system monitoring
"""

from sqlalchemy import (
    Column, Integer, String, Boolean, Float, DateTime, 
    Text, JSON, ForeignKey, Index, Enum as SQLEnum
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from datetime import datetime
from enum import Enum
import uuid

from backend.core.database import Base


# Enums
class ThreatLevel(str, Enum):
    """Threat severity levels"""
    CRITICAL = "critical"  # 90-100
    HIGH = "high"          # 70-89
    MEDIUM = "medium"      # 40-69
    LOW = "low"            # 20-39
    INFO = "info"          # 0-19


class ThreatStatus(str, Enum):
    """Threat detection status"""
    ACTIVE = "active"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ActionType(str, Enum):
    """Automated response action types"""
    KILL_PROCESS = "kill_process"
    SUSPEND_PROCESS = "suspend_process"
    BLOCK_IP = "block_ip"
    QUARANTINE_FILE = "quarantine_file"
    ALERT_ONLY = "alert_only"
    ROLLBACK_SYSTEM = "rollback_system"


class ActionStatus(str, Enum):
    """Response action execution status"""
    PENDING = "pending"
    APPROVED = "approved"
    EXECUTING = "executing"
    SUCCESS = "success"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


# Models
class Process(Base):
    """Running process information"""
    __tablename__ = "processes"
    
    id = Column(Integer, primary_key=True)
    pid = Column(Integer, nullable=False)
    name = Column(String(255), nullable=False)
    path = Column(Text, nullable=True)
    cmdline = Column(Text, nullable=True)
    username = Column(String(255), nullable=True)
    
    # Security attributes
    hash_sha256 = Column(String(64), nullable=True)
    hash_md5 = Column(String(32), nullable=True)
    parent_pid = Column(Integer, nullable=True)
    
    # Resource usage
    cpu_percent = Column(Float, default=0.0)
    memory_mb = Column(Float, default=0.0)
    
    # Detection
    is_suspicious = Column(Boolean, default=False)
    threat_score = Column(Integer, default=0)
    threat_level = Column(SQLEnum(ThreatLevel), nullable=True)
    detection_reason = Column(Text, nullable=True)
    
    # Timestamps
    started_at = Column(DateTime, nullable=True)
    detected_at = Column(DateTime, default=func.now())
    last_seen = Column(DateTime, default=func.now(), onupdate=func.now())
    
    # Relationships
    alerts = relationship("Alert", back_populates="process")
    actions = relationship("ResponseAction", back_populates="process")
    
    # Indexes for performance
    __table_args__ = (
        Index('idx_process_pid', 'pid'),
        Index('idx_process_name', 'name'),
        Index('idx_process_suspicious', 'is_suspicious'),
        Index('idx_process_detected', 'detected_at'),
    )


class NetworkConnection(Base):
    """Network connection tracking"""
    __tablename__ = "network_connections"
    
    id = Column(Integer, primary_key=True)
    
    # Connection details
    local_ip = Column(String(45), nullable=False)  # IPv6 support
    local_port = Column(Integer, nullable=False)
    remote_ip = Column(String(45), nullable=True)
    remote_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=False)  # TCP/UDP
    state = Column(String(20), nullable=True)  # ESTABLISHED, LISTEN, etc.
    
    # Process information
    pid = Column(Integer, nullable=True)
    process_name = Column(String(255), nullable=True)
    
    # Traffic metrics
    bytes_sent = Column(Integer, default=0)
    bytes_received = Column(Integer, default=0)
    
    # Detection
    is_suspicious = Column(Boolean, default=False)
    threat_score = Column(Integer, default=0)
    threat_level = Column(SQLEnum(ThreatLevel), nullable=True)
    detection_reason = Column(Text, nullable=True)
    
    # Geo information (for remote IPs)
    country = Column(String(100), nullable=True)
    city = Column(String(100), nullable=True)
    asn = Column(String(100), nullable=True)
    
    # Timestamps
    established_at = Column(DateTime, nullable=True)
    detected_at = Column(DateTime, default=func.now())
    last_seen = Column(DateTime, default=func.now(), onupdate=func.now())
    
    # Relationships
    alerts = relationship("Alert", back_populates="network_connection")
    actions = relationship("ResponseAction", back_populates="network_connection")
    
    __table_args__ = (
        Index('idx_network_remote_ip', 'remote_ip'),
        Index('idx_network_suspicious', 'is_suspicious'),
        Index('idx_network_detected', 'detected_at'),
    )


class IOC(Base):
    """Indicators of Compromise"""
    __tablename__ = "iocs"
    
    id = Column(Integer, primary_key=True)
    
    # IOC details
    type = Column(String(50), nullable=False)  # ip, domain, hash, process, etc.
    value = Column(String(500), nullable=False, unique=True)
    
    # Threat information
    threat_name = Column(String(255), nullable=True)
    threat_family = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    
    # Source information
    source = Column(String(100), nullable=False)  # MITRE, OTX, MalwareBazaar, etc.
    confidence = Column(Integer, default=50)  # 0-100
    severity = Column(SQLEnum(ThreatLevel), default=ThreatLevel.MEDIUM)
    
    # MITRE ATT&CK mapping
    mitre_tactics = Column(JSON, nullable=True)  # List of tactics
    mitre_techniques = Column(JSON, nullable=True)  # List of technique IDs
    
    # Metadata
    tags = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    
    # Status
    is_active = Column(Boolean, default=True)
    match_count = Column(Integer, default=0)  # How many times matched
    
    # Timestamps
    first_seen = Column(DateTime, default=func.now())
    last_seen = Column(DateTime, default=func.now())
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())
    
    __table_args__ = (
        Index('idx_ioc_type', 'type'),
        Index('idx_ioc_value', 'value'),
        Index('idx_ioc_source', 'source'),
        Index('idx_ioc_active', 'is_active'),
    )


class Alert(Base):
    """Security alerts and detections"""
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True)
    alert_id = Column(String(36), unique=True, default=lambda: str(uuid.uuid4()))
    
    # Alert details
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(SQLEnum(ThreatLevel), nullable=False)
    status = Column(SQLEnum(ThreatStatus), default=ThreatStatus.ACTIVE)
    
    # Detection information
    detection_method = Column(String(100), nullable=True)  # IOC, ML, Behavioral, etc.
    confidence = Column(Float, default=0.0)  # 0.0-1.0
    threat_score = Column(Integer, nullable=False)  # 0-100
    
    # MITRE ATT&CK mapping
    mitre_tactics = Column(JSON, nullable=True)
    mitre_techniques = Column(JSON, nullable=True)
    
    # Related entities
    process_id = Column(Integer, ForeignKey("processes.id"), nullable=True)
    network_connection_id = Column(Integer, ForeignKey("network_connections.id"), nullable=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=True)
    
    # Evidence
    evidence = Column(JSON, nullable=True)  # Store detection evidence
    artifacts = Column(JSON, nullable=True)  # Related artifacts
    
    # Analyst information
    assigned_to = Column(String(255), nullable=True)
    notes = Column(Text, nullable=True)
    
    # Timestamps
    detected_at = Column(DateTime, default=func.now())
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())
    
    # Relationships
    process = relationship("Process", back_populates="alerts")
    network_connection = relationship("NetworkConnection", back_populates="alerts")
    actions = relationship("ResponseAction", back_populates="alert")
    
    __table_args__ = (
        Index('idx_alert_severity', 'severity'),
        Index('idx_alert_status', 'status'),
        Index('idx_alert_detected', 'detected_at'),
    )


class ResponseAction(Base):
    """Automated response actions"""
    __tablename__ = "response_actions"
    
    id = Column(Integer, primary_key=True)
    action_id = Column(String(36), unique=True, default=lambda: str(uuid.uuid4()))
    
    # Action details
    action_type = Column(SQLEnum(ActionType), nullable=False)
    status = Column(SQLEnum(ActionStatus), default=ActionStatus.PENDING)
    description = Column(Text, nullable=True)
    
    # Target information
    target_type = Column(String(50), nullable=True)  # process, ip, file, etc.
    target_value = Column(String(500), nullable=True)
    
    # Approval workflow
    requires_approval = Column(Boolean, default=True)
    approved_by = Column(String(255), nullable=True)
    approved_at = Column(DateTime, nullable=True)
    
    # Execution details
    executed_by = Column(String(255), default="system")
    execution_result = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)
    
    # Rollback capability
    can_rollback = Column(Boolean, default=False)
    rollback_data = Column(JSON, nullable=True)  # Store state for rollback
    rollback_at = Column(DateTime, nullable=True)
    
    # Related entities
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=True)
    process_id = Column(Integer, ForeignKey("processes.id"), nullable=True)
    network_connection_id = Column(Integer, ForeignKey("network_connections.id"), nullable=True)
    
    # Timestamps
    created_at = Column(DateTime, default=func.now())
    executed_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    
    # Relationships
    alert = relationship("Alert", back_populates="actions")
    process = relationship("Process", back_populates="actions")
    network_connection = relationship("NetworkConnection", back_populates="actions")
    
    __table_args__ = (
        Index('idx_action_status', 'status'),
        Index('idx_action_type', 'action_type'),
        Index('idx_action_created', 'created_at'),
    )


class SystemSnapshot(Base):
    """System state snapshots for rollback capability"""
    __tablename__ = "system_snapshots"
    
    id = Column(Integer, primary_key=True)
    snapshot_id = Column(String(36), unique=True, default=lambda: str(uuid.uuid4()))
    
    # Snapshot metadata
    snapshot_type = Column(String(50), default="full")  # full, incremental
    description = Column(Text, nullable=True)
    
    # System state data
    processes = Column(JSON, nullable=True)
    network_connections = Column(JSON, nullable=True)
    registry_keys = Column(JSON, nullable=True)
    firewall_rules = Column(JSON, nullable=True)
    
    # Metrics
    total_processes = Column(Integer, default=0)
    total_connections = Column(Integer, default=0)
    cpu_usage = Column(Float, default=0.0)
    memory_usage = Column(Float, default=0.0)
    
    # Status
    is_clean = Column(Boolean, default=True)
    threat_count = Column(Integer, default=0)
    
    # Timestamps
    created_at = Column(DateTime, default=func.now())
    expires_at = Column(DateTime, nullable=True)
    
    __table_args__ = (
        Index('idx_snapshot_created', 'created_at'),
        Index('idx_snapshot_clean', 'is_clean'),
    )


class MLModel(Base):
    """Machine Learning model metadata"""
    __tablename__ = "ml_models"
    
    id = Column(Integer, primary_key=True)
    
    # Model information
    model_name = Column(String(100), nullable=False, unique=True)
    model_type = Column(String(50), nullable=False)  # anomaly_detector, classifier, etc.
    model_path = Column(String(500), nullable=False)
    version = Column(String(20), nullable=False)
    
    # Training information
    training_samples = Column(Integer, default=0)
    accuracy = Column(Float, nullable=True)
    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    
    # Hyperparameters
    hyperparameters = Column(JSON, nullable=True)
    
    # Status
    is_active = Column(Boolean, default=True)
    is_production = Column(Boolean, default=False)
    
    # Timestamps
    trained_at = Column(DateTime, default=func.now())
    deployed_at = Column(DateTime, nullable=True)
    last_retrain = Column(DateTime, nullable=True)
    
    __table_args__ = (
        Index('idx_model_active', 'is_active'),
        Index('idx_model_production', 'is_production'),
    )


class AuditLog(Base):
    """Audit trail for all system actions"""
    __tablename__ = "audit_logs"
    
    id = Column(Integer, primary_key=True)
    
    # Action information
    action = Column(String(100), nullable=False)
    entity_type = Column(String(50), nullable=True)
    entity_id = Column(Integer, nullable=True)
    
    # User information
    user = Column(String(255), nullable=True)
    ip_address = Column(String(45), nullable=True)
    
    # Details
    details = Column(JSON, nullable=True)
    result = Column(String(50), nullable=True)  # success, failure
    
    # Timestamp
    created_at = Column(DateTime, default=func.now())
    
    __table_args__ = (
        Index('idx_audit_action', 'action'),
        Index('idx_audit_created', 'created_at'),
    )


class ThreatIntelligenceFeed(Base):
    """Track threat intelligence feed updates"""
    __tablename__ = "intel_feeds"
    
    id = Column(Integer, primary_key=True)
    
    # Feed information
    feed_name = Column(String(100), nullable=False, unique=True)
    feed_url = Column(String(500), nullable=True)
    feed_type = Column(String(50), nullable=False)
    
    # Status
    is_enabled = Column(Boolean, default=True)
    is_healthy = Column(Boolean, default=True)
    
    # Statistics
    total_iocs = Column(Integer, default=0)
    new_iocs_last_update = Column(Integer, default=0)
    
    # Error tracking
    last_error = Column(Text, nullable=True)
    consecutive_failures = Column(Integer, default=0)
    
    # Timestamps
    last_update = Column(DateTime, nullable=True)
    last_success = Column(DateTime, nullable=True)
    next_update = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=func.now())
    
    __table_args__ = (
        Index('idx_feed_enabled', 'is_enabled'),
        Index('idx_feed_last_update', 'last_update'),
    )