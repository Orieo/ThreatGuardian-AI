"""
ThreatGuardian AI - Configuration Management
Handles all application settings and environment variables
"""

from pydantic_settings import BaseSettings
from typing import Optional, List
from functools import lru_cache
import os


class Settings(BaseSettings):
    """Application settings with environment variable support"""
    
    # Application
    APP_NAME: str = "ThreatGuardian AI"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    API_PREFIX: str = "/api/v1"
    
    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    WORKERS: int = 4
    
    # Database
    DATABASE_URL: str = "postgresql://threatguardian:password@localhost:5432/threatguardian"
    DB_ECHO: bool = False
    
    # Redis (for Celery & caching)
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/0"
    
    # Security
    SECRET_KEY: str = "your-super-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    
    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:8000"]
    
    # Monitoring Settings
    SCAN_INTERVAL_SECONDS: int = 30  # How often to scan system
    SNAPSHOT_INTERVAL_MINUTES: int = 15  # System snapshot frequency
    MAX_SNAPSHOTS: int = 100  # Maximum snapshots to keep
    
    # AI/ML Settings
    ANOMALY_THRESHOLD: float = 0.85  # Threshold for anomaly detection
    THREAT_SCORE_THRESHOLD: int = 70  # Min score to trigger alert
    ML_MODEL_PATH: str = "ml_models/"
    RETRAIN_MODEL_DAYS: int = 7  # Retrain models every N days
    
    # Threat Intelligence
    ENABLE_MITRE: bool = True
    ENABLE_MALWAREBAZAAR: bool = True
    ENABLE_PHISHTANK: bool = True
    ENABLE_OTX: bool = False  # Requires API key
    ENABLE_MISP: bool = False  # Requires server setup
    
    # API Keys (Optional)
    VIRUSTOTAL_API_KEY: Optional[str] = None
    OTX_API_KEY: Optional[str] = None
    MISP_URL: Optional[str] = None
    MISP_API_KEY: Optional[str] = None
    
    # Automated Response Settings
    ENABLE_AUTO_RESPONSE: bool = True
    AUTO_KILL_PROCESSES: bool = False  # Requires explicit enable
    AUTO_BLOCK_IPS: bool = True
    AUTO_QUARANTINE_FILES: bool = True
    REQUIRE_APPROVAL: bool = True  # Analyst must approve critical actions
    
    # Alert Settings
    ALERT_EMAIL: Optional[str] = None
    ALERT_WEBHOOK: Optional[str] = None
    ENABLE_WEBSOCKET_ALERTS: bool = True
    
    # File Paths
    DATA_DIR: str = "data/"
    LOG_DIR: str = "logs/"
    QUARANTINE_DIR: str = "data/quarantine/"
    SNAPSHOT_DIR: str = "data/snapshots/"
    IOC_DIR: str = "data/iocs/"
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"  # json or text
    
    # Performance
    MAX_CONCURRENT_SCANS: int = 5
    CACHE_TTL_SECONDS: int = 300
    
    # Windows-specific
    MONITOR_REGISTRY: bool = True
    MONITOR_AUTORUN: bool = True
    
    # Network Monitoring
    MONITOR_DNS: bool = True
    MONITOR_HTTP: bool = True
    SUSPICIOUS_PORTS: List[int] = [4444, 5555, 6666, 7777, 31337]  # Common malware ports
    
    # Process Monitoring
    SUSPICIOUS_PROCESSES: List[str] = [
        "mimikatz", "netcat", "nc.exe", "psexec", "procdump",
        "pwdump", "fgdump", "crackmapexec"
    ]
    
    # Whitelisting
    WHITELIST_PROCESSES: List[str] = [
        "System", "svchost.exe", "explorer.exe", "chrome.exe",
        "firefox.exe", "python.exe", "code.exe"
    ]
    WHITELIST_IPS: List[str] = [
        "127.0.0.1", "::1", "localhost"
    ]
    
    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    """
    Get cached settings instance
    Uses lru_cache to avoid reading .env file multiple times
    """
    return Settings()


# Create necessary directories
def initialize_directories():
    """Create required directories if they don't exist"""
    settings = get_settings()
    
    directories = [
        settings.DATA_DIR,
        settings.LOG_DIR,
        settings.QUARANTINE_DIR,
        settings.SNAPSHOT_DIR,
        settings.IOC_DIR,
        settings.ML_MODEL_PATH,
    ]
    
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
        print(f"✓ Initialized directory: {directory}")


if __name__ == "__main__":
    # Test configuration
    settings = get_settings()
    print(f"App: {settings.APP_NAME} v{settings.APP_VERSION}")
    print(f"Database: {settings.DATABASE_URL}")
    print(f"Redis: {settings.REDIS_URL}")
    print(f"Auto Response Enabled: {settings.ENABLE_AUTO_RESPONSE}")
    
    # Initialize directories
    initialize_directories()