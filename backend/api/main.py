"""
ThreatGuardian AI - Main FastAPI Application (Safe Mode)
Real-time threat detection with user-controlled response actions
"""

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List, Dict, Optional
import logging
from datetime import datetime
import asyncio
import json

from backend.core.config import get_settings, initialize_directories
from backend.core.database import get_db, init_db, check_db_connection, SessionLocal
from backend.services.ai.anomaly_detector import AnomalyDetector
from backend.services.response.response_engine import ResponseEngine
from backend.services.intelligence.intel_aggregator import ThreatIntelligenceAggregator
from backend.services.monitoring.process_monitor import ProcessMonitor

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Get settings
settings = get_settings()

# Initialize FastAPI app
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-Powered Threat Hunting Platform with User-Controlled Response",
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global instances
anomaly_detector = None
response_engine = None
intel_aggregator = None
process_monitor = None
scan_task = None

# In-memory pending actions (in production, use database)
pending_actions = {}


# Pydantic models for requests
class ResponseActionRequest(BaseModel):
    """Request model for response actions"""
    action_type: str  # kill_process, suspend_process, block_ip, quarantine_file
    target_id: int  # Process ID or connection ID
    reason: Optional[str] = None
    confirmed: bool = False  # User must confirm dangerous actions


class AppSettingsUpdate(BaseModel):
    """Update application settings"""
    auto_kill_processes: Optional[bool] = None
    auto_block_ips: Optional[bool] = None
    auto_quarantine_files: Optional[bool] = None
    require_approval: Optional[bool] = None
    alert_mode: Optional[str] = None  # notify_only or auto_respond


class ActionApproval(BaseModel):
    """Approve or reject a pending action"""
    action_id: str
    approved: bool
    reason: Optional[str] = None


# WebSocket connection manager
class ConnectionManager:
    """Manages WebSocket connections for real-time updates"""
    
    def __init__(self):
        self.active_connections: List[WebSocket] = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"Client connected. Total connections: {len(self.active_connections)}")
    
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        logger.info(f"Client disconnected. Total connections: {len(self.active_connections)}")
    
    async def broadcast(self, message: Dict):
        """Broadcast message to all connected clients"""
        dead_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except:
                dead_connections.append(connection)
        
        # Remove dead connections
        for conn in dead_connections:
            self.active_connections.remove(conn)
    
    async def send_alert(self, alert: Dict):
        """Send threat alert to all clients"""
        await self.broadcast({
            "type": "threat_alert",
            "data": alert,
            "timestamp": datetime.now().isoformat(),
            "requires_action": True
        })
    
    async def send_action_request(self, action: Dict):
        """Request user approval for an action"""
        await self.broadcast({
            "type": "action_approval_required",
            "data": action,
            "timestamp": datetime.now().isoformat()
        })

manager = ConnectionManager()


@app.on_event("startup")
async def startup_event():
    """Initialize application on startup"""
    global anomaly_detector, response_engine, intel_aggregator, process_monitor, scan_task
    
    logger.info(f"🚀 Starting {settings.APP_NAME} v{settings.APP_VERSION}")
    logger.info(f"🛡️  SAFE MODE: Auto-terminate is DISABLED by default")
    
    # Initialize directories
    initialize_directories()
    
    # Check database connection
    if not check_db_connection():
        logger.error("❌ Database connection failed!")
        raise Exception("Cannot connect to database")
    
    # Initialize database tables
    init_db()
    
    # Initialize AI components
    anomaly_detector = AnomalyDetector(model_path=settings.ML_MODEL_PATH)
    logger.info("✓ Anomaly detector initialized")
    
    # Initialize response engine
    response_engine = ResponseEngine(quarantine_dir=settings.QUARANTINE_DIR)
    logger.info("✓ Response engine initialized")
    
    # Initialize threat intelligence aggregator
    intel_aggregator = ThreatIntelligenceAggregator({
        'enable_mitre': settings.ENABLE_MITRE,
        'enable_malwarebazaar': settings.ENABLE_MALWAREBAZAAR,
        'enable_phishtank': settings.ENABLE_PHISHTANK,
        'enable_otx': settings.ENABLE_OTX,
        'enable_misp': settings.ENABLE_MISP,
        'otx_api_key': settings.OTX_API_KEY,
        'misp_url': settings.MISP_URL,
        'misp_api_key': settings.MISP_API_KEY
    })
    logger.info("✓ Threat intelligence aggregator initialized")
    
    # Initialize process monitor
    db_session = SessionLocal()
    process_monitor = ProcessMonitor(db_session, anomaly_detector)
    logger.info("✓ Process monitor initialized")
    
    # Start background scanning
    scan_task = asyncio.create_task(process_monitor.continuous_scan(interval=settings.SCAN_INTERVAL_SECONDS))
    logger.info(f"✓ Background scanning started (interval: {settings.SCAN_INTERVAL_SECONDS}s)")
    
    logger.info("✅ Application startup complete!")
    logger.info("⚠️  Remember: You must approve all response actions!")


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    global process_monitor, scan_task
    
    logger.info("Shutting down application...")
    
    # Stop process monitoring
    if process_monitor:
        process_monitor.stop()
    
    # Cancel scan task
    if scan_task:
        scan_task.cancel()
        try:
            await scan_task
        except asyncio.CancelledError:
            pass


@app.get("/")
async def root():
    """Root endpoint with API info"""
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "running",
        "mode": "safe" if not settings.AUTO_KILL_PROCESSES else "automatic",
        "timestamp": datetime.now().isoformat(),
        "docs": "/api/docs"
    }


@app.get("/api/v1/health")
async def health_check(db: Session = Depends(get_db)):
    """Health check endpoint"""
    try:
        db.execute("SELECT 1")
        db_status = "healthy"
    except:
        db_status = "unhealthy"
    
    return {
        "status": "healthy" if db_status == "healthy" else "degraded",
        "database": db_status,
        "ai_model": "trained" if anomaly_detector.is_trained else "untrained",
        "safe_mode": not settings.AUTO_KILL_PROCESSES,
        "timestamp": datetime.now().isoformat()
    }


# Settings Management Endpoints
@app.get("/api/v1/settings")
async def get_settings_endpoint():
    """Get current application settings"""
    return {
        "auto_kill_processes": settings.AUTO_KILL_PROCESSES,
        "auto_block_ips": settings.AUTO_BLOCK_IPS,
        "auto_quarantine_files": settings.AUTO_QUARANTINE_FILES,
        "require_approval": settings.REQUIRE_APPROVAL,
        "alert_mode": getattr(settings, 'ALERT_MODE', 'notify_only'),
        "safe_mode": not settings.AUTO_KILL_PROCESSES,
        "description": {
            "auto_kill_processes": "Automatically terminate suspicious processes",
            "auto_block_ips": "Automatically block malicious IP addresses",
            "auto_quarantine_files": "Automatically move suspicious files to quarantine",
            "require_approval": "Require user approval before taking actions",
            "alert_mode": "notify_only: Only alert user | auto_respond: Take automatic actions"
        }
    }


@app.post("/api/v1/settings")
async def update_settings_endpoint(settings_update: AppSettingsUpdate):
    """Update application settings (requires confirmation for dangerous changes)"""
    
    # Check if enabling dangerous features
    dangerous_change = False
    changes = []
    
    if settings_update.auto_kill_processes is not None:
        if settings_update.auto_kill_processes and not settings.AUTO_KILL_PROCESSES:
            dangerous_change = True
            changes.append("Enabling auto-kill processes")
        settings.AUTO_KILL_PROCESSES = settings_update.auto_kill_processes
    
    if settings_update.auto_block_ips is not None:
        if settings_update.auto_block_ips and not settings.AUTO_BLOCK_IPS:
            changes.append("Enabling auto-block IPs")
        settings.AUTO_BLOCK_IPS = settings_update.auto_block_ips
    
    if settings_update.auto_quarantine_files is not None:
        if settings_update.auto_quarantine_files and not settings.AUTO_QUARANTINE_FILES:
            changes.append("Enabling auto-quarantine files")
        settings.AUTO_QUARANTINE_FILES = settings_update.auto_quarantine_files
    
    if settings_update.require_approval is not None:
        settings.REQUIRE_APPROVAL = settings_update.require_approval
        changes.append(f"Require approval: {settings_update.require_approval}")
    
    if settings_update.alert_mode is not None:
        if settings_update.alert_mode not in ['notify_only', 'auto_respond']:
            raise HTTPException(status_code=400, detail="Invalid alert_mode. Use 'notify_only' or 'auto_respond'")
        settings.ALERT_MODE = settings_update.alert_mode
        changes.append(f"Alert mode: {settings_update.alert_mode}")
    
    # Broadcast settings change to all connected clients
    await manager.broadcast({
        "type": "settings_changed",
        "changes": changes,
        "dangerous_change": dangerous_change,
        "new_settings": {
            "auto_kill_processes": settings.AUTO_KILL_PROCESSES,
            "auto_block_ips": settings.AUTO_BLOCK_IPS,
            "auto_quarantine_files": settings.AUTO_QUARANTINE_FILES,
            "require_approval": settings.REQUIRE_APPROVAL,
            "safe_mode": not settings.AUTO_KILL_PROCESSES
        },
        "timestamp": datetime.now().isoformat()
    })
    
    return {
        "success": True,
        "changes": changes,
        "warning": "Dangerous settings enabled!" if dangerous_change else None,
        "current_settings": {
            "auto_kill_processes": settings.AUTO_KILL_PROCESSES,
            "auto_block_ips": settings.AUTO_BLOCK_IPS,
            "auto_quarantine_files": settings.AUTO_QUARANTINE_FILES,
            "require_approval": settings.REQUIRE_APPROVAL,
            "safe_mode": not settings.AUTO_KILL_PROCESSES
        }
    }


# WebSocket endpoint for real-time updates
@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """WebSocket endpoint for real-time threat alerts and action requests"""
    await manager.connect(websocket)
    
    try:
        # Send initial connection message
        await websocket.send_json({
            "type": "connected",
            "message": "Connected to ThreatGuardian AI",
            "safe_mode": not settings.AUTO_KILL_PROCESSES,
            "timestamp": datetime.now().isoformat()
        })
        
        # Keep connection alive
        while True:
            data = await websocket.receive_text()
            
            # Handle client messages (heartbeat, action responses, etc.)
            try:
                message = json.loads(data)
                
                if message.get('type') == 'ping':
                    await websocket.send_json({
                        "type": "pong",
                        "timestamp": datetime.now().isoformat()
                    })
                
                elif message.get('type') == 'action_response':
                    # Handle user's response to action request
                    action_id = message.get('action_id')
                    approved = message.get('approved', False)
                    
                    if action_id in pending_actions:
                        # Execute or cancel the action
                        await handle_action_approval(action_id, approved)
            
            except json.JSONDecodeError:
                pass
    
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        manager.disconnect(websocket)


async def handle_action_approval(action_id: str, approved: bool):
    """Execute or cancel a pending action based on user approval"""
    global response_engine
    
    if action_id not in pending_actions:
        return
    
    action = pending_actions[action_id]
    
    if approved:
        # Execute the action
        if action['type'] == 'kill_process':
            result, details = response_engine.kill_process(action['pid'], force=True)
        elif action['type'] == 'suspend_process':
            result, details = response_engine.suspend_process(action['pid'])
        elif action['type'] == 'block_ip':
            result, details = response_engine.block_ip_address(action['ip_address'])
        elif action['type'] == 'quarantine_file':
            result, details = response_engine.quarantine_file(action['file_path'])
        else:
            result = None
            details = {"error": "Unknown action type"}
        
        # Broadcast result
        await manager.broadcast({
            "type": "action_executed",
            "action_id": action_id,
            "action": action,
            "result": result.value if result else "error",
            "details": details,
            "timestamp": datetime.now().isoformat()
        })
    else:
        # Action was rejected
        await manager.broadcast({
            "type": "action_rejected",
            "action_id": action_id,
            "action": action,
            "timestamp": datetime.now().isoformat()
        })
    
    # Remove from pending
    del pending_actions[action_id]


# Dashboard endpoints
@app.get("/api/v1/dashboard/summary")
async def get_dashboard_summary(db: Session = Depends(get_db)):
    """Get dashboard summary statistics"""
    from backend.models.threat import Process, NetworkConnection, Alert, IOC
    
    try:
        total_processes = db.query(Process).count()
        suspicious_processes = db.query(Process).filter(Process.is_suspicious == True).count()
        
        total_connections = db.query(NetworkConnection).count()
        suspicious_connections = db.query(NetworkConnection).filter(NetworkConnection.is_suspicious == True).count()
        
        active_alerts = db.query(Alert).filter(Alert.status == "active").count()
        total_iocs = db.query(IOC).filter(IOC.is_active == True).count()
        
        return {
            "processes": {
                "total": total_processes,
                "suspicious": suspicious_processes,
                "clean": total_processes - suspicious_processes
            },
            "network": {
                "total": total_connections,
                "suspicious": suspicious_connections,
                "clean": total_connections - suspicious_connections
            },
            "alerts": {
                "active": active_alerts,
                "pending_actions": len(pending_actions)
            },
            "iocs": {
                "total": total_iocs
            },
            "safe_mode": not settings.AUTO_KILL_PROCESSES,
            "timestamp": datetime.now().isoformat()
        }
    
    except Exception as e:
        logger.error(f"Error getting dashboard summary: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/processes")
async def get_processes(
    suspicious_only: bool = False,
    limit: int = 500,
    db: Session = Depends(get_db)
):
    """Get list of monitored processes with threat information"""
    from backend.models.threat import Process
    
    try:
        # If requesting all processes, do a live scan
        if not suspicious_only:
            if process_monitor:
                live_processes = process_monitor.scan_processes()
                
                # Return live process data
                return {
                    "count": len(live_processes),
                    "safe_mode": not settings.AUTO_KILL_PROCESSES,
                    "processes": [
                        {
                            "id": i,
                            "pid": p['pid'],
                            "name": p['name'],
                            "path": p.get('path'),
                            "hash_sha256": p.get('hash_sha256'),
                            "is_suspicious": p.get('is_suspicious', False),
                            "threat_score": p.get('threat_score', 0),
                            "threat_level": None,
                            "detection_reason": None,
                            "cpu_percent": p.get('cpu_percent', 0.0),
                            "memory_mb": round(p.get('memory_mb', 0.0), 2),
                            "detected_at": None,
                            "actions_available": ["kill", "suspend", "whitelist"]
                        }
                        for i, p in enumerate(live_processes[:limit])
                    ]
                }
        
        # For suspicious only, query database
        query = db.query(Process)
        
        if suspicious_only:
            query = query.filter(Process.is_suspicious == True)
        
        processes = query.order_by(Process.threat_score.desc(), Process.detected_at.desc()).limit(limit).all()
        
        return {
            "count": len(processes),
            "safe_mode": not settings.AUTO_KILL_PROCESSES,
            "processes": [
                {
                    "id": p.id,
                    "pid": p.pid,
                    "name": p.name,
                    "path": p.path,
                    "hash_sha256": p.hash_sha256,
                    "is_suspicious": p.is_suspicious,
                    "threat_score": p.threat_score,
                    "threat_level": p.threat_level,
                    "detection_reason": p.detection_reason,
                    "cpu_percent": p.cpu_percent,
                    "memory_mb": p.memory_mb,
                    "detected_at": p.detected_at.isoformat() if p.detected_at else None,
                    "actions_available": ["kill", "suspend", "whitelist"]
                }
                for p in processes
            ]
        }
    
    except Exception as e:
        logger.error(f"Error getting processes: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/actions/pending")
async def get_pending_actions():
    """Get all pending actions awaiting user approval"""
    return {
        "count": len(pending_actions),
        "actions": list(pending_actions.values())
    }


@app.post("/api/v1/actions/approve")
async def approve_action(approval: ActionApproval):
    """Approve or reject a pending action"""
    if approval.action_id not in pending_actions:
        raise HTTPException(status_code=404, detail="Action not found")
    
    await handle_action_approval(approval.action_id, approval.approved)
    
    return {
        "success": True,
        "action_id": approval.action_id,
        "approved": approval.approved,
        "timestamp": datetime.now().isoformat()
    }


@app.post("/api/v1/response/kill-process")
async def kill_process_endpoint(request: ResponseActionRequest, db: Session = Depends(get_db)):
    """Request to kill a suspicious process (requires user confirmation)"""
    from backend.models.threat import Process
    import uuid
    
    # Get process details
    process = db.query(Process).filter(Process.id == request.target_id).first()
    if not process:
        raise HTTPException(status_code=404, detail="Process not found")
    
    # Check if auto-kill is enabled
    if settings.AUTO_KILL_PROCESSES and not settings.REQUIRE_APPROVAL:
        # Execute immediately (only if both settings allow it)
        result, details = response_engine.kill_process(process.pid, force=True)
        
        await manager.broadcast({
            "type": "action_executed",
            "action": "kill_process",
            "process": {
                "id": process.id,
                "pid": process.pid,
                "name": process.name,
                "threat_score": process.threat_score
            },
            "result": result.value,
            "details": details,
            "timestamp": datetime.now().isoformat()
        })
        
        return {
            "executed": True,
            "result": result.value,
            "details": details
        }
    
    # Require user confirmation
    if not request.confirmed:
        return {
            "requires_confirmation": True,
            "message": "⚠️ This action will terminate the process. Are you sure?",
            "process": {
                "id": process.id,
                "pid": process.pid,
                "name": process.name,
                "path": process.path,
                "threat_score": process.threat_score,
                "threat_level": process.threat_level,
                "detection_reason": process.detection_reason
            },
            "warning": "This cannot be undone!"
        }
    
    # Create pending action
    action_id = str(uuid.uuid4())
    action = {
        "id": action_id,
        "type": "kill_process",
        "pid": process.pid,
        "process_name": process.name,
        "threat_score": process.threat_score,
        "reason": request.reason or process.detection_reason,
        "created_at": datetime.now().isoformat(),
        "status": "pending_approval"
    }
    
    pending_actions[action_id] = action
    
    # Execute action (since user confirmed)
    result, details = response_engine.kill_process(process.pid, force=True)
    del pending_actions[action_id]
    
    # Broadcast action
    await manager.broadcast({
        "type": "action_executed",
        "action_id": action_id,
        "action": action,
        "result": result.value,
        "details": details,
        "timestamp": datetime.now().isoformat()
    })
    
    return {
        "success": True,
        "action_id": action_id,
        "result": result.value,
        "details": details
    }


@app.post("/api/v1/response/suspend-process")
async def suspend_process_endpoint(request: ResponseActionRequest, db: Session = Depends(get_db)):
    """Suspend a suspicious process (can be resumed later)"""
    from backend.models.threat import Process
    
    process = db.query(Process).filter(Process.id == request.target_id).first()
    if not process:
        raise HTTPException(status_code=404, detail="Process not found")
    
    # Suspend doesn't need as much confirmation since it's reversible
    result, details = response_engine.suspend_process(process.pid)
    
    await manager.broadcast({
        "type": "action_executed",
        "action": "suspend_process",
        "process": {
            "id": process.id,
            "pid": process.pid,
            "name": process.name
        },
        "result": result.value,
        "details": details,
        "timestamp": datetime.now().isoformat()
    })
    
    return {
        "success": True,
        "result": result.value,
        "details": details,
        "note": "Process suspended. You can resume it later if it's a false positive."
    }


@app.post("/api/v1/intelligence/update")
async def update_threat_intelligence(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """Update threat intelligence from all sources"""
    global intel_aggregator
    
    try:
        results = await intel_aggregator.fetch_all_feeds()
        
        all_iocs = []
        for source, iocs in results.items():
            if source != 'errors':
                all_iocs.extend(iocs)
        
        deduplicated = intel_aggregator.deduplicate_iocs(all_iocs)
        
        from backend.models.threat import IOC
        saved_count = 0
        
        for ioc_data in deduplicated:
            try:
                ioc = IOC(
                    type=ioc_data['type'],
                    value=ioc_data['value'],
                    source=ioc_data['source'],
                    threat_name=ioc_data.get('threat_name'),
                    description=ioc_data.get('description'),
                    confidence=ioc_data.get('confidence', 50),
                    severity=ioc_data.get('severity', 'medium'),
                    tags=ioc_data.get('tags', []),
                    mitre_techniques=ioc_data.get('mitre_techniques', [])
                )
                db.add(ioc)
                saved_count += 1
            except:
                continue
        
        db.commit()
        
        return {
            "success": True,
            "total_fetched": len(all_iocs),
            "deduplicated": len(deduplicated),
            "saved": saved_count,
            "errors": results.get('errors', []),
            "timestamp": datetime.now().isoformat()
        }
    
    except Exception as e:
        logger.error(f"Error updating threat intelligence: {e}")
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG
    )