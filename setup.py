"""
ThreatGuardian AI - Setup Script
Automated installation and configuration
"""

import os
import sys
import subprocess
import platform
from pathlib import Path

def print_header(text):
    """Print formatted header"""
    print("\n" + "="*60)
    print(f"  {text}")
    print("="*60 + "\n")

def print_success(text):
    """Print success message"""
    print(f"✓ {text}")

def print_error(text):
    """Print error message"""
    print(f"✗ {text}")

def print_info(text):
    """Print info message"""
    print(f"ℹ {text}")

def check_python_version():
    """Check if Python version is compatible"""
    print_header("Checking Python Version")
    
    if sys.version_info < (3, 10):
        print_error(f"Python 3.10+ required, you have {sys.version}")
        return False
    
    print_success(f"Python {sys.version.split()[0]} detected")
    return True

def check_system_requirements():
    """Check system requirements"""
    print_header("Checking System Requirements")
    
    system = platform.system()
    print_info(f"Operating System: {system}")
    
    if system == "Windows":
        print_info("Windows detected - full features available")
    elif system in ["Linux", "Darwin"]:
        print_info(f"{system} detected - registry monitoring disabled")
    else:
        print_error(f"Unsupported operating system: {system}")
        return False
    
    # Check if running as admin (Windows) or root (Linux/Mac)
    is_admin = False
    if system == "Windows":
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
        except:
            is_admin = False
    else:
        is_admin = os.geteuid() == 0
    
    if not is_admin:
        print_error("Administrator/root privileges required for full functionality")
        print_info("Some features may not work without elevated privileges")
    else:
        print_success("Running with administrator/root privileges")
    
    return True

def create_directories():
    """Create necessary directories"""
    print_header("Creating Directories")
    
    directories = [
        "data",
        "data/quarantine",
        "data/snapshots",
        "data/iocs",
        "logs",
        "ml_models",
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        print_success(f"Created {directory}/")
    
    return True

def create_env_file():
    """Create .env file from template"""
    print_header("Creating Environment File")
    
    if os.path.exists(".env"):
        response = input("⚠️  .env file already exists. Overwrite? (y/N): ")
        if response.lower() != 'y':
            print_info("Skipping .env creation")
            return True
    
    if not os.path.exists(".env.example"):
        print_error(".env.example not found")
        return False
    
    import shutil
    shutil.copy(".env.example", ".env")
    print_success("Created .env file")
    print_info("Please edit .env file with your configuration")
    
    return True

def install_dependencies():
    """Install Python dependencies"""
    print_header("Installing Dependencies")
    
    if not os.path.exists("requirements.txt"):
        print_error("requirements.txt not found")
        return False
    
    print_info("This may take a few minutes...")
    
    try:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "-r", "requirements.txt"
        ])
        print_success("Dependencies installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print_error(f"Failed to install dependencies: {e}")
        return False

def check_external_services():
    # """Check if external services are available"""
    # print_header("Checking External Services")
    
    # # Check PostgreSQL
    # try:
    #     import psycopg2
    #     print_success("PostgreSQL driver available")
    #     print_info("Make sure PostgreSQL server is running")
    # except ImportError:
    #     print_error("PostgreSQL driver not installed")
    #     print_info("Install with: pip install psycopg2-binary")
    
    # # Check Redis
    # print_info("Make sure Redis server is running")
    # print_info("  - Windows: Download from https://github.com/microsoftarchive/redis/releases")
    # print_info("  - Linux: sudo apt-get install redis-server")
    # print_info("  - Mac: brew install redis")
    
    # return True
    """Check if external services are available"""
    print_header("Checking External Services")

    # Check PostgreSQL
    try:
        import psycopg2
        print_success("PostgreSQL driver available")
        print_info("Make sure PostgreSQL server is running")
    except ImportError:
        print_error("PostgreSQL driver not installed")
        print_info("Install with: pip install psycopg2-binary")

    # Check Redis
    print_info("Checking Redis installation...")
    try:
        subprocess.check_call(["redis-server", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print_success("Redis server detected")
    except Exception:
        print_error("Redis not found")
        if platform.system() == "Windows":
            install_redis_windows()
        elif platform.system() == "Linux":
            subprocess.check_call(["sudo", "apt-get", "update"])
            subprocess.check_call(["sudo", "apt-get", "install", "-y", "redis-server"])
        elif platform.system() == "Darwin":
            subprocess.check_call(["brew", "install", "redis"])
        else:
            print_error("Unsupported OS for automatic Redis installation")

    return True

def install_redis_windows():
    """Install Redis on Windows automatically"""
    print_info("Installing Redis for Windows...")

    redis_url = (
        "https://github.com/microsoftarchive/redis/releases/download/"
        "win-3.2.100/Redis-x64-3.2.100.zip"
    )
    install_dir = Path("C:/Program Files/Redis")

    try:
        # Download
        zip_path = Path("redis.zip")
        subprocess.check_call(["powershell", "-Command",
            f"Invoke-WebRequest -UseBasicParsing -Uri {redis_url} -OutFile {zip_path}"
        ])

        # Extract
        subprocess.check_call(["powershell", "-Command",
            f"Expand-Archive -Path {zip_path} -DestinationPath '{install_dir}' -Force"
        ])
        zip_path.unlink(missing_ok=True)

        # Add to PATH
        subprocess.check_call(["powershell", "-Command",
            f"[Environment]::SetEnvironmentVariable('Path', "
            f"$env:Path + ';{install_dir}', [EnvironmentVariableTarget]::Machine)"
        ])

        print_success("Redis installed at C:\\Program Files\\Redis")
        print_info("Restart your terminal before using redis-server")
        return True
    except Exception as e:
        print_error(f"Redis installation failed: {e}")
        print_info("Manual install URL: https://github.com/microsoftarchive/redis/releases/tag/win-3.2.100")
        return False



def setup_database():
    """Setup database"""
    print_header("Database Setup")
    
    print_info("Database setup options:")
    print("  1. PostgreSQL (recommended for production)")
    print("  2. SQLite (quick start for development)")
    
    choice = input("\nSelect option (1-2): ").strip()
    
    if choice == "1":
        print_info("PostgreSQL selected")
        print_info("Please create a database manually:")
        print("  createdb threatguardian")
        print("\nThen update DATABASE_URL in .env:")
        print("  DATABASE_URL=postgresql://user:password@localhost:5432/threatguardian")
    elif choice == "2":
        print_info("SQLite selected")
        print_info("Update DATABASE_URL in .env:")
        print("  DATABASE_URL=sqlite:///./threatguardian.db")
    else:
        print_error("Invalid choice")
        return False
    
    return True

def initialize_database():
    """Initialize database tables"""
    print_header("Initializing Database")
    
    try:
        from backend.core.database import init_db, check_db_connection
        
        if not check_db_connection():
            print_error("Cannot connect to database")
            print_info("Please check your DATABASE_URL in .env")
            return False
        
        init_db()
        print_success("Database initialized successfully")
        return True
    except Exception as e:
        print_error(f"Database initialization failed: {e}")
        return False

def download_initial_iocs():
    """Download initial IOC database"""
    print_header("Downloading Initial Threat Intelligence")
    
    response = input("Download IOCs from threat feeds? (Y/n): ")
    if response.lower() == 'n':
        print_info("Skipping IOC download")
        return True
    
    print_info("This will take a few minutes...")
    
    try:
        from backend.services.intelligence.intel_aggregator import ThreatIntelligenceAggregator
        import asyncio
        
        config = {
            'enable_mitre': True,
            'enable_malwarebazaar': True,
            'enable_phishtank': True,
            'enable_otx': False,
            'enable_misp': False
        }
        
        aggregator = ThreatIntelligenceAggregator(config)
        results = asyncio.run(aggregator.fetch_all_feeds())
        
        total = sum(len(iocs) for source, iocs in results.items() if source != 'errors')
        print_success(f"Downloaded {total} IOCs")
        return True
    except Exception as e:
        print_error(f"Failed to download IOCs: {e}")
        print_info("You can update threat intelligence later via API")
        return False

def print_next_steps():
    """Print next steps for the user"""
    print_header("Setup Complete! 🎉")
    
    print("\n📋 Next Steps:\n")
    print("1. Edit .env file with your configuration")
    print("   - Database connection string")
    print("   - API keys (optional but recommended)")
    print("   - Response automation settings\n")
    
    print("2. Start Redis server:")
    print("   redis-server\n")
    
    print("3. Start the application:")
    print("   uvicorn backend.api.main:app --reload --host 0.0.0.0 --port 8000\n")
    
    print("4. Start Celery workers (in another terminal):")
    print("   celery -A backend.tasks.celery_app worker --loglevel=info\n")
    
    print("5. Access the application:")
    print("   - API: http://localhost:8000")
    print("   - API Docs: http://localhost:8000/api/docs")
    print("   - WebSocket: ws://localhost:8000/ws/alerts\n")
    
    print("6. Update threat intelligence:")
    print("   curl -X POST http://localhost:8000/api/v1/intelligence/update\n")
    
    print("📚 Documentation: Check README.md for detailed usage guide\n")
    print("🐛 Issues: Report bugs at GitHub Issues\n")
    print("⚠️  Security Warning: This tool requires admin privileges and can")
    print("   automatically terminate processes. Use in isolated environment first!\n")

def main():
    """Main setup function"""
    print("""
    ╔══════════════════════════════════════════════════════════╗
    ║                                                          ║
    ║              🛡️  ThreatGuardian AI Setup  🛡️             ║
    ║                                                          ║
    ║        AI-Powered Threat Hunting Platform v1.0           ║
    ║                                                          ║
    ╚══════════════════════════════════════════════════════════╝
    """)
    
    # Run all setup steps
    steps = [
        ("Checking Python version", check_python_version),
        ("Checking system requirements", check_system_requirements),
        ("Creating directories", create_directories),
        ("Creating environment file", create_env_file),
        ("Installing dependencies", install_dependencies),
        ("Checking external services", check_external_services),
        ("Database setup", setup_database),
    ]
    
    for step_name, step_func in steps:
        if not step_func():
            print_error(f"\nSetup failed at: {step_name}")
            print_info("Please fix the error and run setup again")
            sys.exit(1)
    
    # Optional steps
    print("\n" + "="*60)
    print("  Optional Steps")
    print("="*60)
    
    # Ask if user wants to initialize database now
    response = input("\nInitialize database now? (y/N): ")
    if response.lower() == 'y':
        initialize_database()
    
    # Ask if user wants to download IOCs
    response = input("\nDownload initial threat intelligence? (y/N): ")
    if response.lower() == 'y':
        download_initial_iocs()
    
    # Print completion message
    print_next_steps()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Setup cancelled by user")
        sys.exit(1)
    except Exception as e:
        print_error(f"\nUnexpected error: {e}")
        sys.exit(1)