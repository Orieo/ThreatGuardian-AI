from sqlalchemy import create_engine, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from backend.core.config import get_settings 
import os

# --- 1. Get Settings ---
settings = get_settings()

# --- 2. Define SQLite URL and Engine ---

# Ensure the data directory exists
os.makedirs(settings.DATA_DIR, exist_ok=True)

# SQLite database file path
SQLITE_FILE = "threatguardian.db"
DB_PATH = os.path.join(settings.DATA_DIR, SQLITE_FILE)

# The SQLite URL
SQLALCHEMY_DATABASE_URL = f"sqlite:///{DB_PATH}"

print(f"📊 Database: {SQLALCHEMY_DATABASE_URL}")

# Create engine with SQLite-specific settings
engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},  # Allow multi-threading
    pool_pre_ping=True,
    echo=settings.DB_ECHO
)

# --- 3. Session Maker ---
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# --- 4. Declarative Base ---
Base = declarative_base()


# --- 5. Database Functions ---

def get_db():
    """Dependency to get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Initialize database and create all tables"""
    try:
        # Import all models so they are registered with Base
        from backend.models import threat  # This imports all models
        
        # Create all tables
        print("📊 Creating database tables...")
        Base.metadata.create_all(bind=engine)
        print(f"✅ Database initialized at: {DB_PATH}")
        return True
    except Exception as e:
        print(f"❌ Error initializing database: {e}")
        return False


def check_db_connection():
    """Check if database connection is working"""
    try:
        # For SQLite, just try to connect and execute a simple query
        with engine.connect() as connection:
            # Use text() for raw SQL
            connection.execute(text("SELECT 1"))
            connection.commit()
        print("✅ Database connection successful")
        return True
    except Exception as e:
        print(f"❌ Database connection failed: {e}")
        print(f"   Database URL: {SQLALCHEMY_DATABASE_URL}")
        print(f"   Make sure the data directory exists: {settings.DATA_DIR}")
        return False


def reset_db():
    """Drop all tables and recreate (USE WITH CAUTION!)"""
    try:
        print("⚠️  Dropping all tables...")
        Base.metadata.drop_all(bind=engine)
        print("📊 Recreating all tables...")
        init_db()
        print("✅ Database reset complete")
        return True
    except Exception as e:
        print(f"❌ Error resetting database: {e}")
        return False


if __name__ == "__main__":
    # Test database connection
    print("\n" + "="*60)
    print("Testing Database Connection")
    print("="*60 + "\n")
    
    if check_db_connection():
        print("\n✅ Database is ready to use!")
        init_db()
    else:
        print("\n❌ Database connection failed!")
        print("Please check your DATABASE_URL in .env file")