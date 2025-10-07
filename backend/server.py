from fastapi import FastAPI, APIRouter, WebSocket, WebSocketDisconnect, Request, HTTPException, Response, Cookie
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field
from typing import List, Optional
import uuid
from datetime import datetime, timezone, timedelta
import asyncio
import random
import httpx

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ============= Models =============
class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    email: str
    name: str
    picture: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserSession(BaseModel):
    user_id: str
    session_token: str
    expires_at: datetime
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ThreatPacket(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str
    threat_level: str  # low, medium, high, critical
    threat_type: str
    country: str
    country_code: str
    latitude: float
    longitude: float
    packet_size: int
    flags: str
    timestamp: str
    user_id: str

class NetworkStats(BaseModel):
    total_packets: int
    threats_detected: int
    blocked_ips: int
    avg_packet_size: int
    protocols: dict

# ============= Authentication Helper =============
async def get_current_user(request: Request) -> Optional[User]:
    # Check cookie first
    session_token = request.cookies.get("session_token")
    
    # Fallback to Authorization header
    if not session_token:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            session_token = auth_header.replace("Bearer ", "")
    
    if not session_token:
        return None
    
    # Find session
    session = await db.user_sessions.find_one({"session_token": session_token})
    if not session:
        return None
    
    # Check expiry - handle both naive and aware datetimes
    expires_at = session["expires_at"]
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    
    if expires_at < datetime.now(timezone.utc):
        await db.user_sessions.delete_one({"session_token": session_token})
        return None
    
    # Find user
    user_doc = await db.users.find_one({"id": session["user_id"]})
    if not user_doc:
        return None
    
    return User(**user_doc)

# ============= Mock Packet Generator =============
THREAT_TYPES = [
    "Port Scan", "DDoS Attack", "SQL Injection", "XSS Attack", 
    "Brute Force", "Malware", "Phishing", "Unauthorized Access",
    "Data Exfiltration", "Suspicious Traffic"
]

COUNTRIES = [
    {"name": "United States", "code": "US", "lat": 37.0902, "lon": -95.7129},
    {"name": "Russia", "code": "RU", "lat": 61.5240, "lon": 105.3188},
    {"name": "China", "code": "CN", "lat": 35.8617, "lon": 104.1954},
    {"name": "Germany", "code": "DE", "lat": 51.1657, "lon": 10.4515},
    {"name": "Brazil", "code": "BR", "lat": -14.2350, "lon": -51.9253},
    {"name": "India", "code": "IN", "lat": 20.5937, "lon": 78.9629},
    {"name": "United Kingdom", "code": "GB", "lat": 55.3781, "lon": -3.4360},
    {"name": "France", "code": "FR", "lat": 46.2276, "lon": 2.2137},
    {"name": "Japan", "code": "JP", "lat": 36.2048, "lon": 138.2529},
    {"name": "North Korea", "code": "KP", "lat": 40.3399, "lon": 127.5101},
]

PROTOCOLS = ["TCP", "UDP", "HTTP", "HTTPS", "FTP", "SSH", "DNS", "ICMP"]

def generate_mock_packet(user_id: str) -> ThreatPacket:
    threat_level = random.choice(["low", "low", "medium", "medium", "high", "critical"])
    country = random.choice(COUNTRIES)
    
    return ThreatPacket(
        source_ip=f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 255)}",
        dest_ip=f"192.168.{random.randint(0, 255)}.{random.randint(1, 255)}",
        source_port=random.randint(1024, 65535),
        dest_port=random.choice([22, 80, 443, 3306, 5432, 8080, 21, 25]),
        protocol=random.choice(PROTOCOLS),
        threat_level=threat_level,
        threat_type=random.choice(THREAT_TYPES),
        country=country["name"],
        country_code=country["code"],
        latitude=country["lat"] + random.uniform(-2, 2),
        longitude=country["lon"] + random.uniform(-2, 2),
        packet_size=random.randint(64, 1500),
        flags=random.choice(["SYN", "ACK", "FIN", "RST", "PSH", "URG"]),
        timestamp=datetime.now(timezone.utc).isoformat(),
        user_id=user_id
    )

# ============= WebSocket Connection Manager =============
class ConnectionManager:
    def __init__(self):
        self.active_connections: dict = {}

    async def connect(self, websocket: WebSocket, user_id: str):
        await websocket.accept()
        self.active_connections[user_id] = websocket
        logger.info(f"WebSocket connected for user: {user_id}")

    def disconnect(self, user_id: str):
        if user_id in self.active_connections:
            del self.active_connections[user_id]
            logger.info(f"WebSocket disconnected for user: {user_id}")

    async def send_packet(self, user_id: str, packet: dict):
        if user_id in self.active_connections:
            try:
                await self.active_connections[user_id].send_json(packet)
            except:
                self.disconnect(user_id)

manager = ConnectionManager()

# ============= Auth Routes =============
@api_router.get("/auth/session")
async def get_session_data(request: Request):
    """Exchange session_id for session_token"""
    session_id = request.headers.get("X-Session-ID")
    if not session_id:
        raise HTTPException(status_code=400, detail="Session ID required")
    
    # Call Emergent auth service
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(
                "https://demobackend.emergentagent.com/auth/v1/env/oauth/session-data",
                headers={"X-Session-ID": session_id}
            )
            response.raise_for_status()
            user_data = response.json()
        except Exception as e:
            logger.error(f"Auth service error: {e}")
            raise HTTPException(status_code=401, detail="Invalid session")
    
    # Check if user exists
    existing_user = await db.users.find_one({"email": user_data["email"]})
    
    if not existing_user:
        # Create new user
        user = User(
            email=user_data["email"],
            name=user_data["name"],
            picture=user_data["picture"]
        )
        await db.users.insert_one(user.dict())
        user_id = user.id
    else:
        user_id = existing_user["id"]
    
    # Create session
    session_token = user_data["session_token"]
    session = UserSession(
        user_id=user_id,
        session_token=session_token,
        expires_at=datetime.now(timezone.utc) + timedelta(days=7)
    )
    
    # Delete old sessions for this user
    await db.user_sessions.delete_many({"user_id": user_id})
    await db.user_sessions.insert_one(session.dict())
    
    return {
        "user": {
            "id": user_id,
            "email": user_data["email"],
            "name": user_data["name"],
            "picture": user_data["picture"]
        },
        "session_token": session_token
    }

@api_router.get("/auth/me")
async def get_current_user_info(request: Request):
    user = await get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user

@api_router.post("/auth/logout")
async def logout(request: Request, response: Response):
    session_token = request.cookies.get("session_token")
    if session_token:
        await db.user_sessions.delete_one({"session_token": session_token})
    
    response.delete_cookie("session_token", path="/", samesite="none", secure=True)
    return {"message": "Logged out successfully"}

# ============= Threat Routes =============
@api_router.get("/threats")
async def get_threats(request: Request, limit: int = 100):
    user = await get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    threats = await db.threats.find({"user_id": user.id}).sort("timestamp", -1).limit(limit).to_list(limit)
    return threats

@api_router.get("/stats")
async def get_network_stats(request: Request):
    user = await get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    # Get recent threats for this user
    threats = await db.threats.find({"user_id": user.id}).to_list(1000)
    
    if not threats:
        return NetworkStats(
            total_packets=0,
            threats_detected=0,
            blocked_ips=0,
            avg_packet_size=0,
            protocols={}
        )
    
    # Calculate stats
    protocol_count = {}
    total_size = 0
    blocked_ips = set()
    
    for threat in threats:
        protocol = threat.get("protocol", "Unknown")
        protocol_count[protocol] = protocol_count.get(protocol, 0) + 1
        total_size += threat.get("packet_size", 0)
        if threat.get("threat_level") in ["high", "critical"]:
            blocked_ips.add(threat.get("source_ip"))
    
    return NetworkStats(
        total_packets=len(threats),
        threats_detected=len([t for t in threats if t.get("threat_level") in ["medium", "high", "critical"]]),
        blocked_ips=len(blocked_ips),
        avg_packet_size=total_size // len(threats) if threats else 0,
        protocols=protocol_count
    )

# ============= WebSocket Route =============
@api_router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: Optional[str] = None):
    logger.info(f"WebSocket connection attempt with token: {token[:10] if token else 'None'}...")
    
    # Authenticate via query parameter
    if not token:
        logger.warning("WebSocket connection rejected: no token provided")
        await websocket.close(code=1008)
        return
    
    # Verify session
    session = await db.user_sessions.find_one({"session_token": token})
    if not session:
        await websocket.close(code=1008)
        return
    
    # Handle timezone-aware comparison
    expires_at = session["expires_at"]
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    
    if expires_at < datetime.now(timezone.utc):
        await websocket.close(code=1008)
        return
    
    user_id = session["user_id"]
    logger.info(f"WebSocket authenticated for user: {user_id}")
    await manager.connect(websocket, user_id)
    
    try:
        # Generate and send mock packets
        while True:
            await asyncio.sleep(random.uniform(1, 3))  # Random interval
            packet = generate_mock_packet(user_id)
            
            # Save to database
            await db.threats.insert_one(packet.dict())
            
            # Send to client
            await manager.send_packet(user_id, packet.dict())
    except WebSocketDisconnect:
        manager.disconnect(user_id)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        manager.disconnect(user_id)

# ============= Include Router =============
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
