#!/usr/bin/env python3
"""
Network Intrusion Detection System Backend Test Suite
Tests all backend APIs including authentication, WebSocket, and data endpoints
"""

import asyncio
import json
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional

import httpx
import websockets
from pymongo import MongoClient


class NetworkIDSBackendTester:
    def __init__(self):
        self.base_url = "https://packet-watch.preview.emergentagent.com/api"
        self.ws_url = "wss://packet-watch.preview.emergentagent.com/api/ws"
        self.mongo_url = "mongodb://localhost:27017"
        self.db_name = "test_database"
        
        # Test data
        self.test_user_id = None
        self.test_session_token = None
        self.test_email = None
        
        # Results tracking
        self.results = {
            "auth_integration": {"passed": False, "details": []},
            "websocket_streaming": {"passed": False, "details": []},
            "packet_generator": {"passed": False, "details": []},
            "threat_storage": {"passed": False, "details": []},
            "stats_api": {"passed": False, "details": []}
        }

    def log(self, message: str, test_name: str = "general"):
        """Log test results"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] {test_name.upper()}: {message}")
        if test_name in self.results:
            self.results[test_name]["details"].append(f"{timestamp}: {message}")

    async def setup_test_user(self) -> bool:
        """Create test user and session in MongoDB"""
        try:
            client = MongoClient(self.mongo_url)
            db = client[self.db_name]
            
            # Generate unique test data
            timestamp = int(time.time())
            self.test_user_id = f"test-user-{timestamp}"
            self.test_session_token = f"test_session_{timestamp}"
            self.test_email = f"test.user.{timestamp}@example.com"
            
            # Create test user
            user_doc = {
                "id": self.test_user_id,
                "email": self.test_email,
                "name": "Test User",
                "picture": "https://via.placeholder.com/150",
                "created_at": datetime.now(timezone.utc)
            }
            db.users.insert_one(user_doc)
            
            # Create test session
            session_doc = {
                "user_id": self.test_user_id,
                "session_token": self.test_session_token,
                "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
                "created_at": datetime.now(timezone.utc)
            }
            db.user_sessions.insert_one(session_doc)
            
            client.close()
            self.log(f"Created test user: {self.test_user_id}")
            self.log(f"Created test session: {self.test_session_token}")
            return True
            
        except Exception as e:
            self.log(f"Failed to setup test user: {str(e)}")
            return False

    async def cleanup_test_data(self):
        """Clean up test data from MongoDB"""
        try:
            client = MongoClient(self.mongo_url)
            db = client[self.db_name]
            
            # Remove test user and sessions
            if self.test_user_id:
                db.users.delete_many({"id": self.test_user_id})
                db.user_sessions.delete_many({"user_id": self.test_user_id})
                db.threats.delete_many({"user_id": self.test_user_id})
                
            client.close()
            self.log("Cleaned up test data")
            
        except Exception as e:
            self.log(f"Cleanup error: {str(e)}")

    async def test_auth_integration(self) -> bool:
        """Test authentication endpoints"""
        test_name = "auth_integration"
        self.log("Testing authentication integration...", test_name)
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                # Test /api/auth/me with valid token
                headers = {"Authorization": f"Bearer {self.test_session_token}"}
                response = await client.get(f"{self.base_url}/auth/me", headers=headers)
                
                if response.status_code == 200:
                    user_data = response.json()
                    if user_data.get("id") == self.test_user_id:
                        self.log("✅ /api/auth/me returns correct user data", test_name)
                    else:
                        self.log(f"❌ /api/auth/me returned wrong user ID: {user_data.get('id')}", test_name)
                        return False
                else:
                    self.log(f"❌ /api/auth/me failed: {response.status_code} - {response.text}", test_name)
                    return False
                
                # Test /api/auth/me without token (should fail)
                response = await client.get(f"{self.base_url}/auth/me")
                if response.status_code == 401:
                    self.log("✅ /api/auth/me correctly rejects unauthenticated requests", test_name)
                else:
                    self.log(f"❌ /api/auth/me should return 401 without auth, got: {response.status_code}", test_name)
                    return False
                
                # Test /api/auth/logout
                response = await client.post(f"{self.base_url}/auth/logout", headers=headers)
                if response.status_code == 200:
                    self.log("✅ /api/auth/logout endpoint works", test_name)
                else:
                    self.log(f"❌ /api/auth/logout failed: {response.status_code}", test_name)
                    return False
                
                self.results[test_name]["passed"] = True
                return True
                
        except Exception as e:
            self.log(f"❌ Auth integration test failed: {str(e)}", test_name)
            return False

    async def test_threat_storage_and_retrieval(self) -> bool:
        """Test threat storage and retrieval endpoints"""
        test_name = "threat_storage"
        self.log("Testing threat storage and retrieval...", test_name)
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                headers = {"Authorization": f"Bearer {self.test_session_token}"}
                
                # Test /api/threats endpoint
                response = await client.get(f"{self.base_url}/threats?limit=50", headers=headers)
                
                if response.status_code == 200:
                    threats = response.json()
                    self.log(f"✅ /api/threats returned {len(threats)} threats", test_name)
                    
                    # Verify threat structure if any exist
                    if threats:
                        threat = threats[0]
                        required_fields = ["id", "source_ip", "dest_ip", "threat_level", "threat_type", "user_id"]
                        missing_fields = [field for field in required_fields if field not in threat]
                        
                        if missing_fields:
                            self.log(f"❌ Threat missing fields: {missing_fields}", test_name)
                            return False
                        else:
                            self.log("✅ Threat data structure is correct", test_name)
                    
                    # Test without authentication
                    response = await client.get(f"{self.base_url}/threats?limit=50")
                    if response.status_code == 401:
                        self.log("✅ /api/threats correctly requires authentication", test_name)
                    else:
                        self.log(f"❌ /api/threats should require auth, got: {response.status_code}", test_name)
                        return False
                    
                    self.results[test_name]["passed"] = True
                    return True
                else:
                    self.log(f"❌ /api/threats failed: {response.status_code} - {response.text}", test_name)
                    return False
                    
        except Exception as e:
            self.log(f"❌ Threat storage test failed: {str(e)}", test_name)
            return False

    async def test_stats_api(self) -> bool:
        """Test network statistics API"""
        test_name = "stats_api"
        self.log("Testing network statistics API...", test_name)
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                headers = {"Authorization": f"Bearer {self.test_session_token}"}
                
                # Test /api/stats endpoint
                response = await client.get(f"{self.base_url}/stats", headers=headers)
                
                if response.status_code == 200:
                    stats = response.json()
                    required_fields = ["total_packets", "threats_detected", "blocked_ips", "avg_packet_size", "protocols"]
                    missing_fields = [field for field in required_fields if field not in stats]
                    
                    if missing_fields:
                        self.log(f"❌ Stats missing fields: {missing_fields}", test_name)
                        return False
                    else:
                        self.log("✅ /api/stats returns correct structure", test_name)
                        self.log(f"Stats: {stats['total_packets']} packets, {stats['threats_detected']} threats", test_name)
                    
                    # Test without authentication
                    response = await client.get(f"{self.base_url}/stats")
                    if response.status_code == 401:
                        self.log("✅ /api/stats correctly requires authentication", test_name)
                    else:
                        self.log(f"❌ /api/stats should require auth, got: {response.status_code}", test_name)
                        return False
                    
                    self.results[test_name]["passed"] = True
                    return True
                else:
                    self.log(f"❌ /api/stats failed: {response.status_code} - {response.text}", test_name)
                    return False
                    
        except Exception as e:
            self.log(f"❌ Stats API test failed: {str(e)}", test_name)
            return False

    async def test_websocket_streaming(self) -> bool:
        """Test WebSocket real-time streaming"""
        test_name = "websocket_streaming"
        self.log("Testing WebSocket streaming...", test_name)
        
        try:
            # Test WebSocket connection with authentication
            ws_url_with_token = f"{self.ws_url}?token={self.test_session_token}"
            
            async with websockets.connect(ws_url_with_token) as websocket:
                self.log("✅ WebSocket connection established", test_name)
                
                # Wait for some packets
                packets_received = 0
                timeout_seconds = 15
                start_time = time.time()
                
                while packets_received < 3 and (time.time() - start_time) < timeout_seconds:
                    try:
                        message = await asyncio.wait_for(websocket.recv(), timeout=5.0)
                        packet_data = json.loads(message)
                        packets_received += 1
                        
                        self.log(f"Received packet data: {packet_data}", test_name)
                        
                        # Verify packet structure
                        required_fields = ["id", "source_ip", "dest_ip", "threat_level", "threat_type", "user_id"]
                        missing_fields = [field for field in required_fields if field not in packet_data]
                        
                        if missing_fields:
                            self.log(f"❌ Packet missing fields: {missing_fields}", test_name)
                            self.log(f"Available fields: {list(packet_data.keys())}", test_name)
                            return False
                        
                        if packet_data.get("user_id") != self.test_user_id:
                            self.log(f"❌ Packet has wrong user_id: {packet_data.get('user_id')}", test_name)
                            return False
                            
                        self.log(f"✅ Received packet {packets_received}: {packet_data['threat_type']}", test_name)
                        
                    except asyncio.TimeoutError:
                        self.log("⚠️ Timeout waiting for WebSocket packet", test_name)
                        break
                
                if packets_received > 0:
                    self.log(f"✅ WebSocket streaming working - received {packets_received} packets", test_name)
                    self.results[test_name]["passed"] = True
                    self.results["packet_generator"]["passed"] = True  # Packet generator is working if we receive packets
                    return True
                else:
                    self.log("❌ No packets received from WebSocket", test_name)
                    return False
                    
        except websockets.exceptions.ConnectionClosed as e:
            self.log(f"❌ WebSocket connection closed: {e}", test_name)
            return False
        except Exception as e:
            self.log(f"❌ WebSocket test failed: {str(e)}", test_name)
            return False

    async def test_websocket_auth_failure(self) -> bool:
        """Test WebSocket authentication failure"""
        test_name = "websocket_streaming"
        self.log("Testing WebSocket authentication failure...", test_name)
        
        try:
            # Test WebSocket without token (should fail)
            async with websockets.connect(self.ws_url) as websocket:
                self.log("❌ WebSocket should not connect without token", test_name)
                return False
                
        except websockets.exceptions.ConnectionClosedError:
            self.log("✅ WebSocket correctly rejects unauthenticated connections", test_name)
            return True
        except Exception as e:
            self.log(f"❌ WebSocket auth test failed: {str(e)}", test_name)
            return False

    async def run_all_tests(self) -> Dict[str, Any]:
        """Run all backend tests"""
        print("=" * 60)
        print("NETWORK IDS BACKEND TEST SUITE")
        print("=" * 60)
        
        # Setup test user
        if not await self.setup_test_user():
            print("❌ Failed to setup test user - aborting tests")
            return self.results
        
        try:
            # Run all tests
            await self.test_auth_integration()
            await self.test_threat_storage_and_retrieval()
            await self.test_stats_api()
            await self.test_websocket_streaming()
            await self.test_websocket_auth_failure()
            
        finally:
            # Cleanup
            await self.cleanup_test_data()
        
        # Print summary
        print("\n" + "=" * 60)
        print("TEST RESULTS SUMMARY")
        print("=" * 60)
        
        for test_name, result in self.results.items():
            status = "✅ PASSED" if result["passed"] else "❌ FAILED"
            print(f"{test_name.replace('_', ' ').title()}: {status}")
        
        passed_count = sum(1 for r in self.results.values() if r["passed"])
        total_count = len(self.results)
        print(f"\nOverall: {passed_count}/{total_count} tests passed")
        
        return self.results


async def main():
    """Main test runner"""
    tester = NetworkIDSBackendTester()
    results = await tester.run_all_tests()
    
    # Exit with error code if any tests failed
    failed_tests = [name for name, result in results.items() if not result["passed"]]
    if failed_tests:
        print(f"\n❌ Failed tests: {', '.join(failed_tests)}")
        exit(1)
    else:
        print("\n✅ All tests passed!")
        exit(0)


if __name__ == "__main__":
    asyncio.run(main())