import React, { useState, useEffect, useCallback, useMemo } from 'react';
import './App.css';

const BACKEND_URL = process.env.REACT_APP_BACKEND_URL;

function App() {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [threats, setThreats] = useState([]);
  const [stats, setStats] = useState(null);
  const [ws, setWs] = useState(null);
  const [isConnected, setIsConnected] = useState(false);

  // Handle authentication on mount
  useEffect(() => {
    const handleAuth = async () => {
      // Check for session_id in URL fragment
      const fragment = window.location.hash.substring(1);
      const params = new URLSearchParams(fragment);
      const sessionId = params.get('session_id');

      if (sessionId) {
        // Process session_id
        try {
          const response = await fetch(`${BACKEND_URL}/api/auth/session`, {
            headers: { 'X-Session-ID': sessionId }
          });
          
          if (response.ok) {
            const data = await response.json();
            
            // Set cookie
            document.cookie = `session_token=${data.session_token}; path=/; secure; samesite=none; max-age=${7 * 24 * 60 * 60}`;
            
            setUser(data.user);
            
            // Clean URL
            window.history.replaceState(null, '', window.location.pathname);
          }
        } catch (error) {
          console.error('Auth error:', error);
        }
        setLoading(false);
        return;
      }

      // Check existing session
      try {
        const response = await fetch(`${BACKEND_URL}/api/auth/me`, {
          credentials: 'include'
        });
        
        if (response.ok) {
          const userData = await response.json();
          setUser(userData);
        }
      } catch (error) {
        console.error('Session check error:', error);
      }
      
      setLoading(false);
    };

    handleAuth();
  }, []);

  // Fetch initial data and stats
  useEffect(() => {
    if (!user) return;

    const fetchData = async () => {
      try {
        // Fetch historical threats
        const threatsRes = await fetch(`${BACKEND_URL}/api/threats?limit=50`, {
          credentials: 'include'
        });
        if (threatsRes.ok) {
          const threatsData = await threatsRes.json();
          setThreats(threatsData);
        }

        // Fetch stats
        const statsRes = await fetch(`${BACKEND_URL}/api/stats`, {
          credentials: 'include'
        });
        if (statsRes.ok) {
          const statsData = await statsRes.json();
          setStats(statsData);
        }
      } catch (error) {
        console.error('Data fetch error:', error);
      }
    };

    fetchData();
  }, [user]);

  // WebSocket connection
  useEffect(() => {
    if (!user) return;

    const sessionToken = document.cookie
      .split('; ')
      .find(row => row.startsWith('session_token='))
      ?.split('=')[1];

    if (!sessionToken) return;

    const wsUrl = BACKEND_URL.replace('https://', 'wss://').replace('http://', 'ws://');
    const websocket = new WebSocket(`${wsUrl}/api/ws?token=${sessionToken}`);

    websocket.onopen = () => {
      console.log('WebSocket connected');
      setIsConnected(true);
    };

    websocket.onmessage = (event) => {
      const packet = JSON.parse(event.data);
      setThreats(prev => [packet, ...prev.slice(0, 49)]);
      
      // Update stats
      setStats(prev => {
        if (!prev) return prev;
        return {
          ...prev,
          total_packets: prev.total_packets + 1,
          threats_detected: ['medium', 'high', 'critical'].includes(packet.threat_level)
            ? prev.threats_detected + 1
            : prev.threats_detected,
          protocols: {
            ...prev.protocols,
            [packet.protocol]: (prev.protocols[packet.protocol] || 0) + 1
          }
        };
      });
    };

    websocket.onerror = (error) => {
      console.error('WebSocket error:', error);
      setIsConnected(false);
    };

    websocket.onclose = () => {
      console.log('WebSocket closed');
      setIsConnected(false);
    };

    setWs(websocket);

    return () => {
      websocket.close();
    };
  }, [user]);

  // Login handler
  const handleLogin = () => {
    const redirectUrl = encodeURIComponent(window.location.href);
    window.location.href = `https://auth.emergentagent.com/?redirect=${redirectUrl}`;
  };

  // Logout handler
  const handleLogout = async () => {
    try {
      await fetch(`${BACKEND_URL}/api/auth/logout`, {
        method: 'POST',
        credentials: 'include'
      });
      document.cookie = 'session_token=; path=/; expires=Thu, 01 Jan 1970 00:00:00 UTC;';
      setUser(null);
      setThreats([]);
      setStats(null);
      if (ws) ws.close();
    } catch (error) {
      console.error('Logout error:', error);
    }
  };

  // Threat level colors
  const getThreatColor = (level) => {
    switch (level) {
      case 'critical': return 'text-red-600 bg-red-100';
      case 'high': return 'text-orange-600 bg-orange-100';
      case 'medium': return 'text-yellow-600 bg-yellow-100';
      case 'low': return 'text-green-600 bg-green-100';
      default: return 'text-gray-600 bg-gray-100';
    }
  };

  // Calculate threat distribution
  const threatDistribution = useMemo(() => {
    const dist = { low: 0, medium: 0, high: 0, critical: 0 };
    threats.forEach(t => {
      dist[t.threat_level] = (dist[t.threat_level] || 0) + 1;
    });
    return dist;
  }, [threats]);

  if (loading) {
    return (
      <div className="min-h-screen bg-gray-900 flex items-center justify-center">
        <div className="text-white text-xl">Loading...</div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-gray-900 via-blue-900 to-gray-900 flex items-center justify-center p-4">
        <div className="max-w-md w-full bg-gray-800 rounded-2xl shadow-2xl p-8 border border-gray-700">
          <div className="text-center mb-8">
            <div className="inline-block p-4 bg-blue-600 rounded-full mb-4">
              <svg className="w-12 h-12 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            </div>
            <h1 className="text-3xl font-bold text-white mb-2">Network IDS</h1>
            <p className="text-gray-400">Real-time Intrusion Detection System</p>
          </div>
          
          <div className="space-y-4 mb-8">
            <div className="flex items-center text-gray-300">
              <svg className="w-5 h-5 text-green-500 mr-3" fill="currentColor" viewBox="0 0 20 20">
                <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clipRule="evenodd" />
              </svg>
              Live threat monitoring
            </div>
            <div className="flex items-center text-gray-300">
              <svg className="w-5 h-5 text-green-500 mr-3" fill="currentColor" viewBox="0 0 20 20">
                <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clipRule="evenodd" />
              </svg>
              Geographical attack visualization
            </div>
            <div className="flex items-center text-gray-300">
              <svg className="w-5 h-5 text-green-500 mr-3" fill="currentColor" viewBox="0 0 20 20">
                <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clipRule="evenodd" />
              </svg>
              Real-time analytics
            </div>
          </div>

          <button
            onClick={handleLogin}
            className="w-full bg-blue-600 hover:bg-blue-700 text-white font-semibold py-3 px-4 rounded-lg transition duration-200 flex items-center justify-center"
          >
            <svg className="w-5 h-5 mr-2" fill="currentColor" viewBox="0 0 20 20">
              <path d="M10 2a6 6 0 00-6 6v3.586l-.707.707A1 1 0 004 14h12a1 1 0 00.707-1.707L16 11.586V8a6 6 0 00-6-6zM10 18a3 3 0 01-3-3h6a3 3 0 01-3 3z" />
            </svg>
            Sign in with Google
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-900">
      {/* Header */}
      <header className="bg-gray-800 border-b border-gray-700 sticky top-0 z-50">
        <div className="px-6 py-4 flex items-center justify-between">
          <div className="flex items-center space-x-4">
            <div className="p-2 bg-blue-600 rounded-lg">
              <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">Network IDS</h1>
              <div className="flex items-center space-x-2">
                <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-green-500' : 'bg-red-500'}`}></div>
                <span className="text-xs text-gray-400">{isConnected ? 'Connected' : 'Disconnected'}</span>
              </div>
            </div>
          </div>
          
          <div className="flex items-center space-x-4">
            <div className="flex items-center space-x-3">
              <img src={user.picture} alt={user.name} className="w-8 h-8 rounded-full" />
              <span className="text-white text-sm">{user.name}</span>
            </div>
            <button
              onClick={handleLogout}
              className="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white text-sm rounded-lg transition"
            >
              Logout
            </button>
          </div>
        </div>
      </header>

      <div className="p-6 space-y-6">
        {/* Stats Cards */}
        {stats && (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
            <div className="bg-gray-800 rounded-xl p-6 border border-gray-700">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm mb-1">Total Packets</p>
                  <p className="text-3xl font-bold text-white">{stats.total_packets.toLocaleString()}</p>
                </div>
                <div className="p-3 bg-blue-600 rounded-lg">
                  <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M20 13V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7m16 0v5a2 2 0 01-2 2H6a2 2 0 01-2-2v-5m16 0h-2.586a1 1 0 00-.707.293l-2.414 2.414a1 1 0 01-.707.293h-3.172a1 1 0 01-.707-.293l-2.414-2.414A1 1 0 006.586 13H4" />
                  </svg>
                </div>
              </div>
            </div>

            <div className="bg-gray-800 rounded-xl p-6 border border-gray-700">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm mb-1">Threats Detected</p>
                  <p className="text-3xl font-bold text-red-500">{stats.threats_detected.toLocaleString()}</p>
                </div>
                <div className="p-3 bg-red-600 rounded-lg">
                  <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                  </svg>
                </div>
              </div>
            </div>

            <div className="bg-gray-800 rounded-xl p-6 border border-gray-700">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm mb-1">Blocked IPs</p>
                  <p className="text-3xl font-bold text-orange-500">{stats.blocked_ips.toLocaleString()}</p>
                </div>
                <div className="p-3 bg-orange-600 rounded-lg">
                  <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
                  </svg>
                </div>
              </div>
            </div>

            <div className="bg-gray-800 rounded-xl p-6 border border-gray-700">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm mb-1">Avg Packet Size</p>
                  <p className="text-3xl font-bold text-green-500">{stats.avg_packet_size} B</p>
                </div>
                <div className="p-3 bg-green-600 rounded-lg">
                  <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
                  </svg>
                </div>
              </div>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Threat Map */}
          <div className="lg:col-span-2 bg-gray-800 rounded-xl p-6 border border-gray-700">
            <h2 className="text-xl font-bold text-white mb-4 flex items-center">
              <svg className="w-5 h-5 mr-2 text-blue-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M3.055 11H5a2 2 0 012 2v1a2 2 0 002 2 2 2 0 012 2v2.945M8 3.935V5.5A2.5 2.5 0 0010.5 8h.5a2 2 0 012 2 2 2 0 104 0 2 2 0 012-2h1.064M15 20.488V18a2 2 0 012-2h3.064M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              Live Threat Map
            </h2>
            <div className="relative h-96 bg-gray-900 rounded-lg overflow-hidden">
              {/* Simple threat map visualization */}
              <div className="absolute inset-0 flex items-center justify-center">
                <div className="text-center">
                  <div className="text-6xl mb-4">🌍</div>
                  <p className="text-gray-400 text-sm mb-4">Global Threat Activity</p>
                  <div className="space-y-2">
                    {threats.slice(0, 5).map((threat, idx) => (
                      <div key={idx} className="flex items-center justify-between bg-gray-800 rounded-lg px-4 py-2 min-w-[300px]">
                        <div className="flex items-center space-x-2">
                          <span className="text-2xl">{threat.country_code === 'US' ? '🇺🇸' : threat.country_code === 'RU' ? '🇷🇺' : threat.country_code === 'CN' ? '🇨🇳' : threat.country_code === 'DE' ? '🇩🇪' : threat.country_code === 'BR' ? '🇧🇷' : threat.country_code === 'IN' ? '🇮🇳' : threat.country_code === 'GB' ? '🇬🇧' : threat.country_code === 'FR' ? '🇫🇷' : threat.country_code === 'JP' ? '🇯🇵' : '🏴'}</span>
                          <div>
                            <p className="text-white text-sm font-medium">{threat.country}</p>
                            <p className="text-gray-400 text-xs">{threat.source_ip}</p>
                          </div>
                        </div>
                        <span className={`px-2 py-1 rounded text-xs font-medium ${getThreatColor(threat.threat_level)}`}>
                          {threat.threat_level}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Threat Distribution */}
          <div className="bg-gray-800 rounded-xl p-6 border border-gray-700">
            <h2 className="text-xl font-bold text-white mb-4">Threat Distribution</h2>
            <div className="space-y-4">
              {Object.entries(threatDistribution).map(([level, count]) => {
                const total = Object.values(threatDistribution).reduce((a, b) => a + b, 0);
                const percentage = total > 0 ? ((count / total) * 100).toFixed(1) : 0;
                return (
                  <div key={level}>
                    <div className="flex items-center justify-between mb-2">
                      <span className={`px-2 py-1 rounded text-xs font-medium capitalize ${getThreatColor(level)}`}>
                        {level}
                      </span>
                      <span className="text-white text-sm font-medium">{count} ({percentage}%)</span>
                    </div>
                    <div className="w-full bg-gray-700 rounded-full h-2">
                      <div
                        className={`h-2 rounded-full ${level === 'critical' ? 'bg-red-600' : level === 'high' ? 'bg-orange-600' : level === 'medium' ? 'bg-yellow-600' : 'bg-green-600'}`}
                        style={{ width: `${percentage}%` }}
                      ></div>
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="mt-6 pt-6 border-t border-gray-700">
              <h3 className="text-lg font-bold text-white mb-3">Protocol Distribution</h3>
              <div className="space-y-2">
                {stats && Object.entries(stats.protocols).slice(0, 5).map(([protocol, count]) => (
                  <div key={protocol} className="flex items-center justify-between">
                    <span className="text-gray-400 text-sm">{protocol}</span>
                    <span className="text-white text-sm font-medium">{count}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Recent Threats Table */}
        <div className="bg-gray-800 rounded-xl p-6 border border-gray-700">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-xl font-bold text-white flex items-center">
              <svg className="w-5 h-5 mr-2 text-red-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
              Recent Threats & Alerts
            </h2>
            <span className="text-gray-400 text-sm">{threats.length} total</span>
          </div>
          
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="text-left text-gray-400 text-sm border-b border-gray-700">
                  <th className="pb-3">Time</th>
                  <th className="pb-3">Source IP</th>
                  <th className="pb-3">Dest IP</th>
                  <th className="pb-3">Port</th>
                  <th className="pb-3">Protocol</th>
                  <th className="pb-3">Threat Type</th>
                  <th className="pb-3">Level</th>
                  <th className="pb-3">Country</th>
                </tr>
              </thead>
              <tbody className="text-sm">
                {threats.slice(0, 20).map((threat, idx) => (
                  <tr key={idx} className="border-b border-gray-700 hover:bg-gray-750">
                    <td className="py-3 text-gray-300">
                      {new Date(threat.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-3 text-white font-mono text-xs">{threat.source_ip}</td>
                    <td className="py-3 text-gray-300 font-mono text-xs">{threat.dest_ip}</td>
                    <td className="py-3 text-gray-300">{threat.dest_port}</td>
                    <td className="py-3">
                      <span className="px-2 py-1 bg-gray-700 text-gray-300 rounded text-xs">
                        {threat.protocol}
                      </span>
                    </td>
                    <td className="py-3 text-gray-300">{threat.threat_type}</td>
                    <td className="py-3">
                      <span className={`px-2 py-1 rounded text-xs font-medium capitalize ${getThreatColor(threat.threat_level)}`}>
                        {threat.threat_level}
                      </span>
                    </td>
                    <td className="py-3 text-gray-300">{threat.country}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;
