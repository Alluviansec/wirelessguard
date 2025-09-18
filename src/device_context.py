#!/usr/bin/env python3
"""
Device Context Management Module
Manages pfSense device context for correlation with Kismet alerts
"""

import json
import time
import requests
import urllib3
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class DeviceContextManager:
    """Manages pfSense device context for correlation with Kismet alerts"""
    
    def __init__(self, pfsense_url="https://192.168.1.1", api_key=None, api_user=None, 
                 refresh_interval=300, cache_file="pfsense_device_cache.json"):
        self.pfsense_url = pfsense_url.rstrip('/')
        self.api_key = api_key
        self.api_user = api_user
        self.refresh_interval = refresh_interval
        self.cache_file = cache_file
        self.device_profiles = {}
        self.last_refresh = 0
        self.available = bool(api_key and api_user)
        
        self.session = requests.Session()
        self.session.verify = False
        self.session.timeout = 30
        
        if self.available:
            self.initialize_connection()
    
    def _make_request(self, endpoint, method="GET", data=None):
        """Make API request to pfSense v2 API"""
        url = f"{self.pfsense_url}/api/v2/{endpoint}"
        
        headers = {
            "X-API-Key": self.api_key,
            "Content-Type": "application/json",
            "User-Agent": "pfSense-DeviceProfiler/1.0"
        }
        
        try:
            if method == "GET":
                response = self.session.get(url, headers=headers, timeout=30)
            elif method == "POST":
                response = self.session.post(url, headers=headers, json=data, timeout=30)
            
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            print(f"API request to {endpoint} failed: {e}")
            return None
    
    def initialize_connection(self):
        """Initialize pfSense API connection"""
        try:
            print(f"Connecting to pfSense at: {self.pfsense_url}")
            
            if self.test_pfsense_connection():
                print("Connected to pfSense successfully")
                self.refresh_device_profiles()
            else:
                print("Failed to connect to pfSense API")
                self.available = False
        except Exception as e:
            print(f"pfSense initialization error: {e}")
            self.available = False
    
    def test_pfsense_connection(self):
        """Test pfSense API connectivity"""
        try:
            result = self._make_request("status/system")
            return result is not None
        except Exception as e:
            print(f"pfSense connection test failed: {e}")
            return False
    
    def get_dhcp_leases(self):
        """Get DHCP leases from pfSense v2 API"""
        try:
            lease_data = self._make_request("status/dhcp_server/leases")
            if lease_data:
                return self._parse_dhcp_leases_v2(lease_data)
            return {}
        except Exception as e:
            print(f"Error getting DHCP leases: {e}")
            return {}
    
    def get_arp_table(self):
        """Get ARP table from pfSense v2 API"""
        try:
            arp_data = self._make_request("diagnostics/arp_table")
            if arp_data:
                return self._parse_arp_table_v2(arp_data)
            return {}
        except Exception as e:
            print(f"Error getting ARP table: {e}")
            return {}
    
    def _parse_dhcp_leases_v2(self, lease_data):
        """Parse DHCP lease data from v2 API format"""
        parsed_leases = {}
        
        if isinstance(lease_data, dict) and 'data' in lease_data:
            for lease in lease_data['data']:
                mac = self._normalize_mac(lease.get('mac', ''))
                
                if mac and mac != '00:00:00:00:00:00':
                    parsed_leases[mac] = {
                        'source': 'dhcp_lease',
                        'ip': lease.get('ip', ''),
                        'hostname': lease.get('hostname', lease.get('client_hostname', '')),
                        'start_time': lease.get('start', lease.get('starts', '')),
                        'end_time': lease.get('end', lease.get('ends', '')),
                        'state': lease.get('state', lease.get('binding_state', 'active')),
                        'interface': lease.get('if', lease.get('interface', '')),
                        'vendor_class': lease.get('vendor_class_identifier', ''),
                        'lease_type': lease.get('type', 'dynamic'),
                        'client_id': lease.get('client_id', ''),
                        'last_seen': lease.get('cltt', ''),
                    }
        
        return parsed_leases
    
    def _parse_arp_table_v2(self, arp_data):
        """Parse ARP table data from v2 API format"""
        parsed_arp = {}
        
        if isinstance(arp_data, dict) and 'data' in arp_data:
            for entry in arp_data['data']:
                mac = self._normalize_mac(entry.get('mac', entry.get('mac_address', '')))
                
                if mac and mac != '00:00:00:00:00:00':
                    parsed_arp[mac] = {
                        'source': 'arp_table',
                        'ip': entry.get('ip', entry.get('ip_address', '')),
                        'interface': entry.get('interface', entry.get('if', '')),
                        'expires': entry.get('expires', entry.get('expire', '')),
                        'type': entry.get('type', 'ethernet'),
                        'permanent': entry.get('permanent', False),
                        'published': entry.get('published', False),
                    }
        
        return parsed_arp
    
    def _normalize_mac(self, mac_address):
        """Normalize MAC address format to XX:XX:XX:XX:XX:XX"""
        if not mac_address:
            return None
        
        mac = mac_address.upper().strip()
        
        if '-' in mac:
            mac = mac.replace('-', ':')
        elif '.' in mac and len(mac) == 14:  # Cisco format xxxx.xxxx.xxxx
            mac = mac.replace('.', '')
            mac = ':'.join([mac[i:i+2] for i in range(0, 12, 2)])
        elif len(mac) == 12 and ':' not in mac:  # No separators
            mac = ':'.join([mac[i:i+2] for i in range(0, 12, 2)])
        
        if len(mac) == 17 and mac.count(':') == 5:
            return mac
        
        return None
    
    def _classify_device_type(self, hostname, vendor_class, mac, dhcp_info):
        """Classify device type based on hostname and other indicators"""
        if not hostname or hostname == "Unknown":
            return "UNKNOWN"
        
        hostname_lower = hostname.lower()
        
        device_patterns = {
            "MOBILE_IOS": ["iphone", "ios", "apple"],
            "MOBILE_ANDROID": ["android", "galaxy", "pixel"],
            "LAPTOP": ["laptop", "macbook", "thinkpad"],
            "DESKTOP": ["desktop", "pc", "workstation"],
            "TABLET": ["tablet", "ipad"],
            "PRINTER": ["printer"],
            "NETWORK_DEVICE": ["router", "ap", "access"],
            "IOT_DEVICE": ["iot", "smart", "alexa", "google"]
        }
        
        for device_type, patterns in device_patterns.items():
            if any(term in hostname_lower for term in patterns):
                return device_type
        
        return "COMPUTER"
    
    def refresh_device_profiles(self):
        """Refresh device profiles from pfSense"""
        if not self.available:
            return
        
        try:
            current_time = time.time()
            if current_time - self.last_refresh < self.refresh_interval:
                return
            
            print("Refreshing device profiles from pfSense...")
            
            dhcp_leases = self.get_dhcp_leases()
            arp_entries = self.get_arp_table()
            
            print(f"Found {len(dhcp_leases)} DHCP leases")
            print(f"Found {len(arp_entries)} ARP entries")
            
            self.device_profiles = {}
            
            all_macs = set()
            all_macs.update(dhcp_leases.keys())
            all_macs.update(arp_entries.keys())
            
            for mac in all_macs:
                dhcp_info = dhcp_leases.get(mac)
                arp_info = arp_entries.get(mac)
                
                hostname = ''
                ip_address = ''
                
                if dhcp_info:
                    hostname = dhcp_info.get('hostname', '')
                    ip_address = dhcp_info.get('ip', '')
                elif arp_info:
                    ip_address = arp_info.get('ip', '')
                
                vendor_class = dhcp_info.get('vendor_class', '') if dhcp_info else ''
                
                device_type = self._classify_device_type(
                    hostname, vendor_class, mac, dhcp_info
                )
                
                network_status = []
                if dhcp_info:
                    network_status.append('ACTIVE_DHCP_LEASE')
                if arp_info:
                    network_status.append('ARP_ACTIVE')
                
                self.device_profiles[mac] = {
                    'mac': mac,
                    'hostname': hostname or 'Unknown',
                    'ip': ip_address,
                    'device_type': device_type,
                    'network_status': network_status,
                    'data_sources': {
                        'dhcp_lease': dhcp_info,
                        'arp_entry': arp_info,
                    },
                    'vendor_class': vendor_class,
                    'last_seen': dhcp_info.get('last_seen', '') if dhcp_info else '',
                    'interface': (dhcp_info or arp_info or {}).get('interface', ''),
                    'timestamp': datetime.now().isoformat(),
                }
            
            self.last_refresh = current_time
            
            try:
                with open(self.cache_file, 'w') as f:
                    json.dump(self.device_profiles, f, indent=2, default=str)
            except Exception as e:
                print(f"Warning: Could not cache device profiles: {e}")
            
            print(f"Loaded {len(self.device_profiles)} device profiles")
            
        except Exception as e:
            print(f"Error refreshing device profiles: {e}")
    
    def get_device_context(self, mac_address):
        """Get device context for a MAC address"""
        if not mac_address:
            return None
        
        mac = self._normalize_mac(mac_address)
        if not mac:
            return None
        
        self.refresh_device_profiles()
        
        return self.device_profiles.get(mac)
    
    def get_network_baseline_summary(self):
        """Get a summary of known network devices for LLM context"""
        if not self.device_profiles:
            return "No pfSense device baseline available."
        
        total_devices = len(self.device_profiles)
        device_types = {}
        known_hostnames = []
        
        for mac, profile in self.device_profiles.items():
            device_type = profile.get('device_type', 'UNKNOWN')
            hostname = profile.get('hostname', 'Unknown')
            
            device_types[device_type] = device_types.get(device_type, 0) + 1
            
            if hostname != 'Unknown':
                known_hostnames.append(f"{hostname} ({mac[:8]}...)")
        
        summary = f"""Network Baseline Context:
- Total known devices: {total_devices}
- Device types: {dict(device_types)}
- Sample known devices: {', '.join(known_hostnames[:5])}
- Last updated: {datetime.fromtimestamp(self.last_refresh).isoformat()}"""
        
        return summary
    
    def analyze_device_involvement(self, source_mac, dest_mac, transmitter_mac):
        """Analyze device involvement in an alert with context"""
        device_context = "Device Context:\n"
        
        source_context = self.get_device_context(source_mac) if source_mac else None
        dest_context = self.get_device_context(dest_mac) if dest_mac else None
        transmitter_context = self.get_device_context(transmitter_mac) if transmitter_mac else None
        
        if source_context:
            has_dhcp = bool(source_context.get('data_sources', {}).get('dhcp_lease'))
            device_context += f"- Source MAC {source_mac}: {source_context.get('hostname', 'Unknown')} ({source_context.get('device_type', 'Unknown')}) - DHCP: {has_dhcp}\n"
        elif source_mac:
            device_context += f"- Source MAC {source_mac}: UNKNOWN DEVICE (not in pfSense records)\n"
        
        if dest_context:
            has_dhcp = bool(dest_context.get('data_sources', {}).get('dhcp_lease'))
            device_context += f"- Destination MAC {dest_mac}: {dest_context.get('hostname', 'Unknown')} ({dest_context.get('device_type', 'Unknown')}) - DHCP: {has_dhcp}\n"
        elif dest_mac:
            device_context += f"- Destination MAC {dest_mac}: UNKNOWN DEVICE (not in pfSense records)\n"
        
        if transmitter_context and transmitter_mac != source_mac:
            has_dhcp = bool(transmitter_context.get('data_sources', {}).get('dhcp_lease'))
            device_context += f"- Transmitter MAC {transmitter_mac}: {transmitter_context.get('hostname', 'Unknown')} ({transmitter_context.get('device_type', 'Unknown')}) - DHCP: {has_dhcp}\n"
        elif transmitter_mac and transmitter_mac != source_mac:
            device_context += f"- Transmitter MAC {transmitter_mac}: UNKNOWN DEVICE (not in pfSense records)\n"
        
        if not any([source_context, dest_context, transmitter_context]):
            device_context += "- No devices involved in this alert are known to pfSense\n"
        
        return {
            "device_context_text": device_context,
            "source": source_context,
            "destination": dest_context,
            "transmitter": transmitter_context
        }
    
    def enrich_threat_data(self, threat_data):
        """Enrich threat data with device context"""
        enriched_threats = []
        
        for threat in threat_data:
            ap_info = threat["ap_info"]
            suspicious_clients = threat["suspicious_clients"]
            
            ap_context = self.get_device_context(ap_info["mac"])
            
            client_contexts = {}
            for client_mac in suspicious_clients:
                client_contexts[client_mac] = self.get_device_context(client_mac)
            
            enriched_threat = {
                **threat,
                "ap_context": ap_context,
                "client_contexts": client_contexts,
                "known_clients": [mac for mac, ctx in client_contexts.items() if ctx],
                "unknown_clients": [mac for mac, ctx in client_contexts.items() if not ctx]
            }
            
            enriched_threats.append(enriched_threat)
        
        return enriched_threats