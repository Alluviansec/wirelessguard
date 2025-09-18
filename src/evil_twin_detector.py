#!/usr/bin/env python3
"""
Evil Twin Detection Module
"""

import time
from datetime import datetime


class EvilTwinDetector:
    """Core evil twin detection logic"""
    
    def __init__(self, kismet_api, legitimate_ap_keys):
        self.kismet_api = kismet_api
        self.legitimate_ap_keys = legitimate_ap_keys
        self.baseline_devices = set()
        self.legitimate_aps = {}
        self.known_aps = set()
    
    def establish_baseline(self, baseline_duration=60):
        """Establish baseline of devices on legitimate network"""
        print("Establishing device baseline...")
        print(f"Monitoring legitimate APs for {baseline_duration} seconds...")
        
        all_baseline_devices = set()
        
        for ap_key in self.legitimate_ap_keys:
            clients = self.kismet_api.get_clients_from_ap(ap_key)
            
            for client in clients:
                client_mac = client.get("kismet.device.base.macaddr", "")
                client_name = client.get("kismet.device.base.name", "Unknown")
                
                if client_mac:
                    all_baseline_devices.add(client_mac)
                    print(f"  Baseline device: {client_mac} ({client_name})")
        
        all_aps = self.kismet_api.get_all_access_points()
        for ap in all_aps:
            ap_info = self.kismet_api.extract_ap_info(ap)
            if ap_info["device_key"] in self.legitimate_ap_keys:
                self.legitimate_aps[ap_info["device_key"]] = ap_info
                print(f"  Legitimate AP: {ap_info['ssid']} ({ap_info['mac']})")
        
        self.baseline_devices = all_baseline_devices
        print(f"\nBaseline established: {len(self.baseline_devices)} devices")
        return self.baseline_devices
    
    def detect_threats(self, since_timestamp=-60):
        """Detect evil twin threats by checking for baseline devices on rogue APs"""
        current_time = datetime.now().strftime('%H:%M:%S')
        
        recent_aps = self.kismet_api.get_all_access_points(since_timestamp=since_timestamp)
        
        threats_detected = []
        new_aps = []
        
        for ap in recent_aps:
            ap_info = self.kismet_api.extract_ap_info(ap)
            
            if ap_info["device_key"] in self.legitimate_ap_keys:
                continue
            
            if ap_info["mac"] not in self.known_aps:
                new_aps.append(ap_info)
                self.known_aps.add(ap_info["mac"])
            
            direct_clients = []
            if ap_info["device_key"]:
                direct_clients = self.kismet_api.get_ap_clients_directly(ap_info["device_key"])
            
            suspicious_clients = [mac for mac in direct_clients if mac in self.baseline_devices]
            
            if suspicious_clients:
                threats_detected.append({
                    "ap_info": ap_info,
                    "suspicious_clients": suspicious_clients,
                    "all_clients": direct_clients,
                    "threat_level": "HIGH" if len(suspicious_clients) > 1 else "MEDIUM",
                    "timestamp": current_time
                })
        
        return threats_detected, new_aps
    
    def run_detailed_scan(self):
        """Run a detailed scan of current network state"""
        print("Running detailed network scan...")
        
        all_aps = self.kismet_api.get_all_access_points()
        print(f"Found {len(all_aps)} total access points\n")
        
        legitimate_count = 0
        suspicious_count = 0
        threats_found = 0
        results = {
            "legitimate_aps": [],
            "threats": [],
            "unknown_aps_with_clients": [],
            "summary": {}
        }
        
        for ap in all_aps:
            ap_info = self.kismet_api.extract_ap_info(ap)
            
            direct_clients = []
            if ap_info["device_key"]:
                direct_clients = self.kismet_api.get_ap_clients_directly(ap_info["device_key"])
            
            if ap_info["device_key"] in self.legitimate_ap_keys:
                legitimate_count += 1
                ap_data = {
                    "ap_info": ap_info,
                    "client_count": len(direct_clients),
                    "clients": direct_clients[:3] if direct_clients else []
                }
                results["legitimate_aps"].append(ap_data)
                
                print(f"LEGITIMATE: {ap_info['ssid']} ({ap_info['mac']})")
                print(f"  Clients: {len(direct_clients)}")
                if direct_clients:
                    for client_mac in direct_clients[:3]:
                        print(f"    {client_mac}")
                    if len(direct_clients) > 3:
                        print(f"    ... and {len(direct_clients) - 3} more")
                print()
            else:
                suspicious_count += 1
                baseline_clients = [mac for mac in direct_clients if mac in self.baseline_devices]
                
                if baseline_clients:
                    threats_found += 1
                    threat_level = "HIGH" if len(baseline_clients) > 1 else "MEDIUM"
                    threat_data = {
                        "ap_info": ap_info,
                        "threat_level": threat_level,
                        "our_devices": baseline_clients,
                        "total_clients": len(direct_clients)
                    }
                    results["threats"].append(threat_data)
                    
                    print(f"THREAT DETECTED: {ap_info['ssid']} ({ap_info['mac']})")
                    print(f"  Threat Level: {threat_level}")
                    print(f"  Our devices connected: {', '.join(baseline_clients)}")
                    print(f"  Total clients: {len(direct_clients)}")
                    print()
                elif len(direct_clients) > 0:
                    unknown_ap_data = {
                        "ap_info": ap_info,
                        "client_count": len(direct_clients)
                    }
                    results["unknown_aps_with_clients"].append(unknown_ap_data)
                    print(f"Unknown AP with clients: {ap_info['ssid']} ({ap_info['mac']}) - {len(direct_clients)} clients")
        
        results["summary"] = {
            "legitimate_aps": legitimate_count,
            "unknown_aps": suspicious_count,
            "active_threats": threats_found,
            "baseline_devices": len(self.baseline_devices)
        }
        
        print("Scan Summary:")
        print(f"  Legitimate APs: {legitimate_count}")
        print(f"  Unknown APs: {suspicious_count}")
        print(f"  Active threats: {threats_found}")
        print(f"  Baseline devices: {len(self.baseline_devices)}")
        
        return results


EVIL_TWIN_INDICATORS = [
    "CRYPTODROP",     # Encryption downgrade
    "APSPOOF",        # AP spoofing
    "SSIDCANARY",     # Monitored SSID seen
    "CHANCHANGE",     # Channel change
    "BEACONRATE",     # Beacon rate change
    "ADVCRYPTCHANGE", # Encryption type change
    "DOT11D",         # Country code conflicts
    "BSSTIMESTAMP",   # Timestamp anomalies
    "PROBECHAN",      # Probe response channel mismatch
    "DEAUTHFLOOD",    # Deauth attack detection
    "DISCONFLOOD"     # Disconnect flood
]


def is_evil_twin_relevant(alert):
    """Check if alert is relevant for evil twin detection"""
    alert_type = alert.get("kismet.alert.header", "")
    alert_class = alert.get("kismet.alert.class", "")
    
    if alert_type in EVIL_TWIN_INDICATORS:
        return True
    
    if alert_class in ["SPOOF", "DENIAL"]:
        return True
    
    return False