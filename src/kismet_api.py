#!/usr/bin/env python3
"""
Kismet API Interface Module
Handles all Kismet API interactions for wireless monitoring
"""

import requests
import time


class KismetAPI:
    """Interface for Kismet wireless monitoring API"""
    
    def __init__(self, url, api_key):
        self.url = url.rstrip('/')
        self.api_key = api_key
        self.headers = {
            "Cookie": f"KISMET={api_key}",
            "Content-Type": "application/json"
        }
    
    def test_connection(self):
        """Test Kismet connectivity"""
        try:
            response = requests.get(f"{self.url}/system/status.json", 
                                  headers=self.headers, timeout=5)
            return response.status_code == 200
        except:
            return False
    
    def get_all_access_points(self, since_timestamp=None):
        """Get all access points, optionally filtered by timestamp"""
        try:
            if since_timestamp:
                url = f"{self.url}/devices/views/phydot11_accesspoints/last-time/{since_timestamp}/devices.json"
            else:
                url = f"{self.url}/devices/views/phydot11_accesspoints/devices.json"
            
            payload = {"length": 200, "start": 0}
            response = requests.post(url, headers=self.headers, json=payload, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            return data if isinstance(data, list) else data.get('data', [])
            
        except Exception as e:
            print(f"Error getting access points: {e}")
            return []
    
    def get_clients_from_ap(self, device_key):
        """Get all clients associated with a specific access point"""
        try:
            url = f"{self.url}/phy/phy80211/clients-of/{device_key}/clients.json"
            response = requests.get(url, headers=self.headers, timeout=10)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"Error getting clients for {device_key}: {e}")
            return []
    
    def get_alerts_since(self, timestamp):
        """Fetch alerts since the given timestamp using Kismet alerts API"""
        try:
            url = f"{self.url}/alerts/wrapped/last-time/{timestamp}/alerts.json"
            response = requests.get(url, headers=self.headers, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            alerts = data.get("kismet.alert.list", [])
            server_timestamp = data.get("kismet.alert.timestamp", time.time())
            
            return alerts, server_timestamp
            
        except requests.exceptions.RequestException as e:
            print(f"Error fetching alerts from Kismet: {e}")
            return [], 0
    
    def extract_ap_info(self, ap_device):
        """Extract useful information from an access point device record"""
        device_key = ap_device.get("kismet.device.base.key", "")
        mac = ap_device.get("kismet.device.base.macaddr", "Unknown")
        name = ap_device.get("kismet.device.base.name", "Unknown")
        manufacturer = ap_device.get("kismet.device.base.manuf", "Unknown")
        
        ssid = "Hidden"
        associated_clients = {}
        
        # Try primary dot11.device location
        if "dot11.device" in ap_device:
            dot11_data = ap_device["dot11.device"]
            ssid, associated_clients = self._extract_dot11_data(dot11_data)
        
        # Try alternate location
        elif "kismet.device.base.dot11_device" in ap_device:
            dot11_data = ap_device["kismet.device.base.dot11_device"]
            ssid, associated_clients = self._extract_dot11_data(dot11_data)
        
        # Fallback to device name if SSID still hidden
        if ssid == "Hidden" and name != "Unknown" and name.strip():
            ssid = name
        
        return {
            "device_key": device_key,
            "mac": mac,
            "name": name,
            "ssid": ssid,
            "manufacturer": manufacturer,
            "associated_clients": associated_clients
        }
    
    def _extract_dot11_data(self, dot11_data):
        """Extract SSID and clients from dot11 data structure"""
        ssid = "Hidden"
        associated_clients = {}
        
        advertised_ssids = dot11_data.get("kismet.device.dot11.advertised_ssid_map", {})
        if advertised_ssids:
            for ssid_key, ssid_data in advertised_ssids.items():
                if isinstance(ssid_data, dict):
                    extracted_ssid = ssid_data.get("kismet.device.dot11.ssid.ssid", "")
                    if extracted_ssid and extracted_ssid.strip():
                        ssid = extracted_ssid
                        break
        
        associated_clients = dot11_data.get("kismet.device.dot11.associated_client_map", {})
        
        return ssid, associated_clients
    
    def get_ap_clients_directly(self, device_key):
        """Get clients directly using the working endpoint"""
        try:
            url = f"{self.url}/phy/phy80211/clients-of/{device_key}/clients.json"
            response = requests.get(url, headers=self.headers, timeout=10)
            response.raise_for_status()
            clients = response.json()
            
            client_macs = []
            for client in clients:
                mac = client.get("kismet.device.base.macaddr", "")
                if mac:
                    client_macs.append(mac)
            return client_macs
        except Exception as e:
            return []