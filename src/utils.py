#!/usr/bin/env python3
"""
Utility Functions Module
Common utilities for logging, file management, and data handling
"""

import json
import os
import socket
import time
from datetime import datetime

import requests


class TimestampManager:
    """Manages timestamp tracking for alert processing"""
    
    def __init__(self, timestamp_file="last_timestamp.txt"):
        self.timestamp_file = timestamp_file
    
    def get_last_timestamp(self):
        """Get the last processed alert timestamp from file"""
        try:
            if os.path.exists(self.timestamp_file):
                with open(self.timestamp_file, 'r') as f:
                    return float(f.read().strip())
        except (ValueError, OSError):
            pass
        return time.time() - 3600.0  # Default to 1 hour ago
    
    def save_last_timestamp(self, timestamp):
        """Save the last processed alert timestamp to file"""
        try:
            with open(self.timestamp_file, 'w') as f:
                f.write(str(timestamp))
        except OSError as e:
            print(f"Error saving timestamp: {e}")


class AnalysisLogger:
    """Handles logging of analysis results"""
    
    def __init__(self, log_file="analysis.log"):
        self.log_file = log_file
    
    def _write_log_entry(self, entry):
        """Write a log entry to file"""
        try:
            with open(self.log_file, 'a') as f:
                f.write(f"{json.dumps(entry, indent=2)}\n")
        except OSError as e:
            print(f"Error writing to log: {e}")
    
    def log_analysis(self, analysis_result):
        """Log LLM analysis results to file"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "analysis",
            "data": analysis_result
        }
        self._write_log_entry(entry)
    
    def log_threat(self, threat_data):
        """Log threat detection data"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "threat_detected",
            "data": threat_data
        }
        self._write_log_entry(entry)


class ConfigManager:
    """Handles configuration management"""
    
    DEFAULT_CONFIG = {
        "kismet": {
            "url": "http://192.168.1.225:2501",
            "api_key": "",
            "legitimate_ap_keys": []
        },
        "ollama": {
            "url": "http://192.168.1.222:11434",
            "model": "qwen2.5:14b-instruct",
            "temperature": 0.1
        },
        "pfsense": {
            "api_key": "",
            "api_user": "admin",
            "refresh_interval": 300
        },
        "monitoring": {
            "poll_interval": 30,
            "baseline_duration": 60
        }
    }
    
    def __init__(self, config_file="config.json"):
        self.config_file = config_file
        self.config = self.load_config()
    
    def load_config(self):
        """Load configuration from file"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    return json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"Error loading config: {e}")
        
        return self.DEFAULT_CONFIG.copy()
    
    def save_config(self):
        """Save configuration to file"""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
        except OSError as e:
            print(f"Error saving config: {e}")
    
    def get(self, section, key, default=None):
        """Get configuration value"""
        return self.config.get(section, {}).get(key, default)
    
    def set(self, section, key, value):
        """Set configuration value"""
        if section not in self.config:
            self.config[section] = {}
        self.config[section][key] = value


def format_mac_address(mac_address):
    """Normalize MAC address format"""
    if not mac_address:
        return None
    return mac_address.upper().replace('-', ':')


def _test_port_connectivity(host, port, timeout=3):
    """Test if a port is reachable"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((host, port)) == 0
    except OSError:
        return False


def test_ollama_connection(ollama_url, model_name, timeout=30):
    """Test Ollama connection with a simple request"""
    try:
        payload = {
            "model": model_name,
            "prompt": "Test connection. Respond with 'OK'.",
            "stream": False,
            "options": {"temperature": 0.1, "top_p": 0.9}
        }
        
        response = requests.post(
            f"{ollama_url}/api/generate", 
            json=payload, 
            timeout=timeout
        )
        response.raise_for_status()
        
        result = response.json()
        response_text = result.get("response", "").lower()
        return "ok" in response_text
        
    except requests.RequestException:
        return False


def test_pfsense_connection(device_manager):
    """Test pfSense connection and data retrieval"""
    if not device_manager.available:
        return False
    
    try:
        if not device_manager.test_pfsense_connection():
            return False
        
        device_manager.refresh_device_profiles()
        return bool(device_manager.device_profiles)
    except Exception:
        return False


def test_all_connections(kismet_api, llm_analyzer, device_manager):
    """Test connectivity to all systems"""
    print("Testing connections...")
    
    results = {}
    
    # Test Kismet
    try:
        results["kismet"] = kismet_api.test_connection()
        status = "✓" if results["kismet"] else "✗"
        print(f"{status} Kismet API connection")
    except Exception as e:
        results["kismet"] = False
        print(f"✗ Kismet connection error: {e}")
    
    # Test Ollama
    try:
        results["ollama"] = test_ollama_connection(
            llm_analyzer.ollama_url, 
            llm_analyzer.model_name
        )
        status = "✓" if results["ollama"] else "✗"
        print(f"{status} Ollama connection")
    except Exception as e:
        results["ollama"] = False
        print(f"✗ Ollama connection error: {e}")
    
    # Test pfSense
    try:
        results["pfsense"] = test_pfsense_connection(device_manager)
        if device_manager.available:
            status = "✓" if results["pfsense"] else "✗"
            print(f"{status} pfSense API connection")
        else:
            results["pfsense"] = False
            print("- pfSense API not configured")
    except Exception as e:
        results["pfsense"] = False
        print(f"✗ pfSense connection error: {e}")
    
    return results


def check_system_status():
    """Check overall system status"""
    print("\n" + "=" * 50)
    print("SYSTEM STATUS CHECK")
    print("=" * 50)
    
    services = [
        ("Kismet", "192.168.1.225", 2501),
        ("Ollama", "192.168.1.222", 11434),
        ("pfSense HTTPS", "192.168.1.1", 443),
        ("pfSense HTTP", "192.168.1.1", 80)
    ]
    
    for service_name, host, port in services:
        if _test_port_connectivity(host, port):
            print(f"✓ {service_name} ({host}:{port}) - Port is open")
        else:
            print(f"✗ {service_name} ({host}:{port}) - Port unreachable")


def print_banner(title, subtitle=None):
    """Print a formatted banner"""
    print("=" * 70)
    print(title)
    if subtitle:
        print(subtitle)
    print("=" * 70)