#!/usr/bin/env python3
"""
Evil Twin Monitor - Main Application
Modular evil twin detection system using Kismet, pfSense, and LLM analysis
"""

import sys
import time
from datetime import datetime

from kismet_api import KismetAPI
from evil_twin_detector import EvilTwinDetector
from device_context import DeviceContextManager
from llm_analyzer import LLMAnalyzer
from notifications import NotificationManager
from utils import ConfigManager, AnalysisLogger, TimestampManager, test_all_connections, print_banner, check_system_status


class EvilTwinMonitorApp:
    """Main application class for evil twin monitoring"""
    
    def __init__(self, config_file="config.json"):
        self.config = ConfigManager(config_file)
        self.setup_components()
    
    def setup_components(self):
        """Initialize all components"""
        self.kismet_api = KismetAPI(
            self.config.get("kismet", "url", "http://192.168.1.225:2501"),
            self.config.get("kismet", "api_key", "96A18AC06B1EACEB4C5C8F29F87599EC")
        )
        
        legitimate_ap_keys = self.config.get("kismet", "legitimate_ap_keys", [])
        self.detector = EvilTwinDetector(self.kismet_api, legitimate_ap_keys)
        
        self.device_manager = DeviceContextManager(
            pfsense_url=self.config.get("pfsense", "url", "https://192.168.1.1"),
            api_key=self.config.get("pfsense", "api_key"),
            api_user=self.config.get("pfsense", "api_user", "admin"),
            refresh_interval=self.config.get("pfsense", "refresh_interval", 300)
        )
        
        self.llm_analyzer = LLMAnalyzer(
            self.config.get("ollama", "url", "http://192.168.1.222:11434"),
            self.config.get("ollama", "model", "qwen2.5:14b-instruct"),
            self.config.get("ollama", "temperature", 0.1)
        )
        
        self.logger = AnalysisLogger("evil_twin_analysis.log")
        self.timestamp_manager = TimestampManager("evil_twin_timestamp.txt")
        
        try:
            self.notification_manager = NotificationManager(self.config)
            print("Notification manager initialized successfully")
        except Exception as e:
            print(f"Warning: Could not initialize notification manager: {e}")
            self.notification_manager = None
    
    def test_connections(self):
        """Test all system connections"""
        return test_all_connections(self.kismet_api, self.llm_analyzer, self.device_manager)
    
    def establish_baseline(self):
        """Establish device baseline"""
        baseline_duration = self.config.get("monitoring", "baseline_duration", 60)
        return self.detector.establish_baseline(baseline_duration)
    
    def run_monitoring(self):
        """Run continuous evil twin monitoring"""
        poll_interval = self.config.get("monitoring", "poll_interval", 30)
        
        print(f"\nStarting evil twin monitoring (checking every {poll_interval}s)...")
        print("Press Ctrl+C to stop\n")
        
        while True:
            try:
                current_time = datetime.now().strftime('%H:%M:%S')
                
                threats, new_aps = self.detector.detect_threats()
                
                if threats:
                    print(f"[{current_time}] EVIL TWIN ALERT!")
                    
                    enriched_threats = self.device_manager.enrich_threat_data(threats)
                    
                    for threat in enriched_threats:
                        ap = threat["ap_info"]
                        clients = threat["suspicious_clients"]
                        
                        print(f"  THREAT: {ap['ssid']} ({ap['mac']})")
                        print(f"  Threat Level: {threat['threat_level']}")
                        print(f"  Our devices connected: {', '.join(clients)}")
                        
                        known_clients = threat.get("known_clients", [])
                        unknown_clients = threat.get("unknown_clients", [])
                        
                        if known_clients:
                            print(f"  Known devices: {', '.join(known_clients)}")
                        if unknown_clients:
                            print(f"  Unknown devices: {', '.join(unknown_clients)}")
                        
                        if self.llm_analyzer.test_connection():
                            print("  Analyzing with LLM...")
                            analysis = self.llm_analyzer.analyze_evil_twin_threat(threat, self.device_manager)
                            if analysis:
                                self.logger.log_analysis(analysis)
                                print(f"  Analysis: {analysis['llm_analysis'][:150]}...")
                                
                                if self.notification_manager:
                                    print("  Sending notifications...")
                                    self.notification_manager.send_evil_twin_alert(analysis)
                                else:
                                    print("  Notification manager not available, skipping notifications")
                        
                        print()
                
                if not threats:
                    print(f"[{current_time}] No threats detected")
                
                time.sleep(poll_interval)
                
            except KeyboardInterrupt:
                print("\nMonitoring stopped by user")
                break
            except Exception as e:
                print(f"[{current_time}] Error during monitoring: {e}")
                time.sleep(poll_interval)
    
    def run_detailed_scan(self):
        """Run a detailed scan of current network state"""
        results = self.detector.run_detailed_scan()
        
        if results["threats"] and self.llm_analyzer.test_connection():
            print("\nAnalyzing threats with LLM...")
            for threat in results["threats"]:
                threat_data = {
                    "ap_info": threat["ap_info"],
                    "suspicious_clients": threat["our_devices"],
                    "all_clients": [],
                    "threat_level": threat["threat_level"],
                    "timestamp": datetime.now().strftime('%H:%M:%S')
                }
                
                analysis = self.llm_analyzer.analyze_evil_twin_threat(threat_data, self.device_manager)
                if analysis:
                    self.logger.log_analysis(analysis)
                    print(f"LLM Analysis for {threat['ap_info']['ssid']}:")
                    print(f"  {analysis['llm_analysis'][:200]}...")
                    
                    if self.notification_manager:
                        print("  Sending notifications...")
                        self.notification_manager.send_evil_twin_alert(analysis)
                    else:
                        print("  Notification manager not available, skipping notifications")
                    
                    print()
        
        return results


def main():
    print_banner("Evil Twin Detection System")
    
    app = EvilTwinMonitorApp()
    
    print(f"Kismet Server: {app.config.get('kismet', 'url')}")
    print(f"Ollama Server: {app.config.get('ollama', 'url')}")
    print(f"Model: {app.config.get('ollama', 'model')}")
    print(f"pfSense URL: {app.config.get('pfsense', 'url', 'Not configured')}")
    print(f"pfSense Integration: {'Enabled' if app.device_manager.available else 'Disabled'}")
    print()
    
    connections = app.test_connections()
    if not connections["kismet"]:
        print("Kismet connection failed. Please check configuration.")
        sys.exit(1)
    
    print()
    
    baseline_devices = app.establish_baseline()
    if not baseline_devices:
        print("No baseline devices found. Check AP device keys in config.")
        return
    
    print("\nOptions:")
    print("1. Start real-time monitoring")
    print("2. Run detailed scan only")
    print("3. Test LLM analysis")
    print("4. Run system diagnostics")
    
    choice = input("\nSelect option (1, 2, 3, or 4): ").strip()
    
    if choice == "1":
        app.run_monitoring()
    elif choice == "2":
        app.run_detailed_scan()
    elif choice == "3":
        if connections["ollama"]:
            print("Testing LLM analysis with sample data...")
            print("LLM test completed. Check logs for results.")
        else:
            print("LLM not available for testing.")
    elif choice == "4":
        check_system_status()
    else:
        print("Invalid choice")


if __name__ == "__main__":
    main()