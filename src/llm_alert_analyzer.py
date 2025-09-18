#!/usr/bin/env python3
"""
LLM Alert Analyzer - Main Application
Analyzes Kismet alerts using LLM with pfSense device context
"""

import sys
import time
from datetime import datetime

from kismet_api import KismetAPI
from device_context import DeviceContextManager
from llm_analyzer import LLMAnalyzer
from evil_twin_detector import is_evil_twin_relevant
from notifications import NotificationManager
from utils import ConfigManager, AnalysisLogger, TimestampManager, test_all_connections, print_banner


class LLMAlertAnalyzerApp:
    """Main application class for LLM-based alert analysis"""
    
    def __init__(self, config_file="config.json"):
        self.config = ConfigManager(config_file)
        self.setup_components()
    
    def setup_components(self):
        """Initialize all components"""
        kismet_url = self.config.get("kismet", "url")
        kismet_key = self.config.get("kismet", "api_key")
        
        if not kismet_url or not kismet_key:
            print("Error: Kismet URL or API key not found in config.json")
            sys.exit(1)
        
        self.kismet_api = KismetAPI(kismet_url, kismet_key)
        
        pfsense_url = self.config.get("pfsense", "url")
        pfsense_key = self.config.get("pfsense", "api_key")
        pfsense_user = self.config.get("pfsense", "api_user")
        
        self.device_manager = DeviceContextManager(
            pfsense_url=pfsense_url,
            api_key=pfsense_key,
            api_user=pfsense_user,
            refresh_interval=self.config.get("pfsense", "refresh_interval", 300)
        )
        
        ollama_url = self.config.get("ollama", "url")
        ollama_model = self.config.get("ollama", "model")
        
        if not ollama_url or not ollama_model:
            print("Error: Ollama URL or model not found in config.json")
            sys.exit(1)
        
        self.llm_analyzer = LLMAnalyzer(
            ollama_url,
            ollama_model,
            self.config.get("ollama", "temperature", 0.1)
        )
        
        self.logger = AnalysisLogger("llm_alert_analysis.log")
        self.timestamp_manager = TimestampManager("llm_alert_timestamp.txt")
        
        try:
            self.notification_manager = NotificationManager(self.config)
            print("Notification manager initialized successfully")
        except Exception as e:
            print(f"Warning: Could not initialize notification manager: {e}")
            self.notification_manager = None
    
    def test_connections(self):
        """Test all system connections"""
        return test_all_connections(self.kismet_api, self.llm_analyzer, self.device_manager)
    
    def run_alert_monitoring(self):
        """Run continuous alert monitoring with LLM analysis"""
        poll_interval = self.config.get("monitoring", "poll_interval", 30)
        last_timestamp = self.timestamp_manager.get_last_timestamp()
        
        print(f"Starting from timestamp: {last_timestamp}")
        print(f"Analysis log: {self.logger.log_file}")
        print(f"\nMonitoring for evil twin and deauth indicators... (Ctrl+C to stop)\n")
        
        while True:
            try:
                alerts, server_timestamp = self.kismet_api.get_alerts_since(last_timestamp)
                
                processed = 0
                analyzed = 0
                max_timestamp = last_timestamp
                
                for alert in sorted(alerts, key=lambda x: x.get("kismet.alert.timestamp", 0)):
                    alert_timestamp = alert.get("kismet.alert.timestamp", 0)
                    processed += 1
                    
                    if is_evil_twin_relevant(alert):
                        print(f"Analyzing {alert.get('kismet.alert.header', 'UNKNOWN')} alert with device context...")
                        
                        analysis = self.llm_analyzer.analyze_alert(alert, self.device_manager)
                        if analysis:
                            analyzed += 1
                            
                            self.logger.log_analysis(analysis)
                            
                            print(f"Alert: {analysis['alert_type']}")
                            
                            source_ctx = analysis['device_context']['source']
                            dest_ctx = analysis['device_context']['destination']
                            
                            if source_ctx:
                                print(f"Source: {source_ctx.get('hostname', 'Unknown')} ({analysis['source_mac']})")
                            if dest_ctx:
                                print(f"Destination: {dest_ctx.get('hostname', 'Unknown')} ({analysis['dest_mac']})")
                            
                            print(f"Analysis: {analysis['llm_analysis'][:150]}...")
                            
                            if self.should_notify_for_alert(analysis):
                                print("Sending notifications...")
                                threat_notification = self.convert_alert_to_threat_format(analysis)
                                if self.notification_manager:
                                    self.notification_manager.send_evil_twin_alert(threat_notification)
                                else:
                                    print("Notification manager not available, skipping notifications")
                            
                            print("-" * 50)
                    
                    if alert_timestamp > max_timestamp:
                        max_timestamp = alert_timestamp
                
                if max_timestamp > last_timestamp:
                    last_timestamp = max_timestamp
                    self.timestamp_manager.save_last_timestamp(last_timestamp)
                
                if analyzed > 0:
                    print(f"Processed {processed} alerts, analyzed {analyzed} evil twin indicators")
                elif processed > 0:
                    print(f"Processed {processed} alerts, none were evil twin relevant")
                else:
                    print("No new alerts")
                
                time.sleep(poll_interval)
                
            except KeyboardInterrupt:
                print("\nShutting down LLM alert analyzer...")
                print("Analysis results saved to:", self.logger.log_file)
                break
                
            except Exception as e:
                print(f"Unexpected error: {e}")
                time.sleep(poll_interval)
    
    def should_notify_for_alert(self, analysis):
        """Determine if an alert analysis should trigger notifications"""
        alert_type = analysis.get('alert_type', '')
        
        high_priority_alerts = [
            'APSPOOF', 'CRYPTODROP', 'SSIDCANARY', 'DEAUTHFLOOD', 'DISCONFLOOD', 'ADVCRYPTCHANGE'
        ]
        
        if alert_type in high_priority_alerts:
            return True
        
        source_ctx = analysis.get('device_context', {}).get('source')
        dest_ctx = analysis.get('device_context', {}).get('destination')
        
        if source_ctx or dest_ctx:
            return True
        
        return False
    
    def convert_alert_to_threat_format(self, analysis):
        """Convert alert analysis to threat notification format"""
        affected_devices = []
        device_contexts = {}
        
        source_mac = analysis.get('source_mac', '')
        dest_mac = analysis.get('dest_mac', '')
        transmitter_mac = analysis.get('transmitter_mac', '')
        
        all_macs = [mac for mac in [source_mac, dest_mac, transmitter_mac] if mac]
        
        for mac in all_macs:
            if mac not in affected_devices:
                affected_devices.append(mac)
                
            device_ctx = analysis.get('device_context', {})
            if mac == source_mac and device_ctx.get('source'):
                device_contexts[mac] = device_ctx['source']
            elif mac == dest_mac and device_ctx.get('destination'):
                device_contexts[mac] = device_ctx['destination']
            elif mac == transmitter_mac and device_ctx.get('transmitter'):
                device_contexts[mac] = device_ctx['transmitter']
        
        alert_type = analysis.get('alert_type', 'Unknown')
        if transmitter_mac:
            ap_description = f"{alert_type} from {transmitter_mac}"
        else:
            ap_description = f"{alert_type} Attack"
        
        return {
            "timestamp": analysis.get('timestamp'),
            "threat_type": "wireless_alert",
            "ap_ssid": ap_description,
            "ap_mac": transmitter_mac or source_mac or "Unknown",
            "threat_level": self.determine_threat_level(analysis),
            "affected_devices": affected_devices,
            "device_contexts": {
                mac: {
                    "hostname": ctx.get('hostname', 'Unknown'),
                    "device_type": ctx.get('device_type', 'Unknown'),
                    "has_dhcp": bool(ctx.get('data_sources', {}).get('dhcp_lease'))
                } for mac, ctx in device_contexts.items()
            },
            "llm_analysis": analysis.get('llm_analysis', 'No analysis available'),
            "alert_type": alert_type,
            "research_context": analysis.get('research_context', 'No research available')
        }
    
    def determine_threat_level(self, analysis):
        """Determine threat level based on alert analysis"""
        alert_type = analysis.get('alert_type', '')
        
        # Limit these for now - the full set is here https://www.kismetwireless.net/docs/readme/alerts/alerts/#dhcpclientid
        high_threat_types = ['APSPOOF', 'CRYPTODROP', 'DEAUTHFLOOD', 'DISCONFLOOD']
        if alert_type in high_threat_types:
            return 'HIGH'
        
        medium_threat_types = ['SSIDCANARY', 'CHANCHANGE', 'ADVCRYPTCHANGE']
        if alert_type in medium_threat_types:
            return 'MEDIUM'
        
        device_ctx = analysis.get('device_context', {})
        if device_ctx.get('source') or device_ctx.get('destination'):
            return 'MEDIUM'
        
        return 'LOW'


def main():
    print_banner(
        "LLM Alert Analyzer",
        "Enhanced Kismet alert analysis with pfSense device context"
    )
    
    app = LLMAlertAnalyzerApp()
    
    print(f"Kismet Server: {app.config.get('kismet', 'url')}")
    print(f"Ollama Server: {app.config.get('ollama', 'url')}")
    print(f"Model: {app.config.get('ollama', 'model')}")
    print(f"Focus: Evil Twin & Deauth Attack Detection with Device Baseline")
    print(f"pfSense URL: {app.config.get('pfsense', 'url')}")
    print(f"pfSense Integration: {'Enabled' if app.device_manager.available else 'Disabled'}")
    print()
    
    connections = app.test_connections()
    if not connections["kismet"]:
        print("Kismet connection failed. Please check configuration.")
        sys.exit(1)
    
    if not connections["ollama"]:
        print("Ollama connection failed. Please check configuration.")
        sys.exit(1)
    
    print()
    
    app.run_alert_monitoring()


if __name__ == "__main__":
    main()