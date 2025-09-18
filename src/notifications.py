#!/usr/bin/env python3
"""
Notification System Module
Handles Discord webhooks and HTML report generation for threat alerts
"""

import os
import requests
import traceback
from datetime import datetime


class NotificationManager:
    """Manages Discord notifications and HTML report generation for threat alerts"""
    
    def __init__(self, config):
        self.config = config
        self.discord_webhook = config.get("notifications", "discord_webhook")
        self.html_reports = config.get("notifications", "html_reports", True)
        
    def send_evil_twin_alert(self, threat_analysis):
        """Send threat alert through Discord and generate HTML report"""
        try:
            ap_ssid = threat_analysis.get("ap_ssid", "Unknown")
            ap_mac = threat_analysis.get("ap_mac", "Unknown")
            threat_level = threat_analysis.get("threat_level", "UNKNOWN")
            affected_devices = threat_analysis.get("affected_devices", [])
            device_contexts = threat_analysis.get("device_contexts", {})
            device_roles = threat_analysis.get("device_roles", {})
            llm_analysis = threat_analysis.get("llm_analysis", "No analysis available")
            alert_type = threat_analysis.get("threat_type", "UNKNOWN")
            research_context = threat_analysis.get("research_context", "No research available")
            
            print(f"Notifications: Processing {alert_type} alert")
            print(f"Notifications: Research context length: {len(research_context)} characters")
            
            compromised_devices = []
            attacking_devices = []
            
            for mac in affected_devices:
                context = device_contexts.get(mac, {})
                hostname = context.get("hostname", "Unknown")
                ip_address = context.get("ip_address", "Unknown")
                has_dhcp = context.get("has_dhcp", False)
                
                ip_display = f" ({ip_address})" if ip_address != "Unknown" else ""
                device_display = f"{hostname}{ip_display}" if hostname != "Unknown" else mac
                
                # Known devices (have DHCP or hostname) vs unknown/rogue devices
                if has_dhcp or (hostname != "Unknown" and hostname != mac):
                    compromised_devices.append(device_display)
                else:
                    attacking_devices.append(device_display)
            
            if self.discord_webhook:
                self.send_discord_alert(
                    ap_ssid, ap_mac, threat_level, compromised_devices, 
                    attacking_devices, llm_analysis, device_roles, alert_type
                )
            
            if self.html_reports:
                threat_analysis_with_research = threat_analysis.copy()
                threat_analysis_with_research["research_context"] = research_context
                self.generate_html_report(threat_analysis_with_research, compromised_devices, attacking_devices)
                
        except Exception as e:
            print(f"Error sending notifications: {e}")
            traceback.print_exc()
    
    def send_general_alert(self, alert_analysis):
        """Send general alert through Discord and generate HTML report"""
        try:
            alert_type = alert_analysis.get("alert_type", "UNKNOWN")
            threat_level = "MEDIUM"
            
            compromised_devices = []
            attacking_devices = ["Unknown Device"]
            
            if self.discord_webhook:
                self.send_discord_alert(
                    "Network Alert", 
                    alert_analysis.get("source_mac", "Unknown"),
                    threat_level, 
                    compromised_devices,
                    attacking_devices,
                    alert_analysis.get("llm_analysis", "No analysis available"),
                    alert_analysis.get("device_roles", {}),
                    alert_type
                )
            
            if self.html_reports:
                simplified_analysis = {
                    "ap_ssid": "Network Alert",
                    "ap_mac": alert_analysis.get("source_mac", "Unknown"),
                    "threat_level": threat_level,
                    "affected_devices": [],
                    "device_contexts": {},
                    "device_roles": alert_analysis.get("device_roles", {}),
                    "llm_analysis": alert_analysis.get("llm_analysis", "No analysis available"),
                    "research_context": alert_analysis.get("research_context", "No research available")
                }
                self.generate_html_report(simplified_analysis, compromised_devices, attacking_devices)
                
        except Exception as e:
            print(f"Error sending general alert: {e}")
            traceback.print_exc()
    
    def send_discord_alert(self, ap_ssid, ap_mac, threat_level, compromised_devices, 
                          attacking_devices, llm_analysis, device_roles, alert_type):
        """Send immediate action alert to Discord webhook"""
        try:
            print(f"Discord: Sending {alert_type} alert for {ap_ssid} (Level: {threat_level})")
            
            color_map = {
                "HIGH": 0xFF0000,    # Red
                "MEDIUM": 0xFF8C00,  # Dark Orange
                "LOW": 0xFFD700     # Gold
            }
            
            parsed_actions = self.parse_llm_actions(llm_analysis)
            target_device_text = self.get_target_device_text(device_roles, compromised_devices)
            attack_description = self.get_attack_description(alert_type, ap_ssid)
            
            fields = []
            
            if target_device_text and target_device_text != "Unknown device":
                fields.append({
                    "name": "PRIMARY TARGET",
                    "value": target_device_text,
                    "inline": False
                })
            
            if compromised_devices:
                fields.append({
                    "name": "COMPROMISED DEVICES",
                    "value": self.format_device_list(compromised_devices),
                    "inline": False
                })
            
            if attacking_devices:
                fields.append({
                    "name": "ATTACKING DEVICES",
                    "value": self.format_device_list(attacking_devices),
                    "inline": False
                })
            
            fields.extend([
                {
                    "name": "DO THIS RIGHT NOW",
                    "value": parsed_actions.get("immediate_actions", "Contact IT support immediately"),
                    "inline": False
                },
                {
                    "name": "WHAT HAPPENED",
                    "value": parsed_actions.get("explanation", "Security threat detected"),
                    "inline": False
                }
            ])
            
            embed = {
                "title": f"{threat_level} THREAT: {attack_description}",
                "description": f"Wireless security event detected: {ap_ssid}",
                "color": color_map.get(threat_level, 0xFF8C00),
                "fields": fields,
                "footer": {
                    "text": f"Attack Source: {ap_mac} • Generated at {datetime.now().strftime('%H:%M:%S')}"
                }
            }
            
            payload = {
                "content": "@here **SECURITY ALERT** - Immediate action required!",
                "embeds": [embed]
            }
            
            response = requests.post(self.discord_webhook, json=payload, timeout=10)
            response.raise_for_status()
            print("Discord notification sent successfully")
            
        except Exception as e:
            print(f"Discord notification failed: {e}")
            traceback.print_exc()
    
    def get_attack_description(self, alert_type, ap_ssid):
        """Get attack description based on alert type"""
        try:
            if alert_type == "DEAUTHFLOOD":
                return "Deauth Flood Detection"
            elif alert_type == "EVIL_TWIN":
                return "Evil Twin Detection"
            elif alert_type in ["APSPOOF", "SSIDSPOOF"]:
                return "AP Spoofing Detection"
            else:
                return f"{alert_type} Detection"
        except Exception:
            return "Wireless Security Alert"
    
    def get_target_device_text(self, device_roles, compromised_devices):
        """Get primary target device text"""
        try:
            if device_roles and device_roles.get("target_device"):
                target = device_roles["target_device"]
                hostname = target.get("hostname", "Unknown")
                device_type = target.get("device_type", "Unknown")
                ip = target.get("ip", "Unknown")
                ip_display = f" ({ip})" if ip != "Unknown" else ""
                return f"{hostname} ({device_type}){ip_display}"
            elif compromised_devices:
                return compromised_devices[0]
            else:
                return "Unknown device"
        except Exception:
            return "Unknown device"
    
    def parse_llm_actions(self, llm_analysis):
        """Parse LLM analysis to extract actions and explanations"""
        try:
            actions = {
                "immediate_actions": "Contact IT support immediately",
                "explanation": "Security threat detected"
            }
            
            if not llm_analysis:
                return actions
                
            analysis_lower = llm_analysis.lower()
            
            # Extract immediate actions section
            action_markers = ["disconnect now:", "do this now:", "do this right now:"]
            for marker in action_markers:
                if marker in analysis_lower:
                    start = analysis_lower.find(marker)
                    if start != -1:
                        section_end = len(llm_analysis)
                        for end_marker in ["urgency:", "what happened:", "status:", "change password:"]:
                            marker_pos = analysis_lower.find(end_marker, start)
                            if marker_pos != -1 and marker_pos < section_end:
                                section_end = marker_pos
                        
                        action_text = llm_analysis[start + len(marker):section_end].strip()
                        if action_text:
                            actions["immediate_actions"] = action_text
                            break
            
            # Extract explanation section
            if "what happened:" in analysis_lower:
                start = analysis_lower.find("what happened:")
                if start != -1:
                    section_end = len(llm_analysis)
                    for end_marker in ["disconnect now:", "unplug this:", "do this now:", "urgency:", "status:"]:
                        marker_pos = analysis_lower.find(end_marker, start)
                        if marker_pos != -1 and marker_pos < section_end:
                            section_end = marker_pos
                    
                    explanation = llm_analysis[start + len("what happened:"):section_end].strip()
                    if explanation:
                        actions["explanation"] = explanation
            
            # Fallback if structured parsing failed
            if (actions["immediate_actions"] == "Contact IT support immediately" and 
                actions["explanation"] == "Security threat detected"):
                actions["explanation"] = llm_analysis[:300] + "..." if len(llm_analysis) > 300 else llm_analysis
                actions["immediate_actions"] = "See analysis for specific actions"
            
            return actions
            
        except Exception as e:
            print(f"Error parsing LLM actions: {e}")
            return {
                "immediate_actions": "Contact IT support immediately",
                "explanation": llm_analysis[:300] + "..." if len(llm_analysis) > 300 else llm_analysis
            }
    
    def format_device_list(self, device_names):
        """Format device list for Discord display"""
        if not device_names:
            return "No devices identified"
        
        if len(device_names) <= 3:
            return "\n".join([f"• {device}" for device in device_names])
        else:
            formatted = "\n".join([f"• {device}" for device in device_names[:3]])
            formatted += f"\n• *+{len(device_names) - 3} more devices*"
            return formatted
    
    def generate_html_report(self, threat_analysis, compromised_devices=None, attacking_devices=None):
        """Generate HTML report for the threat"""
        try:
            timestamp = datetime.now()
            report_filename = f"threat_report_{timestamp.strftime('%Y%m%d_%H%M%S')}.html"
            
            print(f"HTML: Generating report {report_filename}")
            
            ap_ssid = threat_analysis.get("ap_ssid", "Unknown")
            ap_mac = threat_analysis.get("ap_mac", "Unknown")
            threat_level = threat_analysis.get("threat_level", "UNKNOWN")
            device_roles = threat_analysis.get("device_roles", {})
            research_context = threat_analysis.get("research_context", "No research available")
            llm_analysis = threat_analysis.get("llm_analysis", "No analysis available")
            
            compromised_table = ""
            if compromised_devices:
                compromised_table = f"""
                <h2>Compromised Devices</h2>
                <table>
                    <thead>
                        <tr>
                            <th>Device Name</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        {"".join([f"<tr><td>{device}</td><td>Known Device</td></tr>" for device in compromised_devices])}
                    </tbody>
                </table>
                """
            
            attacking_table = ""
            if attacking_devices:
                attacking_table = f"""
                <h2>Attacking/Rogue Devices</h2>
                <table>
                    <thead>
                        <tr>
                            <th>Device/MAC</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        {"".join([f"<tr><td>{device}</td><td>Unknown/Rogue</td></tr>" for device in attacking_devices])}
                    </tbody>
                </table>
                """
            
            target_device_summary = ""
            if device_roles and device_roles.get("target_device"):
                target = device_roles["target_device"]
                target_device_summary = f"""
                <div style="background-color: #fff3cd; border: 1px solid #ffeaa7; padding: 15px; margin: 20px 0; border-radius: 5px;">
                    <h3 style="color: #856404; margin-top: 0;">Primary Target Device</h3>
                    <p><strong>Device:</strong> {target.get('hostname', 'Unknown')} ({target.get('device_type', 'Unknown')})</p>
                    <p><strong>MAC:</strong> {target.get('mac', 'Unknown')}</p>
                    <p><strong>IP Address:</strong> {target.get('ip', 'Unknown')}</p>
                </div>
                """
            
            threat_color = {
                "HIGH": "#ff4444",
                "MEDIUM": "#ff8800", 
                "LOW": "#ffcc00"
            }.get(threat_level, "#ff8800")
            
            html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Security Alert Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background-color: #f5f5f5; }}
        .container {{ background-color: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background-color: {threat_color}; color: white; padding: 20px; margin: -30px -30px 20px -30px; border-radius: 8px 8px 0 0; }}
        .threat-level {{ background-color: {threat_color}; color: white; padding: 5px 15px; border-radius: 20px; display: inline-block; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
        .analysis-box {{ background-color: #f8f9fa; border-left: 4px solid #007bff; padding: 20px; margin: 20px 0; }}
        .research-box {{ background-color: #f1f3f4; border-left: 4px solid #34a853; padding: 20px; margin: 20px 0; }}
        .footer {{ margin-top: 30px; padding-top: 20px; border-top: 1px solid #ddd; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Security Alert Report</h1>
            <p>ZEIT8023 Research | Luke Brown</p>
        </div>
        
        <h2>Incident Summary</h2>
        <p><strong>Detection Time:</strong> {timestamp.strftime("%Y-%m-%d %H:%M:%S")}</p>
        <p><strong>Attack Source:</strong> {ap_ssid}</p>
        <p><strong>AP MAC Address:</strong> {ap_mac}</p>
        <p><strong>Threat Level:</strong> <span class="threat-level">{threat_level}</span></p>
        
        {target_device_summary}
        
        {compromised_table}
        
        {attacking_table}
        
        <h2>Device Intelligence Research</h2>
        <div class="research-box">
            <pre style="white-space: pre-wrap; font-family: Arial, sans-serif; margin: 0;">{research_context}</pre>
        </div>
        
        <h2>AI Security Analysis</h2>
        <div class="analysis-box">
            <pre style="white-space: pre-wrap; font-family: Arial, sans-serif; margin: 0;">{llm_analysis}</pre>
        </div>
        
        <div class="footer">
            <p>This report was automatically generated by an LLM. ZEIT8023 Research | Luke Brown </p>
            <p>Report generated at: {timestamp.isoformat()}</p>
        </div>
    </div>
</body>
</html>
            """
            
            reports_dir = "reports"
            if not os.path.exists(reports_dir):
                os.makedirs(reports_dir)
            
            report_path = os.path.join(reports_dir, report_filename)
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            print(f"HTML report generated: {report_path}")
            
        except Exception as e:
            print(f"HTML report generation failed: {e}")
            traceback.print_exc()