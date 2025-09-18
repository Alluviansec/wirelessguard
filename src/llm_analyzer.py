#!/usr/bin/env python3
"""
LLM Analysis Module
Handles communication with Ollama/Qwen for threat analysis
"""

import requests
import time
import traceback
from datetime import datetime


class LLMAnalyzer:
    """Interface for LLM-based threat analysis"""
    
    def __init__(self, ollama_url, model_name, temperature=0.1):
        self.ollama_url = ollama_url.rstrip('/')
        self.model_name = model_name
        self.temperature = temperature
    
    def test_connection(self):
        """Test Ollama connectivity"""
        try:
            test_prompt = "Test connection. Respond with 'OK'."
            response = self.send_prompt(test_prompt)
            return "OK" in response or "ok" in response.lower()
        except Exception as e:
            print(f"Ollama connection error: {e}")
            return False
    
    def send_prompt(self, prompt):
        """Send prompt to Ollama for analysis"""
        try:
            payload = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": self.temperature,
                    "top_p": 0.9
                }
            }
            
            response = requests.post(f"{self.ollama_url}/api/generate", 
                                   json=payload, 
                                   timeout=300)
            response.raise_for_status()
            
            result = response.json()
            return result.get("response", "No response from LLM")
            
        except requests.exceptions.RequestException as e:
            error_msg = f"Error connecting to Ollama: {e}"
            print(error_msg)
            return error_msg
    
    def analyze_alert(self, alert, device_manager):
        """Analyze individual alert using LLM with device context"""
        try:
            alert_type = alert.get("kismet.alert.header", "UNKNOWN")
            alert_class = alert.get("kismet.alert.class", "OTHER")
            alert_text = alert.get("kismet.alert.text", "")
            source_mac = alert.get("kismet.alert.source_mac", "")
            dest_mac = alert.get("kismet.alert.dest_mac", "")
            transmitter_mac = alert.get("kismet.alert.transmitter_mac", "")
            channel = alert.get("kismet.alert.channel", "")
            
            device_analysis = device_manager.analyze_device_involvement(
                source_mac, dest_mac, transmitter_mac
            )
            
            network_baseline = device_manager.get_network_baseline_summary()
            
            research_context = self.research_devices_and_alert(
                alert_type, source_mac, dest_mac, transmitter_mac, alert_text
            )
            
            device_roles = self.analyze_device_roles(
                source_mac, dest_mac, transmitter_mac, device_manager
            )
            
            prompt = self._create_alert_analysis_prompt(
                alert_type, alert_class, alert_text, source_mac, dest_mac, 
                transmitter_mac, channel, device_analysis["device_context_text"], 
                network_baseline, research_context, device_roles
            )
            
            llm_response = self.send_prompt(prompt)
            
            return {
                "timestamp": datetime.now().isoformat(),
                "alert_type": alert_type,
                "threat_type": alert_type,
                "alert_text": alert_text,
                "llm_analysis": llm_response,
                "source_mac": source_mac,
                "dest_mac": dest_mac,
                "transmitter_mac": transmitter_mac,
                "device_context": device_analysis,
                "device_roles": device_roles,
                "research_context": research_context,
                "network_baseline_timestamp": device_manager.last_refresh
            }
            
        except Exception as e:
            print(f"Error analyzing alert: {e}")
            return None
    
    def analyze_device_roles(self, source_mac, dest_mac, transmitter_mac, device_manager):
        """Analyze device roles and relationships for better context"""
        try:
            roles = {
                "gateway_involved": False,
                "mobile_devices": [],
                "target_device": None,
                "gateway_device": None,
                "device_ips": {}
            }
            
            all_macs = [mac for mac in [source_mac, dest_mac, transmitter_mac] if mac and mac != "Unknown"]
            
            for mac in all_macs:
                context = device_manager.get_device_context(mac)
                if context:
                    hostname = context.get("hostname", "Unknown")
                    device_type = context.get("device_type", "Unknown")
                    
                    dhcp_lease = context.get("data_sources", {}).get("dhcp_lease", {})
                    ip_address = dhcp_lease.get("ip", "Unknown")
                    if ip_address != "Unknown":
                        roles["device_ips"][mac] = ip_address
                    
                    # Check for gateway/router devices
                    if (device_type in ["ROUTER", "GATEWAY"] or 
                        "gateway" in hostname.lower() or 
                        any(term in hostname.lower() for term in ["router", "xr500", "nighthawk", "linksys", "netgear"])):
                        roles["gateway_involved"] = True
                        roles["gateway_device"] = {
                            "mac": mac,
                            "hostname": hostname,
                            "ip": ip_address
                        }
                    
                    # Identify mobile devices (likely targets)
                    if device_type in ["MOBILE_ANDROID", "MOBILE_IOS", "LAPTOP", "TABLET"]:
                        roles["mobile_devices"].append({
                            "mac": mac,
                            "hostname": hostname,
                            "device_type": device_type,
                            "ip": ip_address
                        })
                        
                        # Primary target identification
                        if mac in [dest_mac, source_mac] and mac != transmitter_mac:
                            roles["target_device"] = {
                                "mac": mac,
                                "hostname": hostname,
                                "device_type": device_type,
                                "ip": ip_address
                            }
            
            return roles
            
        except Exception as e:
            print(f"Error analyzing device roles: {e}")
            return {}
    
    def analyze_evil_twin_threat(self, threat_data, device_manager):
        """Analyze evil twin threat with enhanced context"""
        try:
            ap_info = threat_data["ap_info"]
            suspicious_clients = threat_data["suspicious_clients"]
            threat_level = threat_data["threat_level"]
            
            client_contexts = {}
            device_roles = {"mobile_devices": [], "target_device": None, "device_ips": {}}
            
            for client_mac in suspicious_clients:
                context = device_manager.get_device_context(client_mac)
                if context:
                    hostname = context.get("hostname", "Unknown")
                    device_type = context.get("device_type", "Unknown")
                    dhcp_lease = context.get("data_sources", {}).get("dhcp_lease", {})
                    ip_address = dhcp_lease.get("ip", "Unknown")
                    
                    client_contexts[client_mac] = {
                        "hostname": hostname,
                        "device_type": device_type,
                        "has_dhcp": bool(dhcp_lease),
                        "ip_address": ip_address
                    }
                    
                    if device_type in ["MOBILE_ANDROID", "MOBILE_IOS", "LAPTOP", "TABLET"]:
                        device_roles["mobile_devices"].append({
                            "mac": client_mac,
                            "hostname": hostname,
                            "device_type": device_type,
                            "ip": ip_address
                        })
                        
                        if not device_roles["target_device"]:
                            device_roles["target_device"] = {
                                "mac": client_mac,
                                "hostname": hostname,
                                "device_type": device_type,
                                "ip": ip_address
                            }
                    
                    if ip_address != "Unknown":
                        device_roles["device_ips"][client_mac] = ip_address
                else:
                    client_contexts[client_mac] = {
                        "hostname": "Unknown",
                        "device_type": "Unknown", 
                        "has_dhcp": False,
                        "ip_address": "Unknown"
                    }
            
            research_context = self.research_devices_and_alert(
                "EVIL_TWIN", ap_info.get("mac", ""), "", "", f"Evil twin AP: {ap_info.get('ssid', 'Unknown')}"
            )
            
            prompt = self._create_evil_twin_analysis_prompt(
                ap_info, suspicious_clients, threat_level, client_contexts,
                device_manager.get_network_baseline_summary(), research_context, device_roles
            )
            
            llm_response = self.send_prompt(prompt)
            
            return {
                "timestamp": datetime.now().isoformat(),
                "threat_type": "evil_twin",
                "ap_ssid": ap_info["ssid"],
                "ap_mac": ap_info["mac"],
                "threat_level": threat_level,
                "affected_devices": suspicious_clients,
                "device_contexts": client_contexts,
                "device_roles": device_roles,
                "research_context": research_context,
                "llm_analysis": llm_response
            }
            
        except Exception as e:
            print(f"Error analyzing evil twin threat: {e}")
            return None
    
    def research_devices_and_alert(self, alert_type, source_mac, dest_mac, transmitter_mac, alert_text):
        """Research devices and alert type to provide additional context"""
        try:
            research_results = []
            
            print(f"Researching alert: {alert_type} with MACs: {source_mac}, {dest_mac}, {transmitter_mac}")
            
            mac_research = self.research_mac_oui(source_mac, dest_mac, transmitter_mac)
            if mac_research:
                research_results.extend(mac_research)
                print(f"MAC research found: {len(mac_research)} results")
            
            ssid_research = self.research_ssid_patterns(alert_text)
            if ssid_research:
                research_results.extend(ssid_research)
                print(f"SSID research found: {len(ssid_research)} results")
            
            behavior_research = self.research_device_behavior(alert_type, alert_text)
            if behavior_research:
                research_results.extend(behavior_research)
                print(f"Behavior research found: {len(behavior_research)} results")
            
            alert_research = self.research_alert_type_patterns(alert_type, alert_text)
            if alert_research:
                research_results.extend(alert_research)
                print(f"Alert pattern research found: {len(alert_research)} results")
            
            final_context = "\n".join(research_results) if research_results else "No additional research context available."
            print(f"Research context generated: {len(final_context)} characters, {len(research_results)} total findings")
            
            return final_context
            
        except Exception as e:
            print(f"Error during device research: {e}")
            traceback.print_exc()
            return f"Research context unavailable due to error: {str(e)}"
    
    def research_mac_oui(self, *mac_addresses):
        """Research MAC address OUI patterns using online lookup with local fallback"""
        try:
            results = []
            
            valid_macs = [mac for mac in mac_addresses if mac and mac != "Unknown" and ":" in mac]
            
            for mac in valid_macs:
                oui = mac.replace(":", "").replace("-", "")[:6].upper()
                
                
                manufacturer_info = self._get_oui_online(mac)
                
                
                if not manufacturer_info:
                    manufacturer_info = self._get_oui_manufacturer(oui)
                
                if manufacturer_info:
                    results.append(f"MAC {mac} ({oui}): {manufacturer_info}")
                    
                    
                    behavior_context = self._get_manufacturer_behavior(oui, mac)
                    if behavior_context:
                        results.append(behavior_context)
                else:
                    results.append(f"MAC {mac} ({oui}): Unknown manufacturer")
            
            return results
            
        except Exception as e:
            print(f"OUI research error: {e}")
            return [f"OUI research failed: {e}"]

    def _get_oui_online(self, mac_address):
        """Query macvendors.com for OUI information"""
        try:
            
            oui = mac_address.replace(":", "").replace("-", "")[:6]
            
            
            url = f"https://api.macvendors.com/{oui}"
            response = requests.get(url, timeout=5)
            time.sleep(0.1)
            
            if response.status_code == 200:
                vendor = response.text.strip()
                
                if vendor and vendor != "Not found":
                    return self._clean_vendor_name(vendor)
            elif response.status_code == 404:
                return None  # Not found, will fall back to local lookup
            else:
                print(f"MAC vendor lookup returned status {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            print(f"MAC vendor lookup timeout for {mac_address}")
            return None
        except requests.exceptions.RequestException as e:
            print(f"MAC vendor lookup error for {mac_address}: {e}")
            return None
        except Exception as e:
            print(f"Unexpected error in MAC vendor lookup: {e}")
            return None

    def _clean_vendor_name(self, vendor_name):
        """Clean up vendor names from the API"""
        
        cleanups = [
            " Inc.", " Corporation", " Corp.", " Ltd.", " Limited", 
            " Co.", " Company", " Technologies", " Technology"
        ]
        
        cleaned = vendor_name
        for suffix in cleanups:
            if cleaned.endswith(suffix):
                cleaned = cleaned[:-len(suffix)]
        
        
        networking_vendors = {
            "Alfa Network": "Alfa Network (USB WiFi adapters)",
            "Realtek": "Realtek (Network interface controllers)",
            "Intel": "Intel (Wireless network adapters)",
            "Broadcom": "Broadcom (Network chipsets)",
            "Qualcomm": "Qualcomm (Wireless chipsets)",
            "Ralink": "Ralink (USB WiFi adapters)",
            "MediaTek": "MediaTek (Network chipsets)"
        }
        
        for vendor, description in networking_vendors.items():
            if vendor.lower() in cleaned.lower():
                return description
        
        return cleaned
    
    def _get_oui_manufacturer(self, oui):
        """Get manufacturer information for OUI"""
        oui_map = {
            # Apple devices
            "3CAD49": "Apple Inc. (iPhone, iPad, Mac)",
            "DC3C5E": "Apple Inc. (Various devices)",
            "F0B429": "Apple Inc. (Various devices)",
            "009E7A": "Apple Inc. (AirPort devices)",
            
            # Google/Nest devices
            "18B430": "Google/Nest Inc. (Nest devices, Google Home)",
            "30FD38": "Google Inc. (Pixel, Chromecast)",
            "54FA3B": "Google Inc. (Nest devices)",
            "5C337B": "Google Inc. (Pixel devices)",
            
            # Raspberry Pi
            "B827EB": "Raspberry Pi Foundation",
            "DC3C5E": "Raspberry Pi Foundation",
            
            # Amazon devices
            "F0F61C": "Amazon Technologies Inc. (Echo, Fire TV)",
            "F0D2F1": "Amazon Technologies Inc. (Various devices)",
            
            # Samsung
            "E8039A": "Samsung Electronics (Galaxy devices)",
            "34BE00": "Samsung Electronics (Various devices)",
            
            # TP-Link/Netgear routers
            "14CC20": "TP-Link Technologies (Routers, Access Points)",
            "C80E14": "TP-Link Technologies (Various devices)",
            "78D294": "Netgear Inc. (XR500, Gaming routers)",
            "C03F0E": "Netgear Inc. (Routers, Access Points)",
            "A040A0": "Netgear Inc. (Various devices)",
            
            # Ring/Amazon
            "B0C090": "Amazon/Ring (Security devices)",
            
            # Philips Hue
            "00178E": "Philips Electronics (Hue devices)",
            
            # Sonos
            "000E58": "Sonos Inc. (Smart speakers)",
            "B8E937": "Sonos Inc. (Various models)"
        }
        
        return oui_map.get(oui, None)
    
    def _get_manufacturer_behavior(self, oui, mac):
        """Get expected behavior context for manufacturer"""
        behaviors = {
            "18B430": f"Google/Nest device {mac}: May create temporary setup networks (.ynm, nest-setup-*) during configuration",
            "54FA3B": f"Nest device {mac}: Commonly creates configuration APs for initial setup and updates",
            "5C337B": f"Google Pixel {mac}: Mobile device that may disconnect frequently for power saving",
            "3CAD49": f"Apple device {mac}: May create temporary hotspots or AirDrop networks",
            "DC3C5E": f"Apple device {mac}: Can create Personal Hotspot or peer-to-peer networks",
            "78D294": f"Netgear router {mac}: This is likely your main router/gateway device",
            "B827EB": f"Raspberry Pi {mac}: May create setup networks or act as AP for IoT projects",
            "F0F61C": f"Amazon device {mac}: May create setup networks during initial configuration",
            "B0C090": f"Ring device {mac}: Creates temporary setup networks during installation",
            "00C0CA": f"Alfa Network adapter {mac}: USB WiFi adapter commonly used for penetration testing and monitoring.",
            "00255E": f"Alfa Network adapter {mac}: USB WiFi adapter commonly used for penetration testing and monitoring.",
        }
        
        return behaviors.get(oui, None)
    
    def research_ssid_patterns(self, alert_text):
        """Research SSID patterns mentioned in alerts"""
        try:
            results = []
            
            if not alert_text:
                return results
                
            alert_lower = alert_text.lower()
            
            ssid_patterns = {
                ".ynm": "Google Nest configuration network - legitimate setup behavior",
                "nest-setup": "Google Nest setup network - normal during device configuration", 
                "setup": "Generic setup network - common for IoT device configuration",
                "config": "Configuration network - typical for initial device setup",
                "chromecast": "Google Chromecast setup network - legitimate behavior",
                "echo-": "Amazon Echo setup network - normal during setup",
                "ring-": "Ring device setup network - legitimate during installation",
                "hue-": "Philips Hue bridge setup network - normal behavior",
                "_nomap": "Network with location opt-out - privacy-conscious configuration",
                "guest": "Guest network - may be legitimate or suspicious depending on context",
                "linksys": "Default Linksys router name - check if authorized",
                "netgear": "Default Netgear router name - verify if legitimate",
                "dlink": "Default D-Link router name - confirm authorization",
                "tplink": "Default TP-Link router name - verify legitimacy"
            }
            
            for pattern, description in ssid_patterns.items():
                if pattern in alert_lower:
                    results.append(f"SSID pattern '{pattern}': {description}")
            
            if "hidden" in alert_lower or "cloaked" in alert_lower:
                results.append("Hidden SSID detected: May be legitimate privacy measure or suspicious behavior")
            
            return results
            
        except Exception as e:
            print(f"SSID research error: {e}")
            return [f"SSID research failed: {e}"]
    
    def research_device_behavior(self, alert_type, alert_text):
        """Research known legitimate behaviors that might trigger alerts"""
        try:
            results = []
            
            behavior_map = {
                "APSPOOF": [
                    "AP spoofing alerts can be triggered by legitimate IoT devices creating temporary networks for setup",
                    "Smart home devices commonly create configuration APs during initial setup or updates",
                    "Legitimate causes: Device setup, firmware updates, mesh network formation"
                ],
                "DEAUTHFLOOD": [
                    "Deauth floods targeting mobile devices may indicate evil twin attack preparation",
                    "Attackers deauth mobile devices to force reconnection to fake networks",
                    "If router/gateway is involved, attacker may be targeting specific devices for credential theft",
                    "Change WiFi password immediately to prevent offline cracking after deauth"
                ],
                "CHANCHANGE": [
                    "Channel changes are legitimate for dynamic frequency selection and interference avoidance",
                    "Modern APs automatically change channels to avoid interference",
                    "Legitimate causes: Radar detection (DFS), interference mitigation, load balancing"
                ],
                "SSIDCANARY": [
                    "SSID canary alerts detect unauthorized network names",
                    "May be triggered by legitimate devices with similar names",
                    "Check if SSID matches known IoT device patterns"
                ],
                "NEWDEVICE": [
                    "New device alerts are informational - not necessarily malicious",
                    "Common when guests connect or new IoT devices are added",
                    "Legitimate causes: New device purchases, guest connections, device replacements"
                ]
            }
            
            if alert_type in behavior_map:
                results.extend(behavior_map[alert_type])
            
            if alert_text:
                alert_lower = alert_text.lower()
                
                if any(keyword in alert_lower for keyword in ["nest", "google", "home"]):
                    results.append("Google/Nest devices: Commonly create temporary configuration networks during setup/updates")
                
                if any(keyword in alert_lower for keyword in ["echo", "alexa", "amazon"]):
                    results.append("Amazon devices: May create setup networks during configuration or updates")
                
                if "setup" in alert_lower:
                    results.append("Setup networks: Usually legitimate temporary networks for device configuration")
                
                if "firmware" in alert_lower or "update" in alert_lower:
                    results.append("Firmware-related activity: Legitimate behavior during device updates")
            
            return results
            
        except Exception as e:
            print(f"Behavior research error: {e}")
            return [f"Behavior research failed: {e}"]
    
    def research_alert_type_patterns(self, alert_type, alert_text):
        """Research specific patterns for different alert types"""
        try:
            results = []
            
            if alert_type == "APSPOOF":
                results.extend([
                    "AP Spoofing Analysis:",
                    "- Could indicate evil twin attack preparation",
                    "- May be legitimate IoT device setup behavior",
                    "- Check if SSID matches known device patterns",
                    "- Verify if MAC OUI matches legitimate manufacturer"
                ])
                
            elif alert_type == "DEAUTHFLOOD":
                results.extend([
                    "Deauth Flood Analysis:",
                    "- HIGH PRIORITY: Likely evil twin attack preparation",
                    "- Attacker is forcing devices to disconnect for credential capture",
                    "- Mobile devices are primary targets for fake network connection",
                    "- Change WiFi password immediately to prevent offline cracking"
                ])
                
            elif alert_type == "CHANCHANGE":
                results.extend([
                    "Channel Change Analysis:",
                    "- Usually legitimate for interference avoidance",
                    "- Could indicate rogue AP trying to match legitimate channel",
                    "- Check if change correlates with other suspicious activity"
                ])
                
            elif alert_type in ["SSIDCANARY", "SSIDSPOOF"]:
                results.extend([
                    "SSID Spoofing Analysis:",
                    "- Direct indicator of potential evil twin attack",
                    "- Check if spoofed SSID matches your legitimate network",
                    "- Verify MAC address differs from legitimate AP",
                    "- High priority for immediate investigation"
                ])
                
            return results
            
        except Exception as e:
            print(f"Alert pattern research error: {e}")
            return [f"Alert pattern research failed: {e}"]
    
    def _create_alert_analysis_prompt(self, alert_type, alert_class, alert_text, 
                                    source_mac, dest_mac, transmitter_mac, channel,
                                    device_context_text, network_baseline, research_context, device_roles):
        """Create prompt for immediate home user action with device targeting analysis"""
        
        target_info = ""
        if device_roles.get("target_device"):
            target = device_roles["target_device"]
            target_info = f"TARGET DEVICE: {target['hostname']} ({target['device_type']}) - IP: {target['ip']}"
        
        gateway_info = ""
        if device_roles.get("gateway_device"):
            gateway = device_roles["gateway_device"]
            gateway_info = f"GATEWAY: {gateway['hostname']} - IP: {gateway['ip']}"
        
        return f"""You are helping someone respond to a WiFi security alert. Give them simple actions they can do RIGHT NOW.

NETWORK DEVICES:
{network_baseline}

ALERT: {alert_text}

DEVICE ANALYSIS:
{target_info}
{gateway_info}
{device_context_text}

RESEARCH:
{research_context}

CRITICAL: If this is a DEAUTHFLOOD and involves a mobile device + gateway, this is likely an evil twin attack preparation where the attacker is forcing the mobile device to disconnect so it will connect to their fake network.

RESPONSE FORMAT:
STATUS: [NORMAL/SUSPICIOUS]
WHAT HAPPENED: [One sentence - mention specific device names if targeted]
DO THIS NOW: [Specific actions: which device to turn off WiFi, unplug what, change password]
URGENCY: [Can wait/Do soon/Do immediately]

If deauth involves mobile device + gateway: Status=SUSPICIOUS, mention device name, recommend immediate WiFi password change.
"""

    def _create_evil_twin_analysis_prompt(self, ap_info, suspicious_clients, threat_level, 
                                        client_contexts, network_baseline, research_context, device_roles):
        """Create prompt for immediate evil twin response with device targeting"""
        
        target_device_info = ""
        if device_roles.get("target_device"):
            target = device_roles["target_device"]
            target_device_info = f"PRIMARY TARGET: {target['hostname']} ({target['device_type']}) - IP: {target['ip']}"
        
        return f"""EMERGENCY: Fake WiFi network!

YOUR DEVICES: {network_baseline}

FAKE NETWORK: {ap_info['ssid']}
COMPROMISED: {len(suspicious_clients)} devices
{target_device_info}
{self._format_client_contexts(suspicious_clients, client_contexts)}

RESEARCH: {research_context}

EMERGENCY RESPONSE:
WHAT HAPPENED: [Simple explanation - mention primary target device name like "Pixel8"]
DISCONNECT NOW: [Which specific devices by name to turn WiFi off]  
UNPLUG THIS: [Which devices to physically disconnect]
CHANGE PASSWORD: [Immediate WiFi password change needed]

Mention target device by name (e.g. "Pixel8"). Include IP addresses.
"""

    def _format_client_contexts(self, suspicious_clients, client_contexts):
        """Format client context information for LLM prompt"""
        context_text = ""
        for client_mac in suspicious_clients:
            context = client_contexts.get(client_mac, {})
            hostname = context.get("hostname", "Unknown")
            device_type = context.get("device_type", "Unknown")
            ip_address = context.get("ip_address", "Unknown")
            has_dhcp = context.get("has_dhcp", False)
            
            ip_display = f" - IP: {ip_address}" if ip_address != "Unknown" else ""
            context_text += f"- {hostname} ({device_type}){ip_display} - Known: {'Yes' if has_dhcp else 'No'}\n"
        
        return context_text