# WirelessGuard

A modular Python-based system for detecting and analyzing wireless network security threats, specifically focusing on evil twin attacks and deauthentication floods. The system integrates Kismet wireless monitoring, pfSense network context, and LLM-powered threat analysis to provide real-time security monitoring with user-friendly notifications.

## Academic Context

This project was developed as a research project for **ZEIT8023 - Network Security** at **UNSW ADFA (University of New South Wales, Australian Defence Force Academy)**. The system demonstrates practical application of wireless security monitoring, threat detection algorithms, and automated analysis techniques in a real-world network environment. It was a lot of fun to create and test but it was still an assessment that needed to follow a set of instructions with a time and word limit. The Future Work section below outlines things I would love to implement on my own time,

## Features

- **Real-time Wireless Monitoring**: Integrates with Kismet for comprehensive wireless threat detection
- **Device Context Analysis**: Uses pfSense API to correlate threats with known network devices
- **LLM-Powered Analysis**: Leverages Ollama/Qwen for intelligent threat assessment and user-friendly explanations
- **Multi-Channel Notifications**: Discord webhooks and HTML report generation
- **Evil Twin Detection**: Specialized detection for trusted devices connecting to evil twin access points

## Example output

![Discord Alert Example](https://raw.githubusercontent.com/Alluviansec/wirelessguard/refs/heads/main/example_reports/discord_alert_example.png?token=GHSAT0AAAAAADKIKYAPR5AYX2NW3AYNOTN42GLYAQA)

![HTML Report Example](https://raw.githubusercontent.com/Alluviansec/wirelessguard/refs/heads/main/example_reports/html_report_example.png?token=GHSAT0AAAAAADKIKYAPLBB3TLLB3VEIEXQU2GLYAQA)

### Limitations and Shortfalls

1. **MAC Randomization**: Modern mobile devices using MAC randomization were not recognized when connecting to rogue access points, creating detection blind spots for some of the most vulnerable devices.

2. **IoT Device Behavior**: Legitimate IoT devices creating temporary setup networks (like Google Nest .ynm networks) triggered false positives, requiring extensive device behavior research to distinguish from actual threats.

## Future Work

### Immediate Improvements

1. **Alert Correlation Engine**: Implement batching of related events into cohesive attack narratives, addressing the reliability issues encountered in initial correlation attempts. This would help distinguish between isolated events and coordinated attack campaigns.

2. **Bidirectional Monitoring**: Add detection for untrusted devices connecting to legitimate access points, strengthening overall security posture by monitoring both directions of potential compromise.

3. **Enhanced Device Profiling**: Improve handling of MAC randomization through behavioral analysis, device fingerprinting, and additional network characteristics beyond MAC addresses.

4. **Attack Pattern Machine Learning**: Implement supervised learning approaches to identify complex, multi-stage attack patterns that exceed simple rule-based detection capabilities.

### Research Directions

1. **Comparative LLM Analysis**: Systematic evaluation of multiple language models (including smaller, more efficient models) to optimize the balance between accuracy, hardware requirements, and operational reliability.

2. **Programmatic Response Library**: Develop deterministic, hard-coded response templates organized by threat type and device category to eliminate LLM hallucination risks while maintaining user-friendly output.

3. **Threat Intelligence Integration**: Incorporate real-time threat intelligence feeds to enhance context and improve detection of emerging attack patterns.

## System Architecture

![System Architecture](https://raw.githubusercontent.com/Alluviansec/wirelessguard/refs/heads/main/example_reports/architecture_diagram.png?token=GHSAT0AAAAAADKIKYAO744WRVHBVNIB3UAS2GLYDYQ)

The system follows a layered architecture:

- **Data Sources**: Kismet provides wireless monitoring data while pfSense supplies network context
- **Processing Layer**: Modular components handle API interfaces, evil twin detection, and device correlation
- **Intelligence Layer**: LLM analyzer processes threats with enhanced context from the research engine
- **Output Layer**: Multi-channel notifications via Discord and detailed HTML reports

## Requirements

### Hardware/Network Requirements
- Kismet server running on network (wireless monitoring)
- pfSense firewall with API access (device context)
- Ollama server with Qwen model (threat analysis)

### Software Requirements
- Python 3.8+
- See `requirements.txt` for Python dependencies

## Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd wirelessguard
   ```

2. **Create and activate virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure the system**
   ```bash
   cp config.example.json config.json
   # Edit config.json with your API keys and endpoints
   ```

## Configuration

Create a `config.json` file with the following structure:

```json
{
  "kismet": {
    "url": "http://your_kismet_host:2501",
    "api_key": "your_kismet_api_key",
    "legitimate_ap_keys": [
      "your_legitimate_ap_key_1",
      "your_legitimate_ap_key_2"
    ]
  },
  "ollama": {
    "url": "http://your_ollama_host:11434",
    "model": "qwen2.5:14b-instruct",
    "temperature": 0.1
  },
  "pfsense": {
    "url": "https://your_pfsense_host",
    "api_key": "your_pfsense_api_key",
    "api_user": "admin",
    "refresh_interval": 300
  },
  "monitoring": {
    "poll_interval": 30,
    "baseline_duration": 60
  },
  "notifications": {
    "discord_webhook": "your_discord_webhook_url",
    "html_reports": true
  }
}
```

### Configuration Parameters

- **kismet**: Wireless monitoring configuration
  - `url`: Kismet server endpoint
  - `api_key`: Kismet API authentication key
  - `legitimate_ap_keys`: List of known legitimate access point device keys

- **ollama**: LLM analysis configuration
  - `url`: Ollama server endpoint
  - `model`: LLM model to use for analysis
  - `temperature`: Model temperature for response generation

- **pfsense**: Network context configuration
  - `url`: pfSense firewall web interface URL
  - `api_key`: pfSense API key
  - `api_user`: pfSense API username
  - `refresh_interval`: Device information refresh interval (seconds)

- **monitoring**: Detection parameters
  - `poll_interval`: Alert checking frequency (seconds)
  - `baseline_duration`: Device baseline establishment time (seconds)

- **notifications**: Alert delivery configuration
  - `discord_webhook`: Discord webhook URL for alerts
  - `html_reports`: Enable HTML report generation

## Usage

### Real-time Alert Analysis
Monitor Kismet alerts with LLM analysis and device context:
```bash
python llm_alert_analyzer.py
```

### Evil Twin Monitoring
Dedicated evil twin detection and monitoring:
```bash
python evil_twin_monitor.py
```

The system will:
1. Test connections to all configured services
2. Establish a baseline of legitimate network devices
3. Continuously monitor for threats
4. Analyze threats using LLM with device context
5. Send notifications via configured channels

## Output

### Discord Notifications
Real-time alerts with:
- Threat level assessment
- Affected device identification
- Immediate action recommendations
- Technical analysis summary

### HTML Reports
Detailed threat reports including:
- Incident timeline
- Device intelligence research
- LLM analysis and recommendations
- Affected device details

### Log Files
- `llm_alert_analysis.log`: Analysis results and system events
- `evil_twin_analysis.log`: Evil twin detection logs

## Example Reports

See the `reports/` directory for sample HTML threat reports demonstrating the system's output format and analysis capabilities.

## Research Context

This system incorporates:
- **OUI Research**: MAC address manufacturer identification
- **Device Behavior Analysis**: Legitimate vs. suspicious device patterns
- **Network Baseline Correlation**: Device legitimacy assessment

## Security Considerations

- Store API keys securely and never commit them to version control
- Use HTTPS for all API communications where possible
- Regularly rotate API keys and credentials
- Monitor system logs for unauthorized access attempts
- Consider network segmentation for monitoring infrastructure

## Troubleshooting

### Connection Issues
1. Verify all service endpoints are accessible
2. Check API keys and authentication credentials
3. Ensure firewall rules allow communication
4. Test individual service connections using the built-in diagnostics

### Common Issues
- **Kismet Connection Failed**: Verify Kismet server is running and API key is correct
- **pfSense API Errors**: Ensure API is enabled and user has proper permissions
- **LLM Analysis Timeout**: Check Ollama server status and model availability
- **No Device Baseline**: Verify legitimate AP keys are correctly configured

## Development

### Code Structure
The system follows a modular architecture with clear separation of concerns:
- API interfaces are isolated in dedicated modules
- Configuration management is centralized
- Threat detection logic is modular and extensible
- Notification systems support multiple channels

### Testing
Use the built-in connection testing and diagnostics:
```bash
python -c "from utils import check_system_status; check_system_status()"
```

## License

This project was developed for academic research purposes as part of ZEIT8023 - Network Security at UNSW ADFA. Please ensure compliance with local laws and regulations when monitoring wireless networks.

## Author

Developed by Luke Brown as a research project for ZEIT8023 - Network Security, UNSW ADFA.

## Contributing

This is an academic research project. For questions or issues related to the academic context, please contact the course coordinators at UNSW ADFA.