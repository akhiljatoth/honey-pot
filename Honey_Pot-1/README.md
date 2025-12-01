# 🐝 Advanced Honeypot System

A sophisticated web-based honeypot system designed to detect, analyze, and monitor malicious login attempts with advanced security features and real-time analytics.

## ✨ Features

### 🔒 Core Security Features
- **Fake Login Portal**: Deceptive login page that captures attacker credentials
- **Rate Limiting**: Automatic blocking of suspicious IP addresses after multiple failed attempts
- **Attack Pattern Detection**: Intelligent classification of different attack types (SQL injection, brute force, dictionary attacks, etc.)
- **Geolocation Tracking**: Real-time IP geolocation with country and city information
- **Password Analysis**: Strength assessment and common pattern detection

### 📊 Analytics & Monitoring
- **Real-time Dashboard**: Live statistics and attack monitoring
- **Interactive Charts**: Visual representation of attack patterns and trends
- **Threat Intelligence**: Automated analysis of attack sources and methods
- **Export Capabilities**: CSV and JSON export of attack data
- **Search & Filtering**: Advanced log search with pagination

### 🎨 User Interface
- **Modern Design**: Clean, responsive interface with dark mode support
- **Real-time Notifications**: Live alerts for new attacks via WebSocket
- **Mobile Responsive**: Optimized for all device sizes
- **Intuitive Navigation**: Easy-to-use interface for security monitoring

### 🔧 Advanced Features
- **RESTful API**: Programmatic access to attack data and statistics
- **WebSocket Integration**: Real-time updates without page refresh
- **Data Persistence**: JSON-based storage with automatic cleanup
- **Configurable Settings**: Customizable security parameters
- **Attack Classification**: Machine learning-ready attack categorization

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- pip package manager

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/honeypot-system.git
   cd honeypot-system
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application**
   ```bash
   python app.py
   ```

4. **Access the honeypot**
   - Open your browser and navigate to `http://localhost:5000`
   - The fake login page will be displayed

## 📁 Project Structure

```
honeypot-system/
├── app.py                 # Main Flask application
├── requirements.txt       # Python dependencies
├── logs/                  # Log storage directory
│   ├── honeypot.log      # Legacy text logs
│   ├── attacks.json      # Structured attack data
│   └── stats.json        # Statistics cache
├── static/               # Static assets
│   └── style.css         # Enhanced CSS styles
└── templates/            # HTML templates
    ├── index.html        # Fake login page
    ├── dashboard.html    # Real-time dashboard
    ├── analytics.html    # Data visualization
    ├── logs.html         # Attack log viewer
    ├── settings.html     # Configuration panel
    ├── blocked.html      # Rate limit page
    └── denied.html       # Access denied page
```

## 🎯 Usage

### Basic Operation
1. **Deploy the honeypot** on a server or cloud instance
2. **Configure settings** through the web interface (`/settings`)
3. **Monitor attacks** via the dashboard (`/dashboard`)
4. **Analyze patterns** using the analytics page (`/analytics`)
5. **Export data** for further analysis or reporting

### API Endpoints

#### GET `/api/stats`
Returns current system statistics
```json
{
  "total_attacks": 150,
  "today_attacks": 23,
  "unique_ips": 45,
  "top_countries": {"US": 30, "CN": 25},
  "attack_types": {"Brute Force": 40, "SQL Injection": 15}
}
```

#### GET `/api/attacks`
Returns paginated attack logs
- Query parameters: `page`, `per_page`, `search`

#### POST `/api/clear-logs`
Clears all stored attack data

#### GET `/export/csv`
Exports attack data as CSV file

#### GET `/export/json`
Exports attack data as JSON file

### WebSocket Events

#### `new_attack`
Real-time notification of new attacks
```javascript
socket.on('new_attack', function(data) {
    console.log('New attack detected:', data);
});
```

## ⚙️ Configuration

### Environment Variables
- `SECRET_KEY`: Flask application secret key (auto-generated)
- `HOST`: Server host (default: 0.0.0.0)
- `PORT`: Server port (default: 5000)

### Settings Panel
Access `/settings` to configure:
- **Rate Limiting**: Max attempts and block duration
- **Data Retention**: Maximum stored log entries
- **Notifications**: Email alerts (future feature)
- **Appearance**: Dark mode toggle

## 🔍 Attack Analysis

### Detected Attack Patterns
- **Dictionary Attacks**: Common password lists
- **Brute Force**: Sequential password attempts
- **SQL Injection**: Malicious SQL payloads
- **XSS Attempts**: Cross-site scripting attacks
- **Bot Detection**: Automated scanning tools

### Password Analysis
- **Strength Scoring**: Weak/Medium/Strong classification
- **Pattern Detection**: Common passwords and sequences
- **Character Analysis**: Complexity assessment

### Geographic Intelligence
- **IP Geolocation**: Country and city mapping
- **Attack Origin**: Source location analysis
- **Regional Trends**: Geographic attack patterns

## 📈 Analytics Features

### Dashboard Metrics
- Total attacks captured
- Today's attack count
- Unique IP addresses
- Top attacking countries
- Attack type distribution

### Visual Analytics
- **Time Series Charts**: Attack frequency over time
- **Geographic Maps**: Attack source visualization
- **Pattern Analysis**: Attack type breakdowns
- **Trend Analysis**: Historical attack patterns

### Security Insights
- Risk level assessment
- Peak attack hours
- Most common attack vectors
- Geographic spread analysis

## 🛡️ Security Considerations

### Deployment Best Practices
1. **Use HTTPS**: Always deploy with SSL/TLS encryption
2. **Firewall Configuration**: Restrict access to honeypot ports
3. **Monitoring**: Set up external monitoring and alerting
4. **Regular Updates**: Keep dependencies updated
5. **Backup Strategy**: Regular data backups and exports

### Legal Considerations
- Ensure deployment complies with local laws
- Include clear disclaimers about the honeypot nature
- Consider ethical implications of data collection
- Implement proper data retention policies

## 🔧 Development

### Adding New Features
1. **Extend Attack Analysis**: Add new pattern detection in `analyze_attack()`
2. **Create New Templates**: Follow the existing template structure
3. **Add API Endpoints**: Use Flask routing with proper error handling
4. **Update Styling**: Maintain consistency with existing CSS variables

### Testing
```bash
# Run with debug mode
python app.py

# Test API endpoints
curl http://localhost:5000/api/stats

# Simulate attacks for testing
# Use tools like curl or browser automation
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

This honeypot system is designed for educational and research purposes only. Ensure you have proper authorization before deploying in any environment. The developers are not responsible for any misuse or illegal deployment of this software.

## 🆘 Support

- **Issues**: Report bugs via GitHub Issues
- **Discussions**: Join community discussions
- **Documentation**: Check the wiki for detailed guides

---

**Made with ❤️ for cybersecurity education and research**