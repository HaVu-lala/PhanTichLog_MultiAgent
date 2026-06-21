"""
TELEGRAM BOT INTEGRATION FOR INCIDENT RESPONSE SYSTEM

Sends real-time security alerts to Telegram
- High-risk threats (confidence > 80%)
- Incident classification
- Attack metadata (IP, target, severity)
- Management commands
"""

import asyncio
import json
from typing import Optional, Dict
from pathlib import Path
from datetime import datetime
from html import escape

try:
    from telegram import Bot
    from telegram.error import TelegramError
    HAS_TELEGRAM = True
except ImportError:
    HAS_TELEGRAM = False


class TelegramAlertBot:
    """Telegram bot for sending security alerts"""
    
    def __init__(self, token: str, chat_id: str):
        """
        Initialize Telegram bot
        
        Args:
            token: Telegram bot token (from BotFather)
            chat_id: Chat ID to send alerts to (your user ID or group ID)
        """
        if not HAS_TELEGRAM:
            print("⚠️  Warning: python-telegram-bot not installed")
            print("   Install with: pip install python-telegram-bot")
            self.enabled = False
            return
        
        self.token = token
        self.chat_id = chat_id
        self.bot = Bot(token=token)
        self.enabled = True
        self.alert_history = []
        
    async def send_alert(self, alert: Dict) -> bool:
        """
        Send alert to Telegram
        
        Args:
            alert: Alert dict from MitigationAlertAgent
            
        Returns:
            True if sent successfully, False otherwise
        """
        if not self.enabled:
            print("❌ Telegram bot not configured")
            return False
        
        try:
            # Format message
            message = self._format_alert_message(alert)
            
            # Send message
            await self.bot.send_message(
                chat_id=self.chat_id,
                text=message,
                parse_mode='HTML'
            )
            
            # Track in history
            self.alert_history.append({
                'timestamp': datetime.now().isoformat(),
                'alert_id': alert.get('id'),
                'sent': True
            })
            
            print(f"✅ Alert {alert['id']} sent to Telegram")
            return True
            
        except TelegramError as e:
            print(f"❌ Telegram error: {e}")
            self.alert_history.append({
                'timestamp': datetime.now().isoformat(),
                'alert_id': alert.get('id'),
                'sent': False,
                'error': str(e)
            })
            return False
    
    def _format_alert_message(self, alert: Dict) -> str:
        """Format alert for Telegram message with enhanced design"""
        emoji_map = {
            'SQL_INJECTION': '💉',
            'XSS': '🔗',
            'PATH_TRAVERSAL': '📁',
            'COMMAND_INJECTION': '⚙️',
            'SCANNER_ACTIVITY': '🔍',
            'BRUTE_FORCE': '🔐',
            'SUMMARY_REPORT': '📊',
            'UNKNOWN': '🚨'
        }
        
        emoji = emoji_map.get(alert['type'], '🚨')
        severity_emoji = '🔴' if alert['severity'] == 'CRITICAL' else '🟠' if alert['severity'] == 'HIGH' else '🟡'
        
        # Escape HTML entities in target endpoint to prevent parse_mode='HTML' errors
        target_safe = escape(alert['target']) if alert['target'] else 'N/A'
        
        # Special format for summary reports
        if alert['type'] == 'SUMMARY_REPORT':
            message = f"""
{emoji} INCIDENT SUMMARY REPORT {severity_emoji}

📋 Total Threats: {alert['target']}
🎯 Threat Categories: {alert['action']}

Report Time: {alert['timestamp'][:19]}

Check detailed report.html for full analysis
"""
        else:
            message = f"""
{emoji} SECURITY THREAT ALERT {severity_emoji}

THREAT TYPE:
{alert['type']}

CONFIDENCE: {alert['confidence']}%
SEVERITY: {alert['severity']}

---

ATTACKER IP:
{alert['attacker_ip']}

TARGET ENDPOINT:
{target_safe}

ALERT ID:
{alert['id']}

---

Action: {alert['action']}
Timestamp: {alert['timestamp'][:19]}

Status: Logged and monitored
"""
        return message
    
    async def send_batch_summary(self, alerts: list) -> bool:
        """Send summary of multiple alerts"""
        if not self.enabled:
            return False
        
        try:
            high_risk = len([a for a in alerts if a['severity'] == 'CRITICAL'])
            medium_risk = len([a for a in alerts if a['severity'] == 'HIGH'])
            
            message = f"""
<b>📊 INCIDENT RESPONSE BATCH SUMMARY</b>

<b>Total Alerts:</b> {len(alerts)}
<b>🔴 Critical:</b> {high_risk}
<b>🟠 High:</b> {medium_risk}

<b>Time:</b> {datetime.now().isoformat()}
"""
            
            await self.bot.send_message(
                chat_id=self.chat_id,
                text=message,
                parse_mode='HTML'
            )
            
            return True
        except TelegramError as e:
            print(f"❌ Failed to send summary: {e}")
            return False
    
    def save_alert_history(self, filepath: str = "data/alerts_telegram_history.json"):
        """Save alert sending history"""
        Path(filepath).parent.mkdir(parents=True, exist_ok=True)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(self.alert_history, f, indent=2, default=str)
        
        print(f"✓ Alert history saved: {filepath}")


# ==================== HELPER FUNCTIONS ====================

def load_telegram_credentials(env_file: str = ".env") -> dict:
    """Load Telegram credentials from .env file"""
    credentials = {}
    
    try:
        if Path(env_file).exists():
            with open(env_file, 'r') as f:
                for line in f:
                    if '=' in line and not line.startswith('#'):
                        key, value = line.strip().split('=', 1)
                        if 'TELEGRAM' in key:
                            credentials[key] = value.strip('"')
    except Exception as e:
        print(f"⚠️  Error reading {env_file}: {e}")
    
    return credentials


def create_telegram_alert_message(alert: Dict) -> str:
    """Create formatted Telegram message from alert"""
    bot = TelegramAlertBot("dummy_token", "0")  # Just for formatting
    return bot._format_alert_message(alert)


# ==================== EXAMPLE USAGE ====================

async def example_send_alert():
    """Example: Send a sample alert"""
    # Load credentials
    creds = load_telegram_credentials()
    
    if not creds.get('TELEGRAM_BOT_TOKEN') or not creds.get('TELEGRAM_CHAT_ID'):
        print("❌ Telegram credentials not found in .env")
        print("   Create .env with:")
        print("   TELEGRAM_BOT_TOKEN=your_bot_token")
        print("   TELEGRAM_CHAT_ID=your_chat_id")
        return
    
    # Initialize bot
    bot = TelegramAlertBot(
        token=creds['TELEGRAM_BOT_TOKEN'],
        chat_id=creds['TELEGRAM_CHAT_ID']
    )
    
    # Sample alert
    sample_alert = {
        'id': 'INC00001',
        'timestamp': datetime.now().isoformat(),
        'type': 'SQL_INJECTION',
        'confidence': 95,
        'severity': 'CRITICAL',
        'attacker_ip': '192.168.1.100',
        'target': '/api/users?id=1\' OR \'1\'=\'1',
        'action': 'BLOCK'
    }
    
    # Send alert
    await bot.send_alert(sample_alert)
    
    # Save history
    bot.save_alert_history()


if __name__ == "__main__":
    # Test the bot
    import sys
    
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        print("🧪 Testing Telegram bot...")
        asyncio.run(example_send_alert())
    else:
        print("Usage: python telegram_bot.py test")
