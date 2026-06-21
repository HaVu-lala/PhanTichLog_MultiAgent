"""
TOOL 1: Log Parser
Parse Apache logs and extract security-relevant requests
"""

import re
from typing import Dict, List, Any


def parse_logs(log_file: str) -> Dict[str, Any]:
    """Parse Apache logs and extract security-relevant requests
    
    Args:
        log_file: Path to Apache access log file
        
    Returns:
        Dict with: status, logs (list), count (int)
    """
    print("[PHASE 1] Parsing Apache Logs...")
    
    parsed_logs = []
    # Updated pattern to handle URIs with spaces (e.g., SQL payloads)
    pattern = r'(\S+) \S+ \S+ \[(.*?)\] "(\S+) (.+?) HTTP/\S+" (\d+) \S+ "([^"]*)" "([^"]*)"'
    
    try:
        with open(log_file, 'r') as f:
            for line in f:
                match = re.match(pattern, line)
                if match:
                    ip, timestamp, method, uri, status, referer, user_agent = match.groups()
                    
                    # Skip static files
                    if any(uri.endswith(ext) for ext in ['.png', '.jpg', '.css', '.js', '.gif', '.ico']):
                        continue
                    
                    # Keep API, Login, Search, Admin, Plus /users endpoint for SQL injection
                    if any(kw in uri.lower() for kw in ['/api', '/login', '/search', '/admin', '/users']):
                        parsed_logs.append({
                            'ip': ip,
                            'timestamp': timestamp,
                            'method': method,
                            'uri': uri,
                            'status': int(status),
                            'user_agent': user_agent
                        })
    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {log_file}")
        return {'status': 'error', 'logs': []}
    
    print(f"[PHASE 1] Parsed {len(parsed_logs)} relevant requests\n")
    return {'status': 'success', 'logs': parsed_logs, 'count': len(parsed_logs)}
