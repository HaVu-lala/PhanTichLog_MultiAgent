"""
TOOL 2: Threat Analyzer
Hybrid threat detection using heuristic patterns + Deepseek LLM
"""

import json
import os
import requests
from typing import Dict, List, Any
from dotenv import load_dotenv

# Load environment
load_dotenv()

DEEPSEEK_API_KEY = os.getenv('DEEPSEEK_API_KEY')
DEEPSEEK_MODEL = os.getenv('CREWAI_LLM_MODEL', 'deepseek-chat')


def call_deepseek_llm(prompt: str) -> str:
    """Call Deepseek API directly
    
    Args:
        prompt: Analysis prompt for LLM
        
    Returns:
        LLM response text or None
    """
    try:
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {DEEPSEEK_API_KEY}"
        }
        
        payload = {
            "model": DEEPSEEK_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.7,
            "max_tokens": 2000
        }
        
        response = requests.post(
            "https://api.deepseek.com/v1/chat/completions",
            json=payload,
            headers=headers,
            timeout=30
        )
        response.raise_for_status()
        return response.json()['choices'][0]['message']['content']
    except Exception as e:
        print(f"[WARN] Deepseek API error: {e}")
        return None


def _heuristic_detection(logs: List[Dict]) -> List[Dict]:
    """Fallback heuristic threat detection - comprehensive approach
    
    Args:
        logs: List of parsed log entries
        
    Returns:
        List of detected threats
    """
    threats = []
    
    # Patterns for different threat types
    patterns = {
        'SQL_INJECTION': ["' or", "' union", "' drop", "' select", "1=1", "admin' --", "union select", "drop table"],
        'XSS': ['<script', 'javascript:', 'onerror=', 'onclick=', 'onload=', 'onfocus=', 'onstart=', 'ontoggle=', '<img', '<svg', '<input', '<details', '<marquee', '<iframe', 'autofocus>', 'javascript'],
        'PATH_TRAVERSAL': ['../', '%2e%2e', '\\\\', '..\\', '%2f../'],
        'SCANNER': ['nmap', 'masscan', 'sqlmap', 'nikto', 'burp', 'zaproxy', 'acunetix', 'nessus', 'hydra', 'metasploit']
    }
    
    # Count login attempts per IP for brute force detection
    ip_login_attempts = {}
    
    for log in logs:
        uri = log['uri'].lower()
        ip = log['ip']
        user_agent = log.get('user_agent', '').lower()
        status = log.get('status', 0)
        
        # Scanner detection by user agent
        if any(scanner in user_agent for scanner in patterns['SCANNER']):
            threats.append({
                'threat_type': 'SCANNER_ACTIVITY',
                'ip_address': ip,
                'uri': log['uri'],
                'confidence_score': 80,
                'severity': 'MEDIUM'
            })
            continue
        
        # Brute force detection: multiple login attempts
        if '/login' in uri or '/user/login' in uri:
            if ip not in ip_login_attempts:
                ip_login_attempts[ip] = {'count': 0, 'uri': log['uri']}
            ip_login_attempts[ip]['count'] += 1
        
        # Injection pattern detection - check patterns in order
        for threat_type, keywords in patterns.items():
            if threat_type == 'SCANNER':  # Already handled above
                continue
                
            # For SQL_INJECTION, avoid XSS confusion
            if threat_type == 'SQL_INJECTION':
                # Skip if it looks like XSS instead
                if any(xss in uri for xss in ['<script', 'onerror=', 'onclick=', '<img', '<svg']):
                    continue
            
            # Check for threat pattern with improved confidence scoring
            if any(kw.lower() in uri for kw in keywords):
                # Better confidence scoring based on threat type and pattern strength
                matched_keywords = [k for k in keywords if k.lower() in uri]
                match_count = len(matched_keywords)
                
                if threat_type == 'SQL_INJECTION':
                    # SQL patterns with ' or, union, drop, select = high confidence (75-85%)
                    # Multiple matches = even higher (90%+)
                    base_confidence = 75 if match_count > 0 else 50
                    confidence = min(100, base_confidence + match_count * 5)
                elif threat_type == 'XSS':
                    # XSS with script, onerror, etc = high confidence (80-90%)
                    base_confidence = 80 if match_count > 0 else 50
                    confidence = min(100, base_confidence + match_count * 3)
                elif threat_type == 'PATH_TRAVERSAL':
                    # Path traversal with ../ or similar = solid confidence (70-85%)
                    base_confidence = 70 if match_count > 0 else 50
                    confidence = min(100, base_confidence + match_count * 5)
                else:
                    # Default scoring
                    confidence = min(100, 60 + match_count * 10)
                
                threats.append({
                    'threat_type': threat_type,
                    'ip_address': ip,
                    'uri': log['uri'],
                    'confidence_score': confidence,
                    'severity': 'HIGH' if confidence > 70 else 'MEDIUM'
                })
                break  # Don't double-report same request
    
    # Add brute force threats (5+ attempts per IP)
    for ip, data in ip_login_attempts.items():
        if data['count'] >= 5:
            threats.append({
                'threat_type': 'BRUTE_FORCE',
                'ip_address': ip,
                'uri': data['uri'],
                'confidence_score': min(100, 75 + data['count']),  # Higher count = higher confidence
                'severity': 'HIGH' if data['count'] > 10 else 'MEDIUM'
            })
    
    return threats


def analyze_threats(logs: List[Dict]) -> Dict[str, Any]:
    """Analyze logs for security threats using hybrid approach
    
    Args:
        logs: List of parsed log entries
        
    Returns:
        Dict with: status, threats (list), count (int)
    """
    print("[PHASE 2] Analyzing Threats with Deepseek LLM...")
    
    if not logs:
        return {'status': 'success', 'threats': [], 'count': 0}
    
    # First, apply heuristic detection to all logs (more comprehensive)
    heuristic_threats = _heuristic_detection(logs)
    print(f"[PHASE 2] Heuristic detection found {len(heuristic_threats)} threats\n")
    
    # Also try LLM for additional detection using a sample
    logs_sample = logs[:30] if len(logs) > 30 else logs
    analysis_prompt = f"""Analyze these HTTP logs for security threats (SQL Injection, XSS, Path Traversal, Brute Force, Scanner Activity):

{json.dumps(logs_sample, indent=2)}

Return JSON array of threats with: threat_type, ip_address, uri, confidence_score (0-100), severity

Example JSON format:
[
  {{"threat_type": "SQL_INJECTION", "ip_address": "127.0.0.1", "uri": "/api/users?id=1' OR '1'='1", "confidence_score": 85, "severity": "HIGH"}},
  {{"threat_type": "BRUTE_FORCE", "ip_address": "127.0.0.1", "uri": "/rest/user/login", "confidence_score": 75, "severity": "MEDIUM"}}
]

Return ONLY JSON, no other text."""

    llm_result = call_deepseek_llm(analysis_prompt)
    llm_threats = []
    
    if llm_result:
        try:
            # Try parse JSON from LLM response
            start_idx = llm_result.find('[')
            end_idx = llm_result.rfind(']') + 1
            if start_idx != -1:
                llm_threats = json.loads(llm_result[start_idx:end_idx])
                print(f"[PHASE 2] LLM detected {len(llm_threats)} additional threats\n")
        except Exception as e:
            print(f"[PHASE 2] Failed to parse LLM response ({e})\n")
    
    # Combine threats from both methods (avoid exact duplicates but keep different threat types on same request)
    all_threats = heuristic_threats + llm_threats
    
    # Remove exact duplicates ONLY (same IP + URI + threat_type)
    unique_threats = []
    seen = set()
    for threat in all_threats:
        # Keep all different threat types for same IP+URI
        key = (threat['ip_address'], threat['uri'], threat.get('threat_type', 'UNKNOWN'))
        if key not in seen:
            seen.add(key)
            unique_threats.append(threat)
    
    print(f"[PHASE 2] Total unique threats: {len(unique_threats)}\n")
    return {'status': 'success', 'threats': unique_threats, 'count': len(unique_threats)}
