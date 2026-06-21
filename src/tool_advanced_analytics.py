"""
ADVANCED LOG ANALYTICS - SESSION, ENDPOINT, RATE ANALYSIS

Provides deeper insights from parsed logs:
1. Session tracking & repeat offenders
2. Endpoint popularity & attack analysis
3. Rate limiting & DoS detection
4. Response code analysis
5. Multi-vector attack correlation
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
import json


class AdvancedAnalytics:
    """Advanced analytics for security logs"""
    
    def __init__(self, logs: List[Dict]):
        """
        Initialize analytics with parsed logs
        
        Args:
            logs: List of parsed log dictionaries
        """
        self.logs = logs
        self.analysis_results = {}
    
    # ==================== 1. SESSION TRACKING ====================
    
    def analyze_sessions(self) -> Dict:
        """
        Track sessions by IP and identify repeat offenders
        
        Returns:
            Dictionary with session analysis
        """
        sessions = defaultdict(lambda: {
            'requests': [],
            'endpoints': set(),
            'attack_types': set(),
            'status_codes': defaultdict(int),
            'total_attacks': 0
        })
        
        for log in self.logs:
            ip = log.get('ip', 'UNKNOWN')  # Changed from 'ip_address' to 'ip'
            sessions[ip]['requests'].append({
                'timestamp': log.get('timestamp'),
                'method': log.get('method'),
                'uri': log.get('uri'),
                'status': log.get('status'),  # Changed from 'status_code' to 'status'
            })
            sessions[ip]['endpoints'].add(log.get('uri', 'UNKNOWN'))
            sessions[ip]['status_codes'][log.get('status')] += 1
            
            # Track threat info if exists
            if log.get('threat_detected'):
                sessions[ip]['attack_types'].add(log.get('threat_type', 'UNKNOWN'))
                sessions[ip]['total_attacks'] += 1
        
        # Identify repeat offenders (threshold: >5 requests)
        repeat_offenders = []
        for ip, data in sessions.items():
            if len(data['requests']) > 5:
                repeat_offenders.append({
                    'ip': ip,
                    'request_count': len(data['requests']),
                    'endpoint_count': len(data['endpoints']),
                    'attack_types': list(data['attack_types']),
                    'attack_count': data['total_attacks'],
                    'severity': 'CRITICAL' if data['total_attacks'] > 10 else 'HIGH' if data['total_attacks'] > 0 else 'MEDIUM'
                })
        
        # Sort by attack count
        repeat_offenders.sort(key=lambda x: x['attack_count'], reverse=True)
        
        self.analysis_results['sessions'] = {
            'total_unique_ips': len(sessions),
            'repeat_offenders': repeat_offenders[:10],  # Top 10
            'repeat_offender_count': len(repeat_offenders)
        }
        
        return self.analysis_results['sessions']
    
    # ==================== 2. ENDPOINT ANALYSIS ====================
    
    def analyze_endpoints(self) -> Dict:
        """
        Analyze endpoint popularity and attack patterns
        
        Returns:
            Dictionary with endpoint analysis
        """
        endpoints = defaultdict(lambda: {
            'total': 0,
            'success': 0,
            'failed': 0,
            'errors_500': 0,
            'attacks': 0,
            'threat_types': defaultdict(int),
            'ips': set(),
            'methods': set()
        })
        
        for log in self.logs:
            endpoint = log.get('uri', 'UNKNOWN')
            status = log.get('status', 0)  # Changed from 'status_code' to 'status'
            
            endpoints[endpoint]['total'] += 1
            endpoints[endpoint]['methods'].add(log.get('method', 'UNKNOWN'))
            endpoints[endpoint]['ips'].add(log.get('ip', 'UNKNOWN'))  # Changed from 'ip_address' to 'ip'
            
            if status == 200:
                endpoints[endpoint]['success'] += 1
            elif status >= 400:
                endpoints[endpoint]['failed'] += 1
                if status == 500:
                    endpoints[endpoint]['errors_500'] += 1
            
            if log.get('threat_detected'):
                endpoints[endpoint]['attacks'] += 1
                threat_type = log.get('threat_type', 'UNKNOWN')
                endpoints[endpoint]['threat_types'][threat_type] += 1
        
        # Rank by attack rate
        endpoint_stats = []
        for endpoint, data in endpoints.items():
            attack_rate = (data['attacks'] / data['total'] * 100) if data['total'] > 0 else 0
            endpoint_stats.append({
                'endpoint': endpoint,
                'total_requests': data['total'],
                'success': data['success'],
                'failed': data['failed'],
                'errors_500': data['errors_500'],
                'attacks': data['attacks'],
                'attack_rate': round(attack_rate, 2),
                'threat_types': dict(data['threat_types']),
                'unique_ips': len(data['ips']),
                'methods': list(data['methods']),
                'severity': 'CRITICAL' if attack_rate > 50 else 'HIGH' if attack_rate > 20 else 'MEDIUM' if attack_rate > 0 else 'LOW'
            })
        
        # Sort by attack rate
        endpoint_stats.sort(key=lambda x: x['attack_rate'], reverse=True)
        
        self.analysis_results['endpoints'] = {
            'total_endpoints': len(endpoints),
            'most_attacked': endpoint_stats[:10],  # Top 10
            'high_error_rate': [e for e in endpoint_stats if e['errors_500'] > 0]
        }
        
        return self.analysis_results['endpoints']
    
    # ==================== 3. RATE LIMITING ANALYSIS ====================
    
    def analyze_rates(self) -> Dict:
        """
        Detect rate anomalies and possible DoS/Bot activity
        
        Returns:
            Dictionary with rate analysis
        """
        ip_timestamps = defaultdict(list)
        
        for log in self.logs:
            ip = log.get('ip', 'UNKNOWN')  # Changed from 'ip_address' to 'ip'
            try:
                # Parse timestamp - handling format: "31/Mar/2026:06:26:04"
                ts_str = log.get('timestamp', '')
                if ts_str:
                    ts = datetime.strptime(ts_str.split('+')[0], '%d/%b/%Y:%H:%M:%S')
                    ip_timestamps[ip].append(ts)
            except:
                pass
        
        # Analyze rates
        rate_analysis = []
        for ip, timestamps in ip_timestamps.items():
            if len(timestamps) < 2:
                continue
            
            timestamps.sort()
            
            # Count requests per second
            counts_per_sec = defaultdict(int)
            for ts in timestamps:
                sec = ts.replace(microsecond=0)
                counts_per_sec[sec] += 1
            
            max_rate = max(counts_per_sec.values()) if counts_per_sec else 0
            
            if max_rate > 5:  # Threshold: 5+ req/s
                severity = 'CRITICAL' if max_rate > 50 else 'HIGH' if max_rate > 20 else 'MEDIUM'
                rate_analysis.append({
                    'ip': ip,
                    'max_requests_per_second': max_rate,
                    'total_requests': len(timestamps),
                    'severity': severity,
                    'threat_type': 'POSSIBLE_DOS' if max_rate > 50 else 'BOT_ACTIVITY' if max_rate > 20 else 'UNUSUAL_RATE'
                })
        
        # Sort by rate
        rate_analysis.sort(key=lambda x: x['max_requests_per_second'], reverse=True)
        
        self.analysis_results['rates'] = {
            'anomalous_ips': rate_analysis,
            'anomalous_count': len(rate_analysis)
        }
        
        return self.analysis_results['rates']
    
    # ==================== 4. RESPONSE CODE ANALYSIS ====================
    
    def analyze_response_codes(self) -> Dict:
        """
        Analyze response code patterns for security insights
        
        Returns:
            Dictionary with response code analysis
        """
        status_analysis = defaultdict(lambda: {
            'count': 0,
            'ips': set(),
            'endpoints': set(),
            'threat_count': 0
        })
        
        for log in self.logs:
            status = log.get('status', 0)  # Changed from 'status_code' to 'status'
            status_analysis[status]['count'] += 1
            status_analysis[status]['ips'].add(log.get('ip', 'UNKNOWN'))  # Changed from 'ip_address' to 'ip'
            status_analysis[status]['endpoints'].add(log.get('uri', 'UNKNOWN'))
            
            if log.get('threat_detected'):
                status_analysis[status]['threat_count'] += 1
        
        insights = []
        
        # 404 pattern analysis (scanning)
        if 404 in status_analysis:
            data = status_analysis[404]
            if data['count'] > 10 and len(data['ips']) > 1:
                insights.append({
                    'status_code': 404,
                    'count': data['count'],
                    'unique_ips': len(data['ips']),
                    'unique_endpoints': len(data['endpoints']),
                    'severity': 'HIGH',
                    'insight': f"🔍 SCANNING ACTIVITY - {data['count']} 404s from {len(data['ips'])} IPs",
                    'endpoints': list(data['endpoints'])[:5]
                })
        
        # 500 pattern analysis (injection/errors)
        if 500 in status_analysis:
            data = status_analysis[500]
            if data['count'] > 5:
                severity = 'CRITICAL' if data['threat_count'] > 5 else 'HIGH'
                insights.append({
                    'status_code': 500,
                    'count': data['count'],
                    'unique_ips': len(data['ips']),
                    'unique_endpoints': len(data['endpoints']),
                    'threat_count': data['threat_count'],
                    'severity': severity,
                    'insight': f"💉 POSSIBLE INJECTION ATTACKS - {data['count']} 500s, {data['threat_count']} detected threats",
                    'endpoints': list(data['endpoints'])[:5]
                })
        
        # 401/403 pattern (auth bypass attempts)
        auth_fails = status_analysis.get(401, {}).get('count', 0) + status_analysis.get(403, {}).get('count', 0)
        if auth_fails > 50:
            insights.append({
                'status_code': '401/403',
                'count': auth_fails,
                'unique_ips': len(status_analysis.get(401, {}).get('ips', set()) | status_analysis.get(403, {}).get('ips', set())),
                'severity': 'HIGH',
                'insight': f"🔐 AUTH BYPASS ATTEMPTS - {auth_fails} unauthorized accesses"
            })
        
        self.analysis_results['response_codes'] = {
            'status_summaries': dict(status_analysis),
            'insights': insights
        }
        
        return self.analysis_results['response_codes']
    
    # ==================== 5. MULTI-VECTOR ATTACK CORRELATION ====================
    
    def analyze_attack_correlation(self) -> Dict:
        """
        Identify IPs launching multiple attack types (sophisticated threats)
        
        Returns:
            Dictionary with attack correlation analysis
        """
        attacker_profiles = defaultdict(lambda: {
            'attacks': defaultdict(int),
            'endpoints': set(),
            'total_attacks': 0,
            'threat_level': 'LOW'
        })
        
        for log in self.logs:
            if log.get('threat_detected'):
                ip = log.get('ip', 'UNKNOWN')  # Changed from 'ip_address' to 'ip'
                threat_type = log.get('threat_type', 'UNKNOWN')
                
                attacker_profiles[ip]['attacks'][threat_type] += 1
                attacker_profiles[ip]['endpoints'].add(log.get('uri', 'UNKNOWN'))
                attacker_profiles[ip]['total_attacks'] += 1
        
        # Identify multi-vector attackers
        multi_vector_attackers = []
        for ip, profile in attacker_profiles.items():
            attack_types = len(profile['attacks'])
            total_attacks = profile['total_attacks']
            
            # Sophisticated attacker: 3+ attack types or 20+ total attacks
            if attack_types > 2 or total_attacks > 20:
                severity = 'CRITICAL' if attack_types > 3 else 'HIGH'
                multi_vector_attackers.append({
                    'ip': ip,
                    'attack_types': dict(profile['attacks']),
                    'attack_type_count': attack_types,
                    'total_attacks': total_attacks,
                    'target_endpoints': len(profile['endpoints']),
                    'severity': severity,
                    'profile': 'SOPHISTICATED_ATTACKER' if attack_types > 2 else 'PERSISTENT_ATTACKER'
                })
        
        # Sort by sophistication
        multi_vector_attackers.sort(
            key=lambda x: (x['attack_type_count'], x['total_attacks']), 
            reverse=True
        )
        
        self.analysis_results['attack_correlation'] = {
            'multi_vector_attackers': multi_vector_attackers,
            'attacker_count': len(multi_vector_attackers)
        }
        
        return self.analysis_results['attack_correlation']
    
    # ==================== MAIN ANALYSIS ====================
    
    def run_all_analysis(self) -> Dict:
        """
        Run all analytics and return comprehensive report
        
        Returns:
            Complete analysis results
        """
        print("\n" + "="*60)
        print("RUNNING ADVANCED ANALYTICS")
        print("="*60)
        
        print("\n[1/5] Analyzing sessions and repeat offenders...")
        self.analyze_sessions()
        
        print("[2/5] Analyzing endpoint patterns...")
        self.analyze_endpoints()
        
        print("[3/5] Detecting rate anomalies...")
        self.analyze_rates()
        
        print("[4/5] Analyzing response codes...")
        self.analyze_response_codes()
        
        print("[5/5] Correlating multi-vector attacks...")
        self.analyze_attack_correlation()
        
        print("✓ Advanced analytics complete!\n")
        
        # Add total requests count to root level
        self.analysis_results['total_requests'] = len(self.logs)
        
        return self.analysis_results
    
    def print_summary(self):
        """Print human-readable summary of findings"""
        print("\n" + "="*60)
        print("ADVANCED ANALYTICS SUMMARY")
        print("="*60)
        
        # Session analysis
        if 'sessions' in self.analysis_results:
            data = self.analysis_results['sessions']
            print(f"\n📊 SESSIONS & REPEAT OFFENDERS")
            print(f"   • Total unique IPs: {data['total_unique_ips']}")
            print(f"   • Repeat offenders: {data['repeat_offender_count']}")
            if data['repeat_offenders']:
                print(f"\n   Top offenders:")
                for offender in data['repeat_offenders'][:3]:
                    print(f"     - {offender['ip']}: {offender['request_count']} requests, "
                          f"{offender['attack_count']} attacks [{offender['severity']}]")
        
        # Endpoint analysis
        if 'endpoints' in self.analysis_results:
            data = self.analysis_results['endpoints']
            print(f"\n🎯 ENDPOINT ANALYSIS")
            print(f"   • Total endpoints: {data['total_endpoints']}")
            if data['most_attacked']:
                print(f"\n   Most attacked endpoints:")
                for ep in data['most_attacked'][:3]:
                    print(f"     - {ep['endpoint']}: {ep['attacks']}/{ep['total_requests']} "
                          f"({ep['attack_rate']}% attack rate) [{ep['severity']}]")
        
        # Rate analysis
        if 'rates' in self.analysis_results:
            data = self.analysis_results['rates']
            print(f"\n⚡ RATE ANOMALIES")
            print(f"   • Anomalous IPs: {data['anomalous_count']}")
            if data['anomalous_ips']:
                for rate in data['anomalous_ips'][:3]:
                    print(f"     - {rate['ip']}: {rate['max_requests_per_second']} req/s "
                          f"[{rate['severity']}] - {rate['threat_type']}")
        
        # Response code insights
        if 'response_codes' in self.analysis_results:
            data = self.analysis_results['response_codes']
            if data['insights']:
                print(f"\n📊 RESPONSE CODE INSIGHTS")
                for insight in data['insights']:
                    print(f"     {insight['insight']} [{insight['severity']}]")
        
        # Attack correlation
        if 'attack_correlation' in self.analysis_results:
            data = self.analysis_results['attack_correlation']
            print(f"\n🔗 ATTACK CORRELATION")
            print(f"   • Multi-vector attackers: {data['attacker_count']}")
            if data['multi_vector_attackers']:
                print(f"\n   Sophisticated attackers:")
                for attacker in data['multi_vector_attackers'][:3]:
                    attack_types = ', '.join(attacker['attack_types'].keys())
                    print(f"     - {attacker['ip']}: {attacker['attack_type_count']} attack types "
                          f"({attack_types}) [{attacker['severity']}]")
        
        print("\n" + "="*60 + "\n")


# ==================== HELPER FUNCTION ====================

def run_advanced_analytics(logs: List[Dict]) -> Tuple[Dict, str]:
    """
    Run advanced analytics and return results with formatted output
    
    Args:
        logs: Parsed logs list
        
    Returns:
        Tuple of (analysis_results, formatted_output)
    """
    analytics = AdvancedAnalytics(logs)
    results = analytics.run_all_analysis()
    analytics.print_summary()
    
    return results, json.dumps(results, indent=2, default=str)
