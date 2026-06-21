"""
Enhanced HTML Report Generator
Combines threat analysis, advanced analytics, and vulnerability detection
into a comprehensive security dashboard
"""

import json
from pathlib import Path
from datetime import datetime


def _generate_detailed_remediation_html(threat_types: dict) -> str:
    """Generate detailed remediation recommendations with code examples"""
    
    html = '<div style="display: grid; gap: 20px;">'
    
    if 'SQL_INJECTION' in threat_types:
        html += f'''
        <div style="background: #fee2e2; padding: 20px; border-radius: 8px; border-left: 4px solid #dc2626;">
            <h3 style="color: #991b1b; margin-bottom: 10px;">💉 SQL Injection ({threat_types['SQL_INJECTION']} detected) - CRITICAL</h3>
            <p style="color: #7f1d1d; margin-bottom: 10px;">Use parameterized queries to prevent SQL injection:</p>
            <pre style="background: #f9fafb; color: #1f2937; padding: 15px; border-radius: 6px; overflow-x: auto; border: 1px solid #e5e7eb; font-family: 'Courier New', monospace;"><code>
<span style="color: #059669;"># ✅ SAFE - Parameterized query</span>
<span style="color: #d97706;">db</span>.execute(<span style="color: #2563eb;">'SELECT * FROM users WHERE id = ?'</span>, (user_id,))

<span style="color: #dc2626;"># ❌ VULNERABLE - String concatenation</span>
<span style="color: #d97706;">db</span>.execute(<span style="color: #2563eb;">f'SELECT * FROM users WHERE id = {{user_id}}'</span>)
            </code></pre>
        </div>
        '''
    
    if 'XSS' in threat_types:
        html += f'''
        <div style="background: #fef3c7; padding: 20px; border-radius: 8px; border-left: 4px solid #f59e0b;">
            <h3 style="color: #92400e; margin-bottom: 10px;">🔓 XSS (Cross-Site Scripting) ({threat_types['XSS']} detected) - HIGH</h3>
            <p style="color: #78350f; margin-bottom: 10px;">Always encode user input before displaying:</p>
            <pre style="background: #f9fafb; color: #1f2937; padding: 15px; border-radius: 6px; overflow-x: auto; border: 1px solid #e5e7eb; font-family: 'Courier New', monospace;"><code>
<span style="color: #059669;"># ✅ SAFE - HTML escaped</span>
<span style="color: #7c2d12;">from</span> html <span style="color: #7c2d12;">import</span> escape
escaped = escape(user_input)
<span style="color: #7c2d12;">return</span> <span style="color: #2563eb;">f'&lt;div&gt;{{escaped}}&lt;/div&gt;'</span>

<span style="color: #dc2626;"># ❌ VULNERABLE - Direct embedding</span>
<span style="color: #7c2d12;">return</span> <span style="color: #2563eb;">f'&lt;div&gt;{{user_input}}&lt;/div&gt;'</span>
            </code></pre>
            <p style="color: #78350f; margin-top: 10px;"><strong>Also enable CSP headers:</strong></p>
            <pre style="background: #f9fafb; color: #1f2937; padding: 15px; border-radius: 6px; overflow-x: auto; border: 1px solid #e5e7eb; font-family: 'Courier New', monospace;"><code>
Content-Security-Policy: default-src 'self'; script-src 'self'
            </code></pre>
        </div>
        '''
    
    if 'PATH_TRAVERSAL' in threat_types:
        html += f'''
        <div style="background: #dbeafe; padding: 20px; border-radius: 8px; border-left: 4px solid #3b82f6;">
            <h3 style="color: #1e40af; margin-bottom: 10px;">📁 Path Traversal ({threat_types['PATH_TRAVERSAL']} detected) - HIGH</h3>
            <p style="color: #1e3a8a; margin-bottom: 10px;">Always validate file paths:</p>
            <pre style="background: #f9fafb; color: #1f2937; padding: 15px; border-radius: 6px; overflow-x: auto; border: 1px solid #e5e7eb; font-family: 'Courier New', monospace;"><code>
<span style="color: #059669;"># ✅ SAFE - Validate against base directory</span>
<span style="color: #7c2d12;">import</span> os
<span style="color: #7c2d12;">def</span> <span style="color: #2563eb;">safe_file_access</span>(filename, base_dir):
    full_path = os.path.abspath(os.path.join(base_dir, filename))
    <span style="color: #7c2d12;">if</span> <span style="color: #7c2d12;">not</span> full_path.startswith(base_dir):
        <span style="color: #7c2d12;">raise</span> <span style="color: #dc2626;">ValueError</span>(<span style="color: #2563eb;">'Invalid path'</span>)
    <span style="color: #7c2d12;">return</span> <span style="color: #7c2d12;">open</span>(full_path)

<span style="color: #dc2626;"># ❌ VULNERABLE - No validation</span>
<span style="color: #7c2d12;">def</span> <span style="color: #dc2626;">unsafe_file_access</span>(filename, base_dir):
    <span style="color: #7c2d12;">return</span> <span style="color: #7c2d12;">open</span>(<span style="color: #2563eb;">f'{{base_dir}}/{{filename}}'</span>)  <span style="color: #059669;"># ../../etc/passwd</span>
            </code></pre>
        </div>
        '''
    
    if 'BRUTE_FORCE' in threat_types:
        html += f'''
        <div style="background: #dbeafe; padding: 20px; border-radius: 8px; border-left: 4px solid #3b82f6;">
            <h3 style="color: #1e40af; margin-bottom: 10px;">🔐 Brute Force ({threat_types['BRUTE_FORCE']} detected) - HIGH</h3>
            <p style="color: #1e3a8a; margin-bottom: 10px;"><strong>Implement these protections:</strong></p>
            <ul style="color: #1e3a8a; margin-left: 20px; margin-bottom: 10px;">
                <li>Rate limiting: Max 5 requests/minute per IP</li>
                <li>Account lockout: 3 failed attempts → 15 min lockout</li>
                <li>CAPTCHA after 2 failed login attempts</li>
                <li>Monitor failed login attempts and trigger alerts</li>
            </ul>
            <pre style="background: #f9fafb; color: #1f2937; padding: 15px; border-radius: 6px; overflow-x: auto; border: 1px solid #e5e7eb; font-family: 'Courier New', monospace;"><code>
<span style="color: #059669;"># ✅ SAFE - Rate limiting + lockout</span>
<span style="color: #7c2d12;">from</span> flask_limiter <span style="color: #7c2d12;">import</span> Limiter
limiter = Limiter(app, key_func=get_remote_address)

@app.route(<span style="color: #2563eb;">'/login'</span>, methods=[<span style="color: #2563eb;">'POST'</span>])
@limiter.limit(<span style="color: #2563eb;">"5 per minute"</span>)
<span style="color: #7c2d12;">def</span> <span style="color: #2563eb;">login</span>():
    failed_attempts = redis.incr(<span style="color: #2563eb;">f"login_attempts:{{ip}}"</span>)
    <span style="color: #7c2d12;">if</span> failed_attempts >= <span style="color: #059669;">3</span>:
        redis.expire(<span style="color: #2563eb;">f"login_attempts:{{ip}}"</span>, <span style="color: #059669;">900</span>)  <span style="color: #059669;"># 15 min lockout</span>
        <span style="color: #7c2d12;">return</span> <span style="color: #2563eb;">"Account locked"</span>, <span style="color: #059669;">429</span>
            </code></pre>
        </div>
        '''
    
    if 'SCANNER_ACTIVITY' in threat_types:
        html += f'''
        <div style="background: #dcfce7; padding: 20px; border-radius: 8px; border-left: 4px solid #10b981;">
            <h3 style="color: #166534; margin-bottom: 10px;">🤖 Scanner Activity ({threat_types['SCANNER_ACTIVITY']} detected) - MEDIUM</h3>
            <p style="color: #15803d; margin-bottom: 10px;"><strong>Block reconnaissance tools:</strong></p>
            <ul style="color: #15803d; margin-left: 20px;">
                <li>Block tools: Nmap, Masscan, SQLMap, Nikto, Burp, OWASP ZAP</li>
                <li>Rate limit reconnaissance endpoints</li>
                <li>Hide server version information</li>
                <li>Enable Web Application Firewall (WAF) rules</li>
            </ul>
        </div>
        '''
    
    html += '</div>'
    return html


def _generate_dynamic_recommendations(threat_types: dict, num_ips: int) -> str:
    """Generate dynamic recommended actions based on detected threat types"""
    
    # Build immediate actions list
    immediate_items = [f"<li>Block {num_ips} flagged IPs at firewall</li>"]
    
    if 'BRUTE_FORCE' in threat_types:
        immediate_items.append("<li>Enable rate limiting on /rest/user/login</li>")
        immediate_items.append("<li>Force password reset for admin accounts</li>")
    else:
        immediate_items.append("<li>Review and strengthen access control policies</li>")
    
    # Build short term actions
    short_term_items = ["<li>Deploy Web Application Firewall (WAF)</li>"]
    
    if 'SQL_INJECTION' in threat_types:
        short_term_items.append(f"<li>Patch SQL injection vulnerabilities ({threat_types['SQL_INJECTION']} detected)</li>")
        short_term_items.append("<li>Implement parameterized queries</li>")
    
    if 'XSS' in threat_types:
        short_term_items.append(f"<li>Implement output encoding for XSS prevention ({threat_types['XSS']} detected)</li>")
        short_term_items.append("<li>Enable Content Security Policy (CSP) headers</li>")
    
    if 'PATH_TRAVERSAL' in threat_types:
        short_term_items.append(f"<li>Validate file path access ({threat_types['PATH_TRAVERSAL']} detected)</li>")
    
    if 'BRUTE_FORCE' in threat_types:
        short_term_items.append("<li>Implement CAPTCHA on login page</li>")
        short_term_items.append("<li>Enable account lockout after 3 failed attempts</li>")
    
    if 'SCANNER_ACTIVITY' in threat_types:
        short_term_items.append(f"<li>Block reconnaissance tools ({threat_types['SCANNER_ACTIVITY']} detected)</li>")
    
    # Build long term actions
    long_term_items = [
        "<li>Deploy IDS/IPS system for real-time threat detection</li>",
        "<li>Regular security audits and penetration testing</li>",
        "<li>API rate limiting & comprehensive abuse prevention</li>"
    ]
    
    if 'SQL_INJECTION' in threat_types or 'BRUTE_FORCE' in threat_types:
        long_term_items.append("<li>Database activity monitoring and query audit logging</li>")
    
    if any(t in threat_types for t in ['XSS', 'SQL_INJECTION', 'PATH_TRAVERSAL']):
        long_term_items.append("<li>Security code review and SAST integration in CI/CD</li>")
    
    # Build HTML
    html = f'''<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 15px;">
        <div style="padding: 15px; background: #dbeafe; border-radius: 8px; border-left: 4px solid #3b82f6;">
            <strong>📋 Immediate (Critical)</strong>
            <ul style="margin-top: 8px; padding-left: 20px;">
                {''.join(immediate_items)}
            </ul>
        </div>
        <div style="padding: 15px; background: #fef3c7; border-radius: 8px; border-left: 4px solid #f59e0b;">
            <strong>⚙️ Short Term (1-7 days)</strong>
            <ul style="margin-top: 8px; padding-left: 20px;">
                {''.join(short_term_items)}
            </ul>
        </div>
        <div style="padding: 15px; background: #dcfce7; border-radius: 8px; border-left: 4px solid #10b981;">
            <strong>🔒 Long Term (1+ months)</strong>
            <ul style="margin-top: 8px; padding-left: 20px;">
                {''.join(long_term_items)}
            </ul>
        </div>
    </div>'''
    
    return html


def generate_enhanced_html_report(
    threats: list, 
    analytics: dict, 
    vulnerabilities: dict,
    block_ips: set
) -> str:
    """Generate comprehensive HTML security dashboard"""
    
    total_threats = len(threats) if isinstance(threats, list) else 0
    threat_types = {}
    
    if isinstance(threats, list):
        for t in threats:
            if isinstance(t, dict):
                threat_type = t.get('threat_type', 'UNKNOWN')
                threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
    
    # Extract analytics data with safety checks
    total_ips = 0
    repeat_offenders = []
    endpoints_data = []
    response_insights = []
    
    if isinstance(analytics, dict):
        total_ips = analytics.get('sessions', {}).get('total_unique_ips', 0)
        repeat_offenders = analytics.get('sessions', {}).get('repeat_offenders', [])
        endpoints_data = analytics.get('endpoints', {}).get('most_attacked', [])
        response_insights = analytics.get('response_codes', {}).get('insights', [])
    
    # Extract vulnerability data with safety checks
    bot_requests = 0
    bot_types = []
    fuzzing_attempts = []
    exfiltration = []
    
    if isinstance(vulnerabilities, dict):
        bot_requests = vulnerabilities.get('bot_activity', {}).get('total_bot_requests', 0)
        bot_types = vulnerabilities.get('bot_activity', {}).get('suspicious_agents', [])
        fuzzing_attempts = vulnerabilities.get('parameter_fuzzing', {}).get('fuzzing_attempts', [])
        exfiltration = vulnerabilities.get('data_exfiltration', {}).get('patterns_detected', [])
    
    # Generate IP badges
    ip_badges = ''.join([f'<span class="ip-badge">{ip}</span>' for ip in sorted(block_ips)])
    
    # Generate threat type badges
    threat_badges = ''.join([
        f'<div class="threat-tag" style="background: {_get_threat_color(t)}">{t}: {threat_types[t]}</div>'
        for t in sorted(threat_types.keys())
    ])
    
    # Generate dynamic recommendations based on detected threat types
    recommendations_html = _generate_dynamic_recommendations(threat_types, len(block_ips))
    
    # Generate detailed remediation recommendations with code examples
    detailed_remediation_html = _generate_detailed_remediation_html(threat_types)
    
    # Generate repeat offenders section
    offenders_html = ''.join([
        f'''<tr class="offender-row">
            <td><strong>{off['ip']}</strong></td>
            <td>{off['request_count']}</td>
            <td>{off['endpoint_count']}</td>
            <td><span class="severity-{off['severity'].lower()}">{off['severity']}</span></td>
        </tr>'''
        for off in repeat_offenders[:5]
    ])
    
    # Recalculate endpoint attacks using actual threat data
    threat_map = {}
    if isinstance(threats, list):
        for threat in threats:
            if isinstance(threat, dict):
                uri = threat.get('uri', 'UNKNOWN')
                if uri not in threat_map:
                    threat_map[uri] = {'count': 0, 'types': []}
                threat_map[uri]['count'] += 1
                threat_map[uri]['types'].append(threat.get('threat_type', 'UNKNOWN'))
    
    # Update endpoint data with correct threat counts
    for ep in endpoints_data:
        endpoint = ep['endpoint']
        ep['attacks'] = threat_map.get(endpoint, {}).get('count', 0)
        
        # Recalculate attack rate
        ep['attack_rate'] = (ep['attacks'] / ep['total_requests'] * 100) if ep['total_requests'] > 0 else 0
        
        # Recalculate severity based on real threat data
        if ep['attack_rate'] > 50:
            ep['severity'] = 'CRITICAL'
        elif ep['attack_rate'] > 20:
            ep['severity'] = 'HIGH'
        elif ep['attack_rate'] > 0:
            ep['severity'] = 'MEDIUM'
        else:
            ep['severity'] = 'LOW'
    
    # Generate endpoint analysis - sort by threat count descending, include all with threats
    endpoints_sorted = sorted(endpoints_data, 
                             key=lambda x: (x.get('attacks', 0), x.get('total_requests', 0)), 
                             reverse=True)
    # Show endpoints with threats first, then add those with most requests (no threats)
    endpoints_with_threats = [ep for ep in endpoints_sorted if ep.get('attacks', 0) > 0]
    endpoints_no_threats = [ep for ep in endpoints_sorted if ep.get('attacks', 0) == 0]
    endpoints_display = (endpoints_with_threats + endpoints_no_threats)[:15]  # Show top 15
    
    endpoints_html = ''.join([
        f'''<tr class="endpoint-row">
            <td><code>{ep['endpoint']}</code></td>
            <td>{ep['total_requests']}</td>
            <td>{ep['attacks']}</td>
            <td><span class="severity-{ep['severity'].lower()}">{ep['severity']}</span></td>
        </tr>'''
        for ep in endpoints_display
    ])
    
    # Generate bot activity section
    bot_html = ''.join([
        f'''<div class="bot-item">
            <div class="bot-name">{bot['agent_type']}</div>
            <div class="bot-stats">{bot['count']} requests from {bot['unique_ips']} IPs</div>
        </div>'''
        for bot in bot_types[:5]
    ])
    
    # Generate vulnerability alerts
    vuln_alerts = ''
    if bot_requests > 100:
        vuln_alerts += f'<div class="alert alert-high">🤖 Bot/Scanner Activity: {bot_requests} requests detected</div>'
    if fuzzing_attempts:
        vuln_alerts += f'<div class="alert alert-high">🔍 Parameter Fuzzing: {len(fuzzing_attempts)} endpoints targeted</div>'
    if exfiltration:
        total_mb = sum(float(e['total_bytes_transferred'].split()[0]) for e in exfiltration)
        vuln_alerts += f'<div class="alert alert-critical">📤 Data Exfiltration: ~{total_mb:.2f}MB transferred</div>'
    
    # Response insights summary
    insights_html = ''.join([
        f'<li><strong>{insight.get("insight", "Unknown")}</strong> - {insight.get("severity", "INFO")}</li>'
        for insight in response_insights[:3]
    ])
    
    html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>🛡️ Juice Shop Security Analysis Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        
        :root {{
            --primary: #667eea;
            --secondary: #764ba2;
            --success: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
            --critical: #dc2626;
            --light: #f3f4f6;
            --dark: #1f2937;
        }}
        
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: linear-gradient(135deg, var(--primary) 0%, var(--secondary) 100%);
            min-height: 100vh;
            padding: 20px;
            color: var(--dark);
        }}
        
        .container {{ max-width: 1400px; margin: 0 auto; }}
        
        header {{
            background: white;
            padding: 40px;
            border-radius: 15px;
            margin-bottom: 30px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.15);
            border-left: 5px solid var(--primary);
        }}
        
        h1 {{
            font-size: 2.8em;
            margin-bottom: 10px;
            background: linear-gradient(135deg, var(--primary), var(--secondary));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }}
        
        .timestamp {{ color: #999; font-size: 0.95em; }}
        
        .metric-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        
        .metric-card {{
            background: white;
            padding: 25px;
            border-radius: 12px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.1);
            border-top: 4px solid var(--primary);
            transition: transform 0.3s ease;
        }}
        
        .metric-card:hover {{ transform: translateY(-5px); }}
        
        .metric-label {{
            font-size: 0.85em;
            color: #666;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 8px;
            font-weight: 600;
        }}
        
        .metric-value {{
            font-size: 2.8em;
            font-weight: bold;
            color: var(--primary);
        }}
        
        .metric-card.danger {{ border-top-color: var(--danger); }}
        .metric-card.danger .metric-value {{ color: var(--danger); }}
        
        .metric-card.warning {{ border-top-color: var(--warning); }}
        .metric-card.warning .metric-value {{ color: var(--warning); }}
        
        .alert {{
            padding: 15px;
            border-radius: 8px;
            margin-bottom: 15px;
            font-weight: 500;
            border-left: 4px solid;
        }}
        
        .alert-critical {{
            background: #fecaca;
            border-left-color: var(--critical);
            color: #991b1b;
        }}
        
        .alert-high {{
            background: #fed7aa;
            border-left-color: var(--warning);
            color: #92400e;
        }}
        
        .section {{
            background: white;
            padding: 30px;
            border-radius: 12px;
            margin-bottom: 25px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.1);
        }}
        
        .section-title {{
            font-size: 1.8em;
            margin-bottom: 25px;
            padding-bottom: 15px;
            border-bottom: 2px solid var(--light);
            color: var(--primary);
        }}
        
        .threat-distribution {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }}
        
        .threat-tag {{
            padding: 12px 16px;
            border-radius: 8px;
            color: white;
            font-weight: 600;
            text-align: center;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }}
        
        th {{
            background: var(--light);
            padding: 12px;
            text-align: left;
            font-weight: 600;
            color: var(--dark);
            border-bottom: 2px solid var(--primary);
        }}
        
        td {{
            padding: 12px;
            border-bottom: 1px solid var(--light);
        }}
        
        tr:hover {{ background: var(--light); }}
        
        .severity-critical {{ 
            background: var(--critical); 
            color: white;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 600;
        }}
        
        .severity-high {{ 
            background: var(--warning); 
            color: white;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.85em;
        }}
        
        .severity-medium {{ 
            background: #3b82f6; 
            color: white;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.85em;
        }}
        
        .severity-low {{ 
            background: var(--success); 
            color: white;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.85em;
        }}
        
        .ip-badge {{
            display: inline-block;
            background: #fee2e2;
            color: #991b1b;
            padding: 6px 12px;
            border-radius: 6px;
            margin: 5px 5px 5px 0;
            font-family: monospace;
            font-size: 0.9em;
            font-weight: 600;
        }}
        
        .bot-item {{
            background: var(--light);
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 10px;
            border-left: 4px solid var(--danger);
        }}
        
        .bot-name {{
            font-weight: 600;
            color: var(--dark);
            margin-bottom: 5px;
        }}
        
        .bot-stats {{
            font-size: 0.9em;
            color: #666;
        }}
        
        code {{
            background: #f5f5f5;
            padding: 2px 6px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
        }}
        
        footer {{
            margin-top: 40px;
            padding: 20px;
            text-align: center;
            color: white;
            font-size: 0.9em;
        }}
        
        .grid-2 {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }}
        
        @media (max-width: 768px) {{
            h1 {{ font-size: 1.8em; }}
            .metric-grid {{ grid-template-columns: repeat(2, 1fr); }}
            .threat-distribution {{ grid-template-columns: repeat(2, 1fr); }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ Juice Shop Security Analysis Report</h1>
            <p class="timestamp">Generated: {datetime.now().strftime('%B %d, %Y at %H:%M:%S')} | CrewAI Multi-Agent System</p>
        </header>
        
        <!-- KEY METRICS -->
        <div class="metric-grid">
            <div class="metric-card danger">
                <div class="metric-label">Total Threats</div>
                <div class="metric-value">{total_threats}</div>
            </div>
            <div class="metric-card danger">
                <div class="metric-label">Attacker IPs</div>
                <div class="metric-value">{len(block_ips)}</div>
            </div>
            <div class="metric-card warning">
                <div class="metric-label">Bot/Scanner Activity</div>
                <div class="metric-value">{bot_requests}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Unique Endpoints</div>
                <div class="metric-value">{len(endpoints_data)}</div>
            </div>
        </div>
        
        <!-- CRITICAL ALERTS -->
        {vuln_alerts}
        
        <!-- THREAT BREAKDOWN -->
        <div class="section">
            <h2 class="section-title">📊 Threat Breakdown</h2>
            <div class="threat-distribution">
                {threat_badges}
            </div>
            <table>
                <thead>
                    <tr>
                        <th>Attack Type</th>
                        <th>Count</th>
                        <th>Percentage</th>
                    </tr>
                </thead>
                <tbody>
                    {"".join([
                        f'<tr><td>{t}</td><td>{count}</td><td>{count/total_threats*100:.1f}%</td></tr>'
                        for t, count in sorted(threat_types.items(), key=lambda x: x[1], reverse=True)
                    ])}
                </tbody>
            </table>
        </div>
        
        <!-- REPEAT OFFENDERS -->
        <div class="section">
            <h2 class="section-title">🎯 Top Attackers (Repeat Offenders)</h2>
            <table>
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Requests</th>
                        <th>Endpoints Targeted</th>
                        <th>Severity</th>
                    </tr>
                </thead>
                <tbody>
                    {offenders_html}
                </tbody>
            </table>
        </div>
        
        <!-- ENDPOINT TARGETING -->
        <div class="section">
            <h2 class="section-title">🎯 Most Targeted Endpoints</h2>
            <table>
                <thead>
                    <tr>
                        <th>Endpoint</th>
                        <th>Total Requests</th>
                        <th>Threat Count</th>
                        <th>Risk Level</th>
                    </tr>
                </thead>
                <tbody>
                    {endpoints_html}
                </tbody>
            </table>
        </div>
        
        <!-- BOT/SCANNER DETECTION -->
        <div class="section">
            <h2 class="section-title">🤖 Bot & Scanner Activity</h2>
            <p style="margin-bottom: 15px; color: #666;">Detected {len(bot_types)} security scanning tools used by attackers</p>
            {bot_html}
        </div>
        
        <!-- RESPONSE INSIGHTS -->
        <div class="section">
            <h2 class="section-title">💡 Security Insights</h2>
            <ul style="list-style: none;">
                {insights_html}
            </ul>
        </div>
        
        <!-- IPS TO BLOCK -->
        <div class="section">
            <h2 class="section-title">🚫 IPs Flagged for Blocking</h2>
            <div style="padding: 15px; background: var(--light); border-radius: 8px;">
                {ip_badges}
            </div>
        </div>
        
        <!-- RECOMMENDATIONS -->
        <div class="section">
            <h2 class="section-title">✅ Recommended Actions</h2>
            {recommendations_html}
        </div>
        
        <!-- DETAILED REMEDIATION -->
        <div class="section">
            <h2 class="section-title">🛠️ Detailed Remediation Recommendations</h2>
            <p style="color: #666; margin-bottom: 20px;">Implementation guides with code examples for each vulnerability type:</p>
            {detailed_remediation_html}
        </div>
        
        <footer>
            <p>🔐 Security Analysis Report Generated by CrewAI Multi-Agent System</p>
            <p>Report includes: Threat Detection • Advanced Analytics • Vulnerability Assessment • Incident Response</p>
        </footer>
    </div>
</body>
</html>'''
    
    return html


def _get_threat_color(threat_type: str) -> str:
    """Get color for threat type badge"""
    colors = {
        'SQL_INJECTION': '#ef4444',
        'XSS': '#f97316',
        'PATH_TRAVERSAL': '#eab308',
        'COMMAND_INJECTION': '#d946ef',
        'BRUTE_FORCE': '#06b6d4',
        'SCANNER_ACTIVITY': '#8b5cf6',
    }
    return colors.get(threat_type, '#6366f1')


def update_report_with_analytics(
    threats_file: str,
    analytics_file: str,
    vulnerabilities_file: str,
    output_file: str = 'data/crewai_incident_response/report_enhanced.html'
) -> None:
    """Generate enhanced report combining all analysis data"""
    
    # Load data
    with open(threats_file) as f:
        threats_data = json.load(f)
        # Extract threats array from nested structure
        threats = threats_data.get('threats', threats_data) if isinstance(threats_data, dict) else threats_data
    
    with open(analytics_file) as f:
        analytics_data = json.load(f)
        # Analytics is already a dict, no need to extract
        analytics = analytics_data
    
    with open(vulnerabilities_file) as f:
        vulnerabilities_data = json.load(f)
        # Vulnerabilities is already a dict, no need to extract
        vulnerabilities = vulnerabilities_data
    
    # Extract IPs to block from threats
    block_ips = set()
    if isinstance(threats, list):
        for threat in threats:
            if isinstance(threat, dict) and threat.get('confidence_score', 0) > 70:
                block_ips.add(threat.get('ip_address', 'UNKNOWN'))
    elif isinstance(threats_data, dict):
        for ip in threats_data.get('attacker_ips', []):
            block_ips.add(ip)
    
    # Generate enhanced HTML
    html = generate_enhanced_html_report(threats if isinstance(threats, list) else [], analytics, vulnerabilities, block_ips)
    
    # Save report
    Path(output_file).parent.mkdir(parents=True, exist_ok=True)
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html)
    
    print(f"✓ Enhanced HTML report saved: {output_file}")
