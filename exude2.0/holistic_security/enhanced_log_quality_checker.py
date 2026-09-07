"""
Enhanced Log Quality Checker
Focuses on endpoints, IPs, network details, and security-relevant keywords
"""

import pandas as pd
import logging
from typing import Dict, List, Any, Optional
from pathlib import Path
import re

logger = logging.getLogger(__name__)


class EnhancedLogQualityChecker:
    """
    Enhanced log quality checker focused on:
    1. Endpoints (URLs, paths, routes)
    2. IPs and network details
    3. Security-relevant keywords
    4. Required columns for security analysis
    """
    
    # Required columns for security analysis
    REQUIRED_COLUMNS = {
        'endpoint_columns': [
            'url', 'path', 'route', 'endpoint', 'requesturi', 'request_uri',
            'requestname', 'request_name', 'operationname', 'operation_name'
        ],
        'ip_columns': [
            'clientip', 'client_ip', 'ip', 'sourceip', 'source_ip',
            'remoteip', 'remote_ip', 'callerip', 'caller_ip'
        ],
        'network_columns': [
            'host', 'hostname', 'server', 'serverip', 'server_ip',
            'port', 'protocol', 'method', 'httpmethod', 'http_method'
        ],
        'security_columns': [
            'statuscode', 'status_code', 'responsecode', 'response_code',
            'success', 'failed', 'error', 'exception', 'exceptionlevel',
            'exception_level', 'severity', 'level'
        ],
        'time_columns': [
            'time', 'timestamp', 'timegenerated', 'time_generated',
            'eventtime', 'event_time', 'datetime', 'date'
        ]
    }
    
    # Security-relevant keywords to check for
    SECURITY_KEYWORDS = {
        'injection': [
            'sql injection', 'xss', 'command injection', 'ldap injection',
            'xml injection', 'code injection', 'template injection'
        ],
        'authentication': [
            'unauthorized', 'forbidden', '401', '403', 'authentication failed',
            'login failed', 'invalid credentials', 'token expired', 'session expired'
        ],
        'exploitation': [
            'exploit', 'payload', 'malicious', 'suspicious', 'attack',
            'brute force', 'dictionary attack', 'credential stuffing'
        ],
        'data_access': [
            'data breach', 'data exfiltration', 'unauthorized access',
            'privilege escalation', 'idor', 'broken access control'
        ],
        'network': [
            'port scan', 'network scan', 'ddos', 'dos', 'flood',
            'rate limit exceeded', 'too many requests'
        ],
        'endpoint': [
            '/admin', '/api/admin', '/config', '/.env', '/backup',
            '/test', '/debug', '/internal', '/private'
        ]
    }
    
    def __init__(self):
        """Initialize enhanced log quality checker"""
        self.required_columns = self.REQUIRED_COLUMNS
        self.security_keywords = self.SECURITY_KEYWORDS
    
    def check_log_quality(
        self,
        df: pd.DataFrame,
        filename: str = None
    ) -> Dict[str, Any]:
        """
        Comprehensive log quality check focused on security analysis
        
        Args:
            df: DataFrame to check
            filename: Optional filename for context
        
        Returns:
            Quality report with:
            - Required columns presence
            - Endpoint data quality
            - IP data quality
            - Network details quality
            - Security keywords found
            - Overall quality score
        """
        report = {
            'filename': filename or 'unknown',
            'total_rows': len(df),
            'total_columns': len(df.columns),
            'column_analysis': {},
            'endpoint_analysis': {},
            'ip_analysis': {},
            'network_analysis': {},
            'security_keywords_found': {},
            'quality_score': 0.0,
            'quality_grade': 'F',
            'issues': [],
            'recommendations': []
        }
        
        # Normalize column names (lowercase, no spaces)
        df_normalized = df.copy()
        df_normalized.columns = [col.lower().replace(' ', '_') for col in df.columns]
        
        # 1. Check required columns
        report['column_analysis'] = self._check_required_columns(df_normalized)
        
        # 2. Analyze endpoint data
        report['endpoint_analysis'] = self._analyze_endpoints(df_normalized)
        
        # 3. Analyze IP data
        report['ip_analysis'] = self._analyze_ips(df_normalized)
        
        # 4. Analyze network details
        report['network_analysis'] = self._analyze_network_details(df_normalized)
        
        # 5. Check for security keywords
        report['security_keywords_found'] = self._check_security_keywords(df_normalized)
        
        # 6. Calculate quality score
        report['quality_score'], report['quality_grade'] = self._calculate_quality_score(report)
        
        # 7. Generate issues and recommendations
        report['issues'] = self._generate_issues(report)
        report['recommendations'] = self._generate_recommendations(report)
        
        return report
    
    def _check_required_columns(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Check if required columns exist"""
        analysis = {
            'endpoint_columns': {},
            'ip_columns': {},
            'network_columns': {},
            'security_columns': {},
            'time_columns': {},
            'coverage': {}
        }
        
        all_columns = set(df.columns)
        
        # Check each category
        for category, required in self.required_columns.items():
            found = []
            missing = []
            
            for req_col in required:
                if req_col in all_columns:
                    found.append(req_col)
                else:
                    missing.append(req_col)
            
            analysis[category] = {
                'found': found,
                'missing': missing,
                'found_count': len(found),
                'total_count': len(required),
                'coverage': len(found) / len(required) if required else 0.0
            }
            
            analysis['coverage'][category] = analysis[category]['coverage']
        
        return analysis
    
    def _analyze_endpoints(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze endpoint data quality"""
        analysis = {
            'has_endpoint_data': False,
            'endpoint_column': None,
            'unique_endpoints': 0,
            'endpoint_coverage': 0.0,
            'suspicious_endpoints': [],
            'endpoint_patterns': {}
        }
        
        # Find endpoint column
        endpoint_col = None
        for col in self.required_columns['endpoint_columns']:
            if col in df.columns:
                endpoint_col = col
                break
        
        if endpoint_col:
            analysis['has_endpoint_data'] = True
            analysis['endpoint_column'] = endpoint_col
            
            # Count unique endpoints
            unique_endpoints = df[endpoint_col].dropna().unique()
            analysis['unique_endpoints'] = len(unique_endpoints)
            
            # Coverage (non-null percentage)
            non_null = df[endpoint_col].notna().sum()
            analysis['endpoint_coverage'] = non_null / len(df) if len(df) > 0 else 0.0
            
            # Find suspicious endpoints
            suspicious = []
            for endpoint in unique_endpoints:
                if isinstance(endpoint, str):
                    endpoint_lower = endpoint.lower()
                    for keyword in self.security_keywords['endpoint']:
                        if keyword in endpoint_lower:
                            suspicious.append(endpoint)
                            break
            
            analysis['suspicious_endpoints'] = suspicious[:20]  # Limit to 20
            
            # Endpoint patterns (API, admin, etc.)
            patterns = {
                'api': 0,
                'admin': 0,
                'internal': 0,
                'public': 0
            }
            
            for endpoint in unique_endpoints:
                if isinstance(endpoint, str):
                    endpoint_lower = endpoint.lower()
                    if '/api/' in endpoint_lower:
                        patterns['api'] += 1
                    if 'admin' in endpoint_lower:
                        patterns['admin'] += 1
                    if 'internal' in endpoint_lower or 'private' in endpoint_lower:
                        patterns['internal'] += 1
                    else:
                        patterns['public'] += 1
            
            analysis['endpoint_patterns'] = patterns
        
        return analysis
    
    def _analyze_ips(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze IP data quality"""
        analysis = {
            'has_ip_data': False,
            'ip_column': None,
            'unique_ips': 0,
            'ip_coverage': 0.0,
            'ip_types': {},
            'suspicious_ips': []
        }
        
        # Find IP column
        ip_col = None
        for col in self.required_columns['ip_columns']:
            if col in df.columns:
                ip_col = col
                break
        
        if ip_col:
            analysis['has_ip_data'] = True
            analysis['ip_column'] = ip_col
            
            # Count unique IPs
            unique_ips = df[ip_col].dropna().unique()
            analysis['unique_ips'] = len(unique_ips)
            
            # Coverage
            non_null = df[ip_col].notna().sum()
            analysis['ip_coverage'] = non_null / len(df) if len(df) > 0 else 0.0
            
            # IP types (IPv4, IPv6, private, public)
            ip_types = {
                'ipv4': 0,
                'ipv6': 0,
                'private': 0,
                'public': 0,
                'localhost': 0,
                'invalid': 0
            }
            
            suspicious_ips = []
            
            for ip in unique_ips:
                if isinstance(ip, str):
                    ip_str = str(ip).strip()
                    
                    # Check if valid IP
                    if self._is_valid_ipv4(ip_str):
                        ip_types['ipv4'] += 1
                        if self._is_private_ip(ip_str):
                            ip_types['private'] += 1
                            if ip_str in ['127.0.0.1', 'localhost', '0.0.0.0']:
                                ip_types['localhost'] += 1
                                if ip_str == '0.0.0.0' and len(unique_ips) > 1000:
                                    suspicious_ips.append(ip_str)  # High volume from 0.0.0.0
                        else:
                            ip_types['public'] += 1
                    elif self._is_valid_ipv6(ip_str):
                        ip_types['ipv6'] += 1
                    else:
                        ip_types['invalid'] += 1
            
            analysis['ip_types'] = ip_types
            analysis['suspicious_ips'] = suspicious_ips[:20]  # Limit to 20
        
        return analysis
    
    def _analyze_network_details(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze network details quality"""
        analysis = {
            'has_network_data': False,
            'network_columns_found': [],
            'method_coverage': 0.0,
            'protocol_coverage': 0.0,
            'host_coverage': 0.0,
            'methods': {},
            'hosts': {}
        }
        
        # Find network columns
        found_cols = []
        for col in self.required_columns['network_columns']:
            if col in df.columns:
                found_cols.append(col)
        
        if found_cols:
            analysis['has_network_data'] = True
            analysis['network_columns_found'] = found_cols
            
            # Method analysis
            method_col = None
            for col in ['method', 'httpmethod', 'http_method']:
                if col in df.columns:
                    method_col = col
                    break
            
            if method_col:
                methods = df[method_col].value_counts().to_dict()
                analysis['methods'] = methods
                non_null = df[method_col].notna().sum()
                analysis['method_coverage'] = non_null / len(df) if len(df) > 0 else 0.0
            
            # Host analysis
            host_col = None
            for col in ['host', 'hostname', 'server']:
                if col in df.columns:
                    host_col = col
                    break
            
            if host_col:
                hosts = df[host_col].value_counts().head(20).to_dict()
                analysis['hosts'] = hosts
                non_null = df[host_col].notna().sum()
                analysis['host_coverage'] = non_null / len(df) if len(df) > 0 else 0.0
        
        return analysis
    
    def _check_security_keywords(self, df: pd.DataFrame) -> Dict[str, Any]:
        """Check for security-relevant keywords in log data"""
        found_keywords = {
            'injection': [],
            'authentication': [],
            'exploitation': [],
            'data_access': [],
            'network': [],
            'endpoint': []
        }
        
        # Combine all text columns
        text_columns = []
        for col in df.columns:
            if df[col].dtype == 'object':  # String columns
                text_columns.append(col)
        
        # Search for keywords
        for category, keywords in self.security_keywords.items():
            for keyword in keywords:
                keyword_lower = keyword.lower()
                
                # Check each text column
                for col in text_columns:
                    if df[col].dtype == 'object':
                        matches = df[col].astype(str).str.lower().str.contains(
                            keyword_lower, na=False, regex=False
                        )
                        if matches.any():
                            count = matches.sum()
                            found_keywords[category].append({
                                'keyword': keyword,
                                'column': col,
                                'count': int(count),
                                'percentage': (count / len(df)) * 100 if len(df) > 0 else 0.0
                            })
                            break  # Count each keyword once
        
        return found_keywords
    
    def _calculate_quality_score(self, report: Dict) -> tuple:
        """Calculate overall quality score (0-100)"""
        score = 0.0
        max_score = 100.0
        
        # Column coverage (30 points)
        coverage = report['column_analysis'].get('coverage', {})
        col_score = (
            coverage.get('endpoint_columns', 0.0) * 10 +
            coverage.get('ip_columns', 0.0) * 10 +
            coverage.get('network_columns', 0.0) * 5 +
            coverage.get('security_columns', 0.0) * 5
        )
        score += col_score
        
        # Endpoint data quality (25 points)
        endpoint_analysis = report.get('endpoint_analysis', {})
        if endpoint_analysis.get('has_endpoint_data'):
            endpoint_score = endpoint_analysis.get('endpoint_coverage', 0.0) * 25
            score += endpoint_score
        
        # IP data quality (25 points)
        ip_analysis = report.get('ip_analysis', {})
        if ip_analysis.get('has_ip_data'):
            ip_score = ip_analysis.get('ip_coverage', 0.0) * 25
            score += ip_score
        
        # Network details (10 points)
        network_analysis = report.get('network_analysis', {})
        if network_analysis.get('has_network_data'):
            network_score = (
                network_analysis.get('method_coverage', 0.0) * 5 +
                network_analysis.get('host_coverage', 0.0) * 5
            )
            score += network_score
        
        # Security keywords found (10 points bonus)
        security_keywords = report.get('security_keywords_found', {})
        keyword_count = sum(len(keywords) for keywords in security_keywords.values())
        if keyword_count > 0:
            score += min(10.0, keyword_count * 2)  # Up to 10 points
        
        # Cap at 100
        score = min(100.0, score)
        
        # Grade
        if score >= 90:
            grade = 'A'
        elif score >= 80:
            grade = 'B'
        elif score >= 70:
            grade = 'C'
        elif score >= 60:
            grade = 'D'
        else:
            grade = 'F'
        
        return score, grade
    
    def _generate_issues(self, report: Dict) -> List[str]:
        """Generate list of issues"""
        issues = []
        
        # Missing columns
        coverage = report['column_analysis'].get('coverage', {})
        if coverage.get('endpoint_columns', 0.0) < 0.5:
            issues.append("Missing endpoint columns - cannot analyze endpoints")
        if coverage.get('ip_columns', 0.0) < 0.5:
            issues.append("Missing IP columns - cannot analyze network sources")
        if coverage.get('network_columns', 0.0) < 0.3:
            issues.append("Missing network detail columns - limited network analysis")
        
        # Data quality
        endpoint_analysis = report.get('endpoint_analysis', {})
        if not endpoint_analysis.get('has_endpoint_data'):
            issues.append("No endpoint data found - critical for security analysis")
        elif endpoint_analysis.get('endpoint_coverage', 0.0) < 0.5:
            issues.append(f"Low endpoint data coverage ({endpoint_analysis.get('endpoint_coverage', 0.0)*100:.1f}%)")
        
        ip_analysis = report.get('ip_analysis', {})
        if not ip_analysis.get('has_ip_data'):
            issues.append("No IP data found - cannot identify attack sources")
        elif ip_analysis.get('ip_coverage', 0.0) < 0.5:
            issues.append(f"Low IP data coverage ({ip_analysis.get('ip_coverage', 0.0)*100:.1f}%)")
        
        # Suspicious patterns
        if endpoint_analysis.get('suspicious_endpoints'):
            issues.append(f"Found {len(endpoint_analysis.get('suspicious_endpoints', []))} suspicious endpoints")
        
        if ip_analysis.get('suspicious_ips'):
            issues.append(f"Found {len(ip_analysis.get('suspicious_ips', []))} suspicious IP patterns")
        
        return issues
    
    def _generate_recommendations(self, report: Dict) -> List[str]:
        """Generate recommendations"""
        recommendations = []
        
        # Column recommendations
        coverage = report['column_analysis'].get('coverage', {})
        if coverage.get('endpoint_columns', 0.0) < 1.0:
            missing = report['column_analysis'].get('endpoint_columns', {}).get('missing', [])
            recommendations.append(f"Add endpoint columns: {', '.join(missing[:3])}")
        
        if coverage.get('ip_columns', 0.0) < 1.0:
            missing = report['column_analysis'].get('ip_columns', {}).get('missing', [])
            recommendations.append(f"Add IP columns: {', '.join(missing[:3])}")
        
        # Data quality recommendations
        endpoint_analysis = report.get('endpoint_analysis', {})
        if endpoint_analysis.get('endpoint_coverage', 0.0) < 0.8:
            recommendations.append("Improve endpoint data completeness - ensure all requests log endpoints")
        
        ip_analysis = report.get('ip_analysis', {})
        if ip_analysis.get('ip_coverage', 0.0) < 0.8:
            recommendations.append("Improve IP data completeness - ensure all requests log client IPs")
        
        # Security recommendations
        security_keywords = report.get('security_keywords_found', {})
        if any(keywords for keywords in security_keywords.values()):
            recommendations.append("Security keywords detected - review logs for potential threats")
        
        return recommendations
    
    def _is_valid_ipv4(self, ip: str) -> bool:
        """Check if string is valid IPv4"""
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if not re.match(pattern, ip):
            return False
        parts = ip.split('.')
        return all(0 <= int(part) <= 255 for part in parts if part.isdigit())
    
    def _is_valid_ipv6(self, ip: str) -> bool:
        """Check if string is valid IPv6 (simplified)"""
        # Simplified check - full IPv6 validation is complex
        return ':' in ip and len(ip.split(':')) <= 8
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private"""
        if not self._is_valid_ipv4(ip):
            return False
        
        parts = [int(p) for p in ip.split('.')]
        
        # Private IP ranges
        if parts[0] == 10:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 127:
            return True
        
        return False


