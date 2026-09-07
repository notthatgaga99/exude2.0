"""
AutoGen Multi-Agent Log Analysis System
Uses RAG to analyze logs with specialized agents
"""

import logging
from typing import Dict, Any, List, Optional
from pathlib import Path
import pandas as pd
import json
from datetime import datetime

# Try to import AutoGen, fallback if not available
try:
    from autogen import ConversableAgent, GroupChat, GroupChatManager
    AUTOGEN_AVAILABLE = True
except ImportError:
    AUTOGEN_AVAILABLE = False
    logging.warning("AutoGen not available, using simplified agent system")

from holistic_security.log_aware_rag import LogAwareRAG
from shared.llm.llm_client import LLMClient

logger = logging.getLogger(__name__)


class LogAnalysisAgent:
    """Base agent for log analysis"""
    
    def __init__(self, name: str, role: str, rag: LogAwareRAG, llm_client=None):
        self.name = name
        self.role = role
        self.rag = rag
        self.llm_client = llm_client
        self.findings = []
    
    def analyze(self, data: Any, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Analyze data and return findings"""
        raise NotImplementedError
    
    def query_rag(self, query: str) -> List[Dict[str, Any]]:
        """Query RAG system for context"""
        # This would use the RAG system to retrieve relevant knowledge
        # Simplified for now
        return []


class DataLoaderAgent(LogAnalysisAgent):
    """Agent 1: Loads and preprocesses log data"""
    
    def __init__(self, rag: LogAwareRAG, llm_client=None):
        super().__init__(
            "data_loader",
            "Loads and preprocesses log data, identifies data quality issues",
            rag,
            llm_client
        )
    
    def analyze(self, csv_files: List[Path], context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Load CSV files and return data summary with enhanced quality checks"""
        logger.info(f"[{self.name}] Loading {len(csv_files)} CSV files...")
        
        loaded_data = {}
        data_quality_issues = []
        quality_reports = {}
        
        # Import enhanced quality checker
        try:
            from holistic_security.enhanced_log_quality_checker import EnhancedLogQualityChecker
            quality_checker = EnhancedLogQualityChecker()
        except Exception as e:
            logger.warning(f"Enhanced quality checker not available: {e}")
            quality_checker = None
        
        for csv_file in csv_files:
            try:
                df = pd.read_csv(csv_file, low_memory=False)
                
                # Convert time columns
                time_cols = [col for col in df.columns if 'Time' in col]
                for col in time_cols:
                    df[col] = pd.to_datetime(df[col], errors='coerce')
                
                loaded_data[csv_file.stem] = df
                
                # Enhanced quality check (focus on endpoints, IPs, network details)
                if quality_checker:
                    quality_report = quality_checker.check_log_quality(df, filename=csv_file.name)
                    quality_reports[csv_file.name] = quality_report
                    
                    # Extract issues from quality report
                    if quality_report.get('issues'):
                        for issue in quality_report['issues']:
                            severity = 'HIGH' if 'critical' in issue.lower() or 'cannot' in issue.lower() else 'MEDIUM'
                            data_quality_issues.append({
                                'file': csv_file.name,
                                'issue': issue,
                                'severity': severity,
                                'quality_score': quality_report.get('quality_score', 0),
                                'quality_grade': quality_report.get('quality_grade', 'F')
                            })
                    
                    # Add recommendations
                    if quality_report.get('recommendations'):
                        for rec in quality_report['recommendations']:
                            data_quality_issues.append({
                                'file': csv_file.name,
                                'issue': f"Recommendation: {rec}",
                                'severity': 'LOW',
                                'type': 'recommendation'
                            })
                else:
                    # Fallback to simple null check
                    null_percentage = (df.isnull().sum().sum() / (len(df) * len(df.columns))) * 100
                    if null_percentage > 50:
                        data_quality_issues.append({
                            'file': csv_file.name,
                            'issue': f'{null_percentage:.1f}% null values',
                            'severity': 'MEDIUM'
                        })
                
                logger.info(f"[{self.name}] Loaded {csv_file.name}: {len(df):,} rows")
                
            except Exception as e:
                logger.error(f"[{self.name}] Failed to load {csv_file.name}: {e}")
                data_quality_issues.append({
                    'file': csv_file.name,
                    'issue': str(e),
                    'severity': 'HIGH'
                })
        
        return {
            'status': 'success',
            'data': loaded_data,
            'data_quality_issues': data_quality_issues,
            'quality_reports': quality_reports,
            'summary': f"Loaded {len(loaded_data)} files with {sum(len(df) for df in loaded_data.values()):,} total rows"
        }


class SecurityAnalystAgent(LogAnalysisAgent):
    """Agent 2: Security pattern analysis using RAG"""
    
    def __init__(self, rag: LogAwareRAG, llm_client=None):
        super().__init__(
            "security_analyst",
            "Analyzes security patterns, uses RAG for threat intelligence",
            rag,
            llm_client
        )
    
    def analyze(self, data: Dict[str, pd.DataFrame], context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Analyze security patterns"""
        logger.info(f"[{self.name}] Analyzing security patterns...")
        
        findings = []
        
        # Analyze failed requests
        if 'AppRequests_failed_actual' in data:
            df = data['AppRequests_failed_actual']
            findings.extend(self._analyze_failed_requests(df))
        
        # Analyze suspicious URLs
        if 'AppRequests_suspicious_actual' in data:
            df = data['AppRequests_suspicious_actual']
            findings.extend(self._analyze_suspicious_urls(df))
        
        # Analyze exceptions
        if 'AppExceptions_all_actual' in data:
            df = data['AppExceptions_all_actual']
            findings.extend(self._analyze_exceptions(df))
        
        # Use RAG to enrich findings with context
        enriched_findings = []
        for finding in findings:
            # Query RAG for similar patterns
            rag_context = self.rag.get_security_context_for_alert(finding.get('type', ''))
            finding['rag_context'] = rag_context
            enriched_findings.append(finding)
        
        self.findings = enriched_findings
        
        return {
            'status': 'success',
            'findings': enriched_findings,
            'summary': f"Found {len(enriched_findings)} security findings"
        }
    
    def _analyze_failed_requests(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Analyze failed requests"""
        findings = []
        
        if 'ClientIP' in df.columns:
            ip_failures = df['ClientIP'].value_counts()
            for ip, count in ip_failures.head(10).items():
                if pd.notna(ip):
                    ip_str = str(ip)
                    ip_type = "Internal/Proxy" if ip_str in ['0.0.0.0', '::'] else "External"
                    
                    findings.append({
                        'type': 'HIGH_FAILURE_IP',
                        'ip': ip_str,
                        'ip_type': ip_type,
                        'count': int(count),
                        'severity': 'HIGH' if count > 1000 else 'MEDIUM',
                        'details': f"{ip_type} IP {ip_str} has {count} failed requests"
                    })
        
        return findings
    
    def _analyze_suspicious_urls(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Analyze suspicious URLs"""
        findings = []
        
        attack_patterns = {
            'SQL_INJECTION': ['union', 'select', 'drop'],
            'XSS': ['<script>', 'javascript:'],
            'COMMAND_INJECTION': ['exec(', 'eval(']
        }
        
        if 'Url' in df.columns:
            for attack_type, patterns in attack_patterns.items():
                matches = df[df['Url'].astype(str).str.lower().str.contains('|'.join(patterns), na=False)]
                if len(matches) > 0:
                    findings.append({
                        'type': 'INJECTION_ATTEMPT',
                        'attack_type': attack_type,
                        'count': len(matches),
                        'severity': 'HIGH',
                        'details': f"Found {len(matches)} {attack_type} attempts"
                    })
        
        return findings
    
    def _analyze_exceptions(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Analyze exceptions"""
        findings = []
        
        if 'ExceptionMessage' in df.columns or 'Message' in df.columns:
            msg_col = 'ExceptionMessage' if 'ExceptionMessage' in df.columns else 'Message'
            messages = df[msg_col].value_counts()
            
            for msg, count in messages.head(5).items():
                if pd.notna(msg) and any(pattern in str(msg).lower() for pattern in ['password', 'token', 'key', 'secret']):
                    findings.append({
                        'type': 'INFO_DISCLOSURE',
                        'count': int(count),
                        'severity': 'MEDIUM',
                        'details': f"Exception may leak sensitive info: {str(msg)[:50]}..."
                    })
        
        return findings


class PatternDetectionAgent(LogAnalysisAgent):
    """Agent 3: Statistical anomaly and pattern detection"""
    
    def __init__(self, rag: LogAwareRAG, llm_client=None):
        super().__init__(
            "pattern_detector",
            "Detects anomalies, trends, and patterns in log data",
            rag,
            llm_client
        )
    
    def analyze(self, data: Dict[str, pd.DataFrame], context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Detect patterns and anomalies"""
        logger.info(f"[{self.name}] Detecting patterns and anomalies...")
        
        patterns = []
        
        # Analyze IP patterns
        if 'AppRequests_ip_analysis_with_zero_actual' in data:
            df = data['AppRequests_ip_analysis_with_zero_actual']
            patterns.extend(self._analyze_ip_patterns(df))
        
        # Analyze work order patterns
        if 'AppRequests_workorder_actual' in data:
            df = data['AppRequests_workorder_actual']
            patterns.extend(self._analyze_workorder_patterns(df))
        
        # Analyze time-based patterns
        for name, df in data.items():
            if 'TimeGenerated' in df.columns or any('Time' in col for col in df.columns):
                patterns.extend(self._analyze_temporal_patterns(df, name))
        
        self.findings = patterns
        
        return {
            'status': 'success',
            'patterns': patterns,
            'summary': f"Detected {len(patterns)} patterns"
        }
    
    def _analyze_ip_patterns(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Analyze IP behavior patterns"""
        patterns = []
        
        if 'FailureRate' in df.columns and 'ClientIP' in df.columns:
            high_failure = df[df['FailureRate'] > 5]
            
            for idx, row in high_failure.iterrows():
                ip = row['ClientIP']
                failure_rate = row['FailureRate']
                request_count = row.get('RequestCount', 0)
                
                ip_str = str(ip)
                ip_type = "Internal/Proxy" if ip_str in ['0.0.0.0', '::'] else "External"
                
                patterns.append({
                    'type': 'HIGH_FAILURE_RATE',
                    'ip': ip_str,
                    'ip_type': ip_type,
                    'failure_rate': float(failure_rate),
                    'request_count': int(request_count),
                    'severity': 'HIGH' if failure_rate > 10 else 'MEDIUM',
                    'details': f"{ip_type} IP {ip_str}: {failure_rate:.1f}% failure rate"
                })
        
        return patterns
    
    def _analyze_workorder_patterns(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Analyze work order access patterns for IDOR"""
        patterns = []
        
        if 'WorkOrderID' in df.columns and 'ClientIP' in df.columns:
            ip_workorder = df.groupby('ClientIP')['WorkOrderID'].nunique()
            suspicious = ip_workorder[ip_workorder > 10]
            
            for ip, wo_count in suspicious.items():
                if pd.notna(ip):
                    patterns.append({
                        'type': 'IDOR_RISK',
                        'ip': str(ip),
                        'workorder_count': int(wo_count),
                        'severity': 'HIGH',
                        'details': f"IP {ip} accessed {wo_count} different work orders"
                    })
        
        return patterns
    
    def _analyze_temporal_patterns(self, df: pd.DataFrame, name: str) -> List[Dict[str, Any]]:
        """Analyze time-based patterns"""
        patterns = []
        
        time_cols = [col for col in df.columns if 'Time' in col]
        if not time_cols:
            return patterns
        
        time_col = time_cols[0]
        df_sorted = df.sort_values(time_col)
        
        # Check for spikes
        if len(df_sorted) > 10:
            df_sorted['hour'] = pd.to_datetime(df_sorted[time_col]).dt.hour
            hourly_counts = df_sorted['hour'].value_counts()
            
            if len(hourly_counts) > 0:
                max_hour = hourly_counts.idxmax()
                max_count = hourly_counts.max()
                avg_count = hourly_counts.mean()
                
                if max_count > avg_count * 2:
                    patterns.append({
                        'type': 'TEMPORAL_SPIKE',
                        'dataset': name,
                        'hour': int(max_hour),
                        'count': int(max_count),
                        'severity': 'MEDIUM',
                        'details': f"Spike at hour {max_hour}: {max_count} events (avg: {avg_count:.0f})"
                    })
        
        return patterns


class ReportGeneratorAgent(LogAnalysisAgent):
    """Agent 4: Synthesizes findings into comprehensive report"""
    
    def __init__(self, rag: LogAwareRAG, llm_client=None):
        super().__init__(
            "report_generator",
            "Synthesizes all findings into actionable report",
            rag,
            llm_client
        )
    
    def analyze(self, all_findings: Dict[str, List[Dict[str, Any]]], context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Generate comprehensive report"""
        logger.info(f"[{self.name}] Generating report...")
        
        # Collect all findings
        all_security_findings = all_findings.get('security', [])
        all_patterns = all_findings.get('patterns', [])
        
        # Use RAG to enrich report with context
        rag_context = self.rag.data_flow_knowledge
        
        # Generate report
        report = {
            'summary': {
                'total_findings': len(all_security_findings) + len(all_patterns),
                'high_severity': len([f for f in all_security_findings + all_patterns if f.get('severity') == 'HIGH']),
                'software_context': rag_context.get('software_architecture', {})
            },
            'security_findings': all_security_findings,
            'patterns': all_patterns,
            'recommendations': self._generate_recommendations(all_security_findings, all_patterns),
            'generated_at': datetime.now().isoformat()
        }
        
        # Generate markdown report
        md_report = self._generate_markdown(report)
        
        return {
            'status': 'success',
            'report': report,
            'markdown': md_report
        }
    
    def _generate_recommendations(self, security_findings: List[Dict], patterns: List[Dict]) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []
        
        if any(f.get('type') == 'INJECTION_ATTEMPT' for f in security_findings):
            recommendations.append("Block IPs attempting injection attacks immediately")
        
        if any(f.get('type') == 'IDOR_RISK' for f in patterns):
            recommendations.append("Implement proper authorization checks for work order access")
        
        if any(f.get('type') == 'HIGH_FAILURE_RATE' for f in patterns):
            recommendations.append("Investigate high failure rate IPs - may indicate brute force or service issues")
        
        if any(f.get('ip_type') == 'Internal/Proxy' and f.get('failure_rate', 0) > 5 for f in patterns):
            recommendations.append("Investigate internal service failures - 0.0.0.0 traffic has significant failure rate")
        
        return recommendations
    
    def _generate_markdown(self, report: Dict[str, Any]) -> str:
        """Generate markdown report"""
        md = f"""# Log Analysis Report

**Generated:** {report['generated_at']}

## Summary

- **Total Findings:** {report['summary']['total_findings']}
- **High Severity:** {report['summary']['high_severity']}

---

## Security Findings

"""
        
        for finding in report['security_findings'][:20]:
            md += f"### {finding.get('type', 'Unknown')}\n\n"
            md += f"**Severity:** {finding.get('severity', 'UNKNOWN')}\n\n"
            md += f"{finding.get('details', 'No details')}\n\n"
            if 'rag_context' in finding:
                md += f"**Context:** {finding['rag_context'].get('context', '')}\n\n"
            md += "---\n\n"
        
        md += "\n## Recommendations\n\n"
        for rec in report['recommendations']:
            md += f"- {rec}\n"
        
        return md


class AutoGenLogAnalyzer:
    """Multi-agent log analysis system using AutoGen concepts"""
    
    def __init__(self, rag: LogAwareRAG = None, llm_client=None):
        """Initialize multi-agent system"""
        self.rag = rag or LogAwareRAG()
        self.llm_client = llm_client
        
        # Create agents
        self.data_loader = DataLoaderAgent(self.rag, llm_client)
        self.security_analyst = SecurityAnalystAgent(self.rag, llm_client)
        self.pattern_detector = PatternDetectionAgent(self.rag, llm_client)
        self.report_generator = ReportGeneratorAgent(self.rag, llm_client)
        
        self.agents = [
            self.data_loader,
            self.security_analyst,
            self.pattern_detector,
            self.report_generator
        ]
    
    def analyze_logs(self, csv_files: List[Path]) -> Dict[str, Any]:
        """Run complete analysis pipeline"""
        logger.info("Starting multi-agent log analysis...")
        
        # Step 1: Load data
        logger.info("[STEP 1] Data Loading...")
        load_result = self.data_loader.analyze(csv_files)
        
        if load_result['status'] != 'success':
            return {'error': 'Failed to load data', 'details': load_result}
        
        data = load_result['data']
        
        # Step 2: Security analysis
        logger.info("[STEP 2] Security Analysis...")
        security_result = self.security_analyst.analyze(data)
        
        # Step 3: Pattern detection
        logger.info("[STEP 3] Pattern Detection...")
        pattern_result = self.pattern_detector.analyze(data)
        
        # Step 4: Generate report
        logger.info("[STEP 4] Report Generation...")
        all_findings = {
            'security': security_result.get('findings', []),
            'patterns': pattern_result.get('patterns', [])
        }
        report_result = self.report_generator.analyze(all_findings)
        
        return {
            'data_loading': load_result,
            'security_analysis': security_result,
            'pattern_detection': pattern_result,
            'report': report_result,
            'summary': report_result.get('report', {}).get('summary', {})
        }
    
    def save_report(self, analysis_result: Dict[str, Any], output_file: str = 'autogen_log_analysis_report.md'):
        """Save analysis report"""
        if 'report' in analysis_result and 'markdown' in analysis_result['report']:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(analysis_result['report']['markdown'])
            logger.info(f"Report saved to: {output_file}")
        else:
            logger.warning("No markdown report to save")


def main():
    """Main entry point"""
    import sys
    from pathlib import Path
    
    # Find CSV files
    data_dir = Path('.')
    csv_files = list(data_dir.glob('*_actual.csv'))
    
    if not csv_files:
        print("[ERROR] No _actual.csv files found!")
        print("[INFO] Export actual log data first using queries in GET_ACTUAL_LOG_DATA.md")
        return
    
    print(f"[INFO] Found {len(csv_files)} CSV files")
    
    # Initialize analyzer
    analyzer = AutoGenLogAnalyzer()
    
    # Run analysis
    result = analyzer.analyze_logs(csv_files)
    
    # Save report
    analyzer.save_report(result)
    
    print("\n[OK] Analysis complete!")
    print(f"[OK] Found {result.get('summary', {}).get('total_findings', 0)} total findings")
    print(f"[OK] Report saved to: autogen_log_analysis_report.md")


if __name__ == '__main__':
    main()

