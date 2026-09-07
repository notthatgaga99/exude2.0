"""
Multi-Source RAG System
Queries multiple sources dynamically (like flight booking queries multiple airlines)
Correlates with code AST and logs for context-aware retrieval
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path

from holistic_security.dynamic_source_selector import DynamicSourceSelector, SourceRegistry
from holistic_security.breach_based_correlation import BreachBasedCorrelationEngine
from holistic_security.direct_log_feed_integration import (
    DirectLogFeedIntegrator, APIQueryStrategy, LogSourceType
)

logger = logging.getLogger(__name__)


class MultiSourceRAGSystem:
    """
    RAG system that queries multiple sources dynamically
    
    Like flight booking:
    1. User query: "Book flight to Thailand"
    2. Query multiple airlines/booking sites
    3. Compare prices, availability
    4. Select best option
    5. Book
    
    This system:
    1. User query: "Is this SQL injection exploitable?"
    2. Query multiple sources (OSV, NVD, GitHub, Azure Logs)
    3. Compare coverage, recency, reliability
    4. Select best sources
    5. Retrieve context
    6. Correlate with code AST + logs
    7. Return adjusted severity
    """
    
    def __init__(self, config: Dict = None):
        """Initialize multi-source RAG system"""
        self.config = config or {}
        self.selector = DynamicSourceSelector()
        self.source_registry = SourceRegistry()
        
        # Security news analyzer for dynamic learning (optional)
        try:
            from holistic_security.security_news_analyzer import SecurityNewsAnalyzer
            self.news_analyzer = SecurityNewsAnalyzer()
            logger.info("Security news analyzer initialized for dynamic learning")
        except Exception as e:
            logger.warning(f"Security news analyzer not available: {e}")
            self.news_analyzer = None
        
        # External source manager (all free, open source APIs)
        from holistic_security.external_source_apis import ExternalSourceManager
        self.external_sources = ExternalSourceManager()
        
        # Breach-based correlation engine (with dynamic learning)
        from holistic_security.breach_based_correlation import BreachBasedCorrelationEngine
        self.correlation_engine = BreachBasedCorrelationEngine(enable_dynamic_learning=True)
        
        # Direct log feed integrator (for Azure logs like external APIs)
        self.log_integrator = DirectLogFeedIntegrator()
        
        # API query strategy (determines which APIs to query)
        self.api_strategy = APIQueryStrategy()
        
        # Source query handlers
        self.query_handlers = {
            'osv': self._query_osv_api,
            'nvd': self._query_nvd_api,
            'github': self._query_github_advisories,
            'owasp': self._query_owasp,
            'azure_logs': self._query_azure_logs
        }
    
    def retrieve_context(
        self,
        query: str,
        code_ast: Optional[Dict] = None,
        logs: Optional[List[Dict]] = None,
        max_sources: int = 3
    ) -> Dict[str, Any]:
        """
        Retrieve context from multiple sources dynamically
        
        Args:
            query: Security query
            code_ast: Code AST representation (optional)
            logs: Log entries (optional)
            max_sources: Maximum sources to query
        
        Returns:
            Consolidated context with correlations
        """
        logger.info(f"Retrieving context for query: {query[:100]}...")
        
        # Step 1: Select best sources
        requirements = {
            'has_code_ast': code_ast is not None,
            'has_logs': logs is not None,
            'has_azure_logs_access': False  # Can be set if access available
        }
        
        selected_sources = self.selector.select_sources(
            query, 
            requirements, 
            max_sources=max_sources
        )
        
        logger.info(f"Selected sources: {selected_sources}")
        
        # Step 2: Query each selected source
        source_results = {}
        for source_id in selected_sources:
            try:
                source_info = self.source_registry.get_source(source_id)
                if source_info and source_id in self.query_handlers:
                    handler = self.query_handlers[source_id]
                    results = handler(query, code_ast, logs)
                    source_results[source_id] = {
                        'source': source_info.name,
                        'results': results,
                        'count': len(results) if isinstance(results, list) else 1
                    }
                    logger.info(f"Queried {source_info.name}: {source_results[source_id]['count']} results")
            except Exception as e:
                logger.error(f"Error querying {source_id}: {e}")
                source_results[source_id] = {
                    'source': source_id,
                    'results': [],
                    'error': str(e)
                }
        
        # Step 3: Consolidate results from all sources
        consolidated = self._consolidate_results(source_results, query)
        
        # Step 4: Correlate with code AST and logs (if available)
        if code_ast or logs:
            correlated = self._correlate_with_code_logs(
                consolidated, 
                code_ast, 
                logs
            )
            consolidated['correlations'] = correlated
        
        return consolidated
    
    def _query_osv_api(self, query: str, code_ast: Optional[Dict], logs: Optional[List]) -> List[Dict]:
        """Query OSV API (Free, Open Source, No Auth Required)"""
        logger.info("Querying OSV API (free, open source)...")
        
        try:
            # Extract package name or CVE from query
            package = self._extract_package_from_query(query)
            cve_id = self._extract_cve_from_query(query)
            
            # Query OSV API
            results = self.external_sources.osv.query(
                package_name=package,
                cve_id=cve_id
            )
            
            # Format results
            formatted = []
            for vuln in results:
                formatted.append({
                    'source': 'OSV API',
                    'type': 'vulnerability',
                    'id': vuln.get('id', ''),
                    'summary': vuln.get('summary', ''),
                    'severity': self._parse_osv_severity(vuln),
                    'affected_packages': self._extract_packages(vuln),
                    'url': f"https://osv.dev/vulnerability/{vuln.get('id', '')}"
                })
            
            return formatted
        except Exception as e:
            logger.error(f"OSV API query error: {e}")
            return []
    
    def _query_nvd_api(self, query: str, code_ast: Optional[Dict], logs: Optional[List]) -> List[Dict]:
        """Query NVD API (Free, Open Source, Optional API Key)"""
        logger.info("Querying NVD API (free, open source)...")
        
        try:
            # Extract CVE ID or keyword from query
            cve_id = self._extract_cve_from_query(query)
            keyword = query if not cve_id else None
            
            # Query NVD API
            results = self.external_sources.nvd.query(
                cve_id=cve_id,
                keyword=keyword
            )
            
            # Format results
            formatted = []
            for vuln_data in results:
                cve = vuln_data.get('cve', {})
                cve_id = cve.get('id', '')
                
                # Get CVSS score
                metrics = cve.get('metrics', {})
                cvss_v3 = metrics.get('cvssMetricV31', [{}])[0] if metrics.get('cvssMetricV31') else {}
                cvss_score = cvss_v3.get('cvssData', {}).get('baseScore', 0)
                severity = cvss_v3.get('cvssData', {}).get('baseSeverity', 'MEDIUM')
                
                formatted.append({
                    'source': 'NVD',
                    'type': 'cve',
                    'id': cve_id,
                    'cvss_score': cvss_score,
                    'severity': severity,
                    'description': cve.get('descriptions', [{}])[0].get('value', ''),
                    'url': f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                })
            
            return formatted
        except Exception as e:
            logger.error(f"NVD API query error: {e}")
            return []
    
    def _query_github_advisories(self, query: str, code_ast: Optional[Dict], logs: Optional[List]) -> List[Dict]:
        """Query GitHub Security Advisories (Free, Public API)"""
        logger.info("Querying GitHub Advisories (free, public API)...")
        
        try:
            # Extract package or CVE from query
            package = self._extract_package_from_query(query)
            cve_id = self._extract_cve_from_query(query)
            
            # Query GitHub Advisories API
            results = self.external_sources.github.query(
                package=package,
                cve_id=cve_id
            )
            
            # Format results
            formatted = []
            for advisory in results:
                formatted.append({
                    'source': 'GitHub',
                    'type': 'advisory',
                    'package': advisory.get('package', {}).get('name', ''),
                    'severity': advisory.get('severity', 'MEDIUM'),
                    'summary': advisory.get('summary', ''),
                    'url': advisory.get('html_url', '')
                })
            
            return formatted
        except Exception as e:
            logger.error(f"GitHub Advisories API query error: {e}")
            return []
    
    def _query_owasp(self, query: str, code_ast: Optional[Dict], logs: Optional[List]) -> List[Dict]:
        """Query OWASP Knowledge Base (Free, Open Source)"""
        logger.info("Querying OWASP (free, open source knowledge base)...")
        
        try:
            # Query OWASP knowledge base
            results = self.external_sources.owasp.query(vulnerability_type=query)
            
            # Format results
            formatted = []
            for item in results:
                formatted.append({
                    'source': 'OWASP',
                    'type': 'knowledge',
                    'category': item.get('category', ''),
                    'name': item.get('name', ''),
                    'severity': item.get('severity', 'MEDIUM'),
                    'description': item.get('description', ''),
                    'guidance': item.get('owasp_guidance', '')
                })
            
            return formatted
        except Exception as e:
            logger.error(f"OWASP query error: {e}")
            return []
    
    def _extract_package_from_query(self, query: str) -> Optional[str]:
        """Extract package name from query"""
        # Simple extraction - can be enhanced
        import re
        # Look for common package patterns
        patterns = [
            r'package[:\s]+([a-zA-Z0-9_-]+)',
            r'library[:\s]+([a-zA-Z0-9_-]+)',
            r'\b(flask|django|requests|sqlalchemy|numpy|pandas)\b'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, query, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
    
    def _extract_cve_from_query(self, query: str) -> Optional[str]:
        """Extract CVE ID from query"""
        import re
        match = re.search(r'CVE-\d{4}-\d{4,}', query, re.IGNORECASE)
        return match.group(0) if match else None
    
    def _parse_osv_severity(self, vuln: Dict) -> str:
        """Parse severity from OSV vulnerability"""
        # OSV uses database_specific severity
        db_specific = vuln.get('database_specific', {})
        severity = db_specific.get('severity', 'MEDIUM')
        return severity.upper() if isinstance(severity, str) else 'MEDIUM'
    
    def _extract_packages(self, vuln: Dict) -> List[str]:
        """Extract affected packages from OSV vulnerability"""
        affected = vuln.get('affected', [])
        packages = []
        for item in affected:
            package = item.get('package', {})
            if package:
                packages.append(package.get('name', ''))
        return packages
    
    def _query_azure_logs(self, query: str, code_ast: Optional[Dict], logs: Optional[List]) -> List[Dict]:
        """
        Query Azure Log Analytics directly from source (like external APIs)
        
        Strategy:
        1. Try direct API access first (like OSV/NVD APIs)
        2. If not available, use provided CSV logs
        3. Assess log quality
        """
        logger.info("Querying Azure Logs directly from source...")
        
        # Step 1: Try direct Azure API access (like external APIs)
        if self.log_integrator.azure_connector and self.log_integrator.azure_connector.connected:
            try:
                # Determine which log types to query based on query content
                log_types = self._determine_log_types(query)
                
                # Query directly from Azure (like querying OSV/NVD)
                direct_logs = self.log_integrator.query_multiple_log_types(
                    log_types=log_types,
                    query=self._extract_kql_filters(query),
                    time_range={"hours": 24}
                )
                
                # Flatten results
                all_logs = []
                for log_type, type_logs in direct_logs.items():
                    all_logs.extend(type_logs)
                
                if all_logs:
                    logger.info(f"Retrieved {len(all_logs)} logs directly from Azure API")
                    # Assess quality
                    quality = self.log_integrator.assess_log_quality(
                        all_logs, 
                        LogSourceType.AZURE_LOG_ANALYTICS
                    )
                    logger.info(f"Log quality score: {quality.overall_score:.2f}")
                    return all_logs[:50]  # Return top 50
                    
            except Exception as e:
                logger.warning(f"Direct Azure API query failed: {e}. Falling back to CSV logs.")
        
        # Step 2: Fallback to provided CSV logs
        if logs:
            relevant_logs = self._filter_relevant_logs(query, logs)
            # Assess quality of CSV logs
            quality = self.log_integrator.assess_log_quality(
                relevant_logs,
                LogSourceType.CSV_DUMP
            )
            logger.info(f"CSV log quality score: {quality.overall_score:.2f}")
            return relevant_logs[:50]
        
        return []
    
    def _determine_log_types(self, query: str) -> List[str]:
        """Determine which log types to query based on query content"""
        query_lower = query.lower()
        log_types = []
        
        # Security events
        if any(kw in query_lower for kw in ["security", "threat", "attack", "vulnerability"]):
            log_types.extend(["SecurityEvent", "SecurityAlert", "AADRiskEvents"])
        
        # Sign-in events
        if any(kw in query_lower for kw in ["login", "signin", "authentication", "access"]):
            log_types.extend(["SigninLogs", "AuditLogs"])
        
        # Application logs
        if any(kw in query_lower for kw in ["app", "application", "http", "request"]):
            log_types.extend(["AppServiceHTTPLogs", "AppServiceAppLogs"])
        
        # Network logs
        if any(kw in query_lower for kw in ["network", "firewall", "traffic"]):
            log_types.extend(["ApplicationGatewayFirewallLog", "AZFWNetworkRule"])
        
        # Default: security events
        if not log_types:
            log_types = ["SecurityEvent", "SecurityAlert"]
        
        return log_types[:5]  # Limit to 5 types
    
    def _extract_kql_filters(self, query: str) -> str:
        """Extract KQL filter conditions from query"""
        # Simple keyword extraction for KQL
        # Can be enhanced with NLP
        filters = []
        
        if "error" in query.lower():
            filters.append("| where Severity == 'Error' or logLevel_s == 'Error'")
        
        if "critical" in query.lower():
            filters.append("| where Severity == 'Critical' or logLevel_s == 'Critical'")
        
        return "\n".join(filters)
    
    def _filter_relevant_logs(self, query: str, logs: List[Dict]) -> List[Dict]:
        """Filter logs relevant to query"""
        query_lower = query.lower()
        relevant = []
        
        for log in logs:
            log_text = str(log).lower()
            if any(keyword in log_text for keyword in query_lower.split()):
                relevant.append(log)
        
        return relevant
    
    def _consolidate_results(self, source_results: Dict, query: str) -> Dict:
        """Consolidate results from multiple sources"""
        consolidated = {
            'query': query,
            'sources_queried': list(source_results.keys()),
            'total_results': 0,
            'results_by_source': {},
            'best_result': None,
            'consolidated_summary': ''
        }
        
        all_results = []
        for source_id, source_data in source_results.items():
            results = source_data.get('results', [])
            consolidated['results_by_source'][source_id] = {
                'source': source_data.get('source', source_id),
                'count': len(results),
                'results': results
            }
            all_results.extend(results)
            consolidated['total_results'] += len(results)
        
        # Select "best" result (most relevant, highest severity, most recent)
        if all_results:
            consolidated['best_result'] = self._select_best_result(all_results, query)
        
        # Generate consolidated summary
        consolidated['consolidated_summary'] = self._generate_summary(source_results, query)
        
        return consolidated
    
    def _select_best_result(self, results: List[Dict], query: str) -> Optional[Dict]:
        """Select best result from all sources (like selecting best flight deal)"""
        if not results:
            return None
        
        # Score each result
        scored_results = []
        for result in results:
            score = 0
            
            # Relevance score (how well does it match query?)
            if query.lower() in str(result).lower():
                score += 10
            
            # Severity score (higher severity = more important)
            severity = result.get('severity', '').upper()
            if severity == 'CRITICAL':
                score += 20
            elif severity == 'HIGH':
                score += 15
            elif severity == 'MEDIUM':
                score += 10
            
            # Source reliability score
            source = result.get('source', '')
            if 'NVD' in source:
                score += 5
            elif 'OSV' in source:
                score += 4
            
            scored_results.append((score, result))
        
        # Return highest scored result
        scored_results.sort(key=lambda x: x[0], reverse=True)
        return scored_results[0][1] if scored_results else None
    
    def _generate_summary(self, source_results: Dict, query: str) -> str:
        """Generate consolidated summary from all sources"""
        summary_parts = []
        
        for source_id, source_data in source_results.items():
            source_name = source_data.get('source', source_id)
            count = source_data.get('count', 0)
            
            if count > 0:
                summary_parts.append(f"{source_name}: {count} result(s)")
        
        if summary_parts:
            return f"Found information from: {', '.join(summary_parts)}"
        else:
            return "No results found from queried sources"
    
    def _correlate_with_code_logs(
        self,
        consolidated: Dict,
        code_ast: Optional[Dict],
        logs: Optional[List]
    ) -> Dict:
        """Correlate consolidated results with code AST and logs"""
        correlations = {
            'code_correlations': [],
            'log_correlations': [],
            'adjusted_severities': []
        }
        
        # For each result, correlate with code and logs
        for source_id, source_data in consolidated.get('results_by_source', {}).items():
            results = source_data.get('results', [])
            
            for result in results:
                # Create alert-like structure for correlation
                alert = {
                    'type': result.get('type', 'unknown'),
                    'severity': result.get('severity', 'MEDIUM'),
                    'description': result.get('summary', result.get('description', ''))
                }
                
                # Correlate
                # Get dynamic adjustments from security news (if available)
                dynamic_adjustments = None
                if self.news_analyzer:
                    try:
                        dynamic_adjustments = self.news_analyzer.get_weight_adjustments()
                    except Exception as e:
                        logger.debug(f"Could not get dynamic adjustments: {e}")
                
                # Correlate with code and logs (BIDIRECTIONAL adjustment)
                correlation = self.correlation_engine.correlate_and_adjust(
                    alert=alert,
                    code_ast=code_ast,
                    logs=logs,
                    dynamic_adjustments=dynamic_adjustments
                )
                
                if correlation['severity_change'] != "No change":
                    correlations['adjusted_severities'].append({
                        'original': correlation['original_severity'],
                        'adjusted': correlation['adjusted_severity'],
                        'reasoning': correlation['reasoning'],
                        'source': source_id
                    })
        
        return correlations


def main():
    """Test multi-source RAG system"""
    rag = MultiSourceRAGSystem()
    
    query = "SQL injection vulnerability in Flask application"
    
    # Mock code AST
    code_ast = {
        'files': [{
            'file_path': 'api/auth.py',
            'ast_representation': []
        }]
    }
    
    # Mock logs
    logs = [
        {'Message': 'SQL error: union select'},
        {'Message': 'Failed login attempt'}
    ]
    
    # Retrieve context
    context = rag.retrieve_context(query, code_ast, logs)
    
    print("Query:", query)
    print("Sources Queried:", context['sources_queried'])
    print("Total Results:", context['total_results'])
    print("Summary:", context['consolidated_summary'])
    
    if context.get('correlations'):
        print("\nCorrelations:")
        for adj in context['correlations'].get('adjusted_severities', []):
            print(f"  {adj['source']}: {adj['original']} → {adj['adjusted']}")
            for reason in adj['reasoning']:
                print(f"    - {reason}")


if __name__ == "__main__":
    main()

