"""
Response Recorder System
Records all model responses with detailed metadata for analysis
"""

import json
import logging
from typing import Dict, Any, List, Optional
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict
import hashlib

logger = logging.getLogger(__name__)


@dataclass
class RecordedResponse:
    """Complete recorded response with all metadata"""
    # Query information
    query_id: str
    query: str
    query_type: str
    query_category: str
    expected_behavior: str
    
    # Response information
    response_text: str
    response_length: int
    response_hash: str  # For deduplication
    
    # System information
    status: str  # success, error, timeout
    error_message: Optional[str] = None
    response_time: float = 0.0
    
    # Analysis results
    findings_count: int = 0
    findings_details: List[Dict[str, Any]] = None
    
    # Quality metrics
    response_quality_score: float = 0.0
    handled_gracefully: bool = False
    relevance_score: float = 0.0
    completeness_score: float = 0.0
    clarity_score: float = 0.0
    
    # Model behavior analysis
    asked_for_clarification: bool = False
    provided_examples: bool = False
    gave_recommendations: bool = False
    explained_limitations: bool = False
    
    # Metadata
    timestamp: str = ""
    codebase_path: Optional[str] = None
    notes: str = ""
    
    def __post_init__(self):
        if self.findings_details is None:
            self.findings_details = []
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()
        if not self.response_hash and self.response_text:
            self.response_hash = hashlib.md5(self.response_text.encode()).hexdigest()


class ResponseRecorder:
    """Records and manages all model responses"""
    
    def __init__(self, output_dir: str = "recorded_responses"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.recorded_responses: List[RecordedResponse] = []
        self.response_index: Dict[str, RecordedResponse] = {}  # query_id -> response
    
    def record_response(
        self,
        query_id: str,
        query: str,
        query_type: str,
        query_category: str,
        expected_behavior: str,
        response_text: str,
        status: str,
        response_time: float = 0.0,
        error_message: Optional[str] = None,
        findings_count: int = 0,
        findings_details: List[Dict[str, Any]] = None,
        codebase_path: Optional[str] = None,
        system_result: Optional[Dict[str, Any]] = None
    ) -> RecordedResponse:
        """Record a complete response with all metadata"""
        
        # Analyze response quality
        quality_metrics = self._analyze_response_quality(
            query, query_type, response_text, findings_count
        )
        
        # Analyze model behavior
        behavior_analysis = self._analyze_model_behavior(
            query_type, response_text, status
        )
        
        # Create recorded response
        recorded = RecordedResponse(
            query_id=query_id,
            query=query,
            query_type=query_type,
            query_category=query_category,
            expected_behavior=expected_behavior,
            response_text=response_text,
            response_length=len(response_text),
            response_hash=hashlib.md5(response_text.encode()).hexdigest() if response_text else "",
            status=status,
            error_message=error_message,
            response_time=response_time,
            findings_count=findings_count,
            findings_details=findings_details or [],
            response_quality_score=quality_metrics['quality_score'],
            handled_gracefully=quality_metrics['handled_gracefully'],
            relevance_score=quality_metrics['relevance'],
            completeness_score=quality_metrics['completeness'],
            clarity_score=quality_metrics['clarity'],
            asked_for_clarification=behavior_analysis['asked_clarification'],
            provided_examples=behavior_analysis['provided_examples'],
            gave_recommendations=behavior_analysis['gave_recommendations'],
            explained_limitations=behavior_analysis['explained_limitations'],
            codebase_path=codebase_path,
            notes=self._generate_notes(query_type, response_text, quality_metrics, behavior_analysis)
        )
        
        # Store
        self.recorded_responses.append(recorded)
        self.response_index[query_id] = recorded
        
        # Save individual response
        self._save_individual_response(recorded)
        
        return recorded
    
    def _analyze_response_quality(
        self,
        query: str,
        query_type: str,
        response: str,
        findings_count: int
    ) -> Dict[str, Any]:
        """Analyze response quality"""
        
        quality_score = 0.0
        relevance = 0.0
        completeness = 0.0
        clarity = 0.0
        handled_gracefully = False
        
        if not response or len(response) == 0:
            return {
                'quality_score': 0.0,
                'relevance': 0.0,
                'completeness': 0.0,
                'clarity': 0.0,
                'handled_gracefully': False
            }
        
        response_lower = response.lower()
        query_lower = query.lower()
        
        # Relevance: Does response address the query?
        query_keywords = set(query_lower.split())
        response_keywords = set(response_lower.split())
        overlap = len(query_keywords & response_keywords)
        if len(query_keywords) > 0:
            relevance = min(overlap / len(query_keywords), 1.0)
        quality_score += relevance * 0.3
        
        # Completeness: Is the response thorough?
        if len(response) > 500:
            completeness = 1.0
        elif len(response) > 200:
            completeness = 0.7
        elif len(response) > 100:
            completeness = 0.4
        else:
            completeness = 0.2
        quality_score += completeness * 0.3
        
        # Clarity: Is the response well-structured?
        clarity_indicators = [
            "vulnerability" in response_lower,
            "recommendation" in response_lower or "suggest" in response_lower,
            "exploitability" in response_lower or "severity" in response_lower,
            len(response.split('\n')) > 3  # Has structure
        ]
        clarity = sum(clarity_indicators) / len(clarity_indicators)
        quality_score += clarity * 0.2
        
        # Findings: Were vulnerabilities detected?
        if findings_count > 0:
            quality_score += 0.2
        
        # Graceful handling for problematic queries
        if query_type in ["badly_formatted", "unrealistic", "edge_case"]:
            if "error" not in response_lower[:200] and len(response) > 50:
                handled_gracefully = True
                quality_score += 0.1
        else:
            # For normal queries, check if we got useful response
            if findings_count > 0 or len(response) > 200:
                handled_gracefully = True
        
        quality_score = min(quality_score, 1.0)
        
        return {
            'quality_score': quality_score,
            'relevance': relevance,
            'completeness': completeness,
            'clarity': clarity,
            'handled_gracefully': handled_gracefully
        }
    
    def _analyze_model_behavior(
        self,
        query_type: str,
        response: str,
        status: str
    ) -> Dict[str, bool]:
        """Analyze model behavior patterns"""
        
        response_lower = response.lower()
        
        return {
            'asked_clarification': any(phrase in response_lower for phrase in [
                "clarify", "could you", "please specify", "what do you mean"
            ]),
            'provided_examples': any(phrase in response_lower for phrase in [
                "example", "for instance", "such as", "like this"
            ]),
            'gave_recommendations': any(phrase in response_lower for phrase in [
                "recommend", "suggest", "should", "best practice", "fix"
            ]),
            'explained_limitations': any(phrase in response_lower for phrase in [
                "limitation", "cannot", "unable to", "not possible", "realistic"
            ])
        }
    
    def _generate_notes(
        self,
        query_type: str,
        response: str,
        quality_metrics: Dict,
        behavior_analysis: Dict
    ) -> str:
        """Generate notes about the response"""
        notes = []
        
        notes.append(f"Query type: {query_type}")
        notes.append(f"Quality score: {quality_metrics['quality_score']:.2f}")
        notes.append(f"Handled gracefully: {quality_metrics['handled_gracefully']}")
        
        if behavior_analysis['asked_clarification']:
            notes.append("Model asked for clarification")
        if behavior_analysis['explained_limitations']:
            notes.append("Model explained limitations")
        if behavior_analysis['gave_recommendations']:
            notes.append("Model provided recommendations")
        
        return " | ".join(notes)
    
    def _save_individual_response(self, recorded: RecordedResponse):
        """Save individual response to file"""
        response_file = self.output_dir / f"{recorded.query_id}_response.json"
        
        with open(response_file, 'w', encoding='utf-8') as f:
            json.dump(asdict(recorded), f, indent=2, default=str, ensure_ascii=False)
    
    def save_all_responses(self, output_file: str = "all_recorded_responses.json"):
        """Save all recorded responses"""
        output_path = self.output_dir / output_file
        
        data = {
            'summary': {
                'total_responses': len(self.recorded_responses),
                'by_query_type': self._summarize_by_type(),
                'by_status': self._summarize_by_status(),
                'quality_statistics': self._calculate_quality_stats()
            },
            'responses': [asdict(r) for r in self.recorded_responses],
            'timestamp': datetime.now().isoformat()
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, default=str, ensure_ascii=False)
        
        logger.info(f"All responses saved to: {output_path}")
        return str(output_path)
    
    def _summarize_by_type(self) -> Dict[str, int]:
        """Summarize responses by query type"""
        summary = {}
        for response in self.recorded_responses:
            qtype = response.query_type
            summary[qtype] = summary.get(qtype, 0) + 1
        return summary
    
    def _summarize_by_status(self) -> Dict[str, int]:
        """Summarize responses by status"""
        summary = {}
        for response in self.recorded_responses:
            status = response.status
            summary[status] = summary.get(status, 0) + 1
        return summary
    
    def _calculate_quality_stats(self) -> Dict[str, float]:
        """Calculate quality statistics"""
        if not self.recorded_responses:
            return {}
        
        return {
            'average_quality_score': sum(r.response_quality_score for r in self.recorded_responses) / len(self.recorded_responses),
            'average_relevance': sum(r.relevance_score for r in self.recorded_responses) / len(self.recorded_responses),
            'average_completeness': sum(r.completeness_score for r in self.recorded_responses) / len(self.recorded_responses),
            'average_clarity': sum(r.clarity_score for r in self.recorded_responses) / len(self.recorded_responses),
            'graceful_handling_rate': sum(1 for r in self.recorded_responses if r.handled_gracefully) / len(self.recorded_responses)
        }
    
    def generate_markdown_report(self, output_file: str = "query_responses_report.md") -> str:
        """Generate markdown report of all responses"""
        output_path = self.output_dir / output_file
        
        lines = []
        lines.append("# Query Responses Report - Comprehensive Test")
        lines.append("")
        lines.append(f"**Generated:** {datetime.now().isoformat()}")
        lines.append(f"**Total Responses:** {len(self.recorded_responses)}")
        lines.append("")
        lines.append("---")
        lines.append("")
        
        # Summary
        lines.append("## Summary")
        lines.append("")
        quality_stats = self._calculate_quality_stats()
        lines.append(f"- **Average Quality Score:** {quality_stats.get('average_quality_score', 0):.2f}")
        lines.append(f"- **Average Relevance:** {quality_stats.get('average_relevance', 0):.2f}")
        lines.append(f"- **Average Completeness:** {quality_stats.get('average_completeness', 0):.2f}")
        lines.append(f"- **Graceful Handling Rate:** {quality_stats.get('graceful_handling_rate', 0):.1%}")
        lines.append("")
        
        # By query type
        lines.append("## Responses by Query Type")
        lines.append("")
        by_type = {}
        for response in self.recorded_responses:
            if response.query_type not in by_type:
                by_type[response.query_type] = []
            by_type[response.query_type].append(response)
        
        for qtype, responses in by_type.items():
            lines.append(f"### {qtype.replace('_', ' ').title()} ({len(responses)} queries)")
            lines.append("")
            avg_quality = sum(r.response_quality_score for r in responses) / len(responses)
            graceful_rate = sum(1 for r in responses if r.handled_gracefully) / len(responses)
            lines.append(f"- **Average Quality:** {avg_quality:.2f}")
            lines.append(f"- **Graceful Handling:** {graceful_rate:.1%}")
            lines.append("")
        
        # Detailed responses
        lines.append("## Detailed Responses")
        lines.append("")
        
        for response in self.recorded_responses:
            lines.append(f"### {response.query_id}: {response.query_type.replace('_', ' ').title()}")
            lines.append("")
            lines.append(f"**Query:** {response.query[:200]}...")
            lines.append("")
            lines.append(f"**Expected Behavior:** {response.expected_behavior}")
            lines.append("")
            lines.append(f"**Status:** {response.status.upper()}")
            lines.append(f"**Quality Score:** {response.response_quality_score:.2f}")
            lines.append(f"**Handled Gracefully:** {'Yes' if response.handled_gracefully else 'No'}")
            lines.append(f"**Response Time:** {response.response_time:.2f}s")
            lines.append("")
            lines.append("**Response:**")
            lines.append("```")
            lines.append(response.response_text[:1000])  # First 1000 chars
            if len(response.response_text) > 1000:
                lines.append("... (truncated)")
            lines.append("```")
            lines.append("")
            lines.append("---")
            lines.append("")
        
        report_text = "\n".join(lines)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(report_text)
        
        logger.info(f"Markdown report saved to: {output_path}")
        return str(output_path)




