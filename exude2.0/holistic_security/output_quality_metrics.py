"""
Output Quality Metrics System
Comprehensive metrics to evaluate LLM response quality
Design choices justified for security analysis use case
"""

import logging
import re
from typing import Dict, List, Any, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class OutputMetrics:
    """Output quality metrics."""
    # Content Quality
    relevance: float
    completeness: float
    accuracy: float
    coherence: float
    
    # Technical Quality
    technical_depth: float
    security_awareness: float
    code_understanding: float
    
    # Actionability
    actionability: float
    specificity: float
    clarity: float
    
    # Structure Quality
    organization: float
    justification_present: float
    sources_cited: float
    
    # Efficiency (for vulnerability detection)
    precision: float
    recall: float
    f1_score: float
    
    # Overall
    overall_score: float


class OutputQualityEvaluator:
    """
    Evaluates LLM output quality with comprehensive metrics
    
    Design Choices:
    1. Multiple metric categories (content, technical, actionability, structure, efficiency)
    2. Weighted scoring (more important metrics weighted higher)
    3. Security-specific metrics (security awareness, code understanding)
    4. Efficiency metrics (precision, recall, F1) for vulnerability detection
    """
    
    def __init__(self):
        """Initialize output quality evaluator."""
        # Security-specific keywords
        self.security_keywords = [
            "vulnerability", "exploit", "injection", "xss", "csrf", "sql injection",
            "authentication", "authorization", "sanitize", "validate", "parameterized",
            "cve", "cwe", "owasp", "security", "risk", "threat", "mitigation"
        ]
        
        # Technical depth indicators
        self.technical_indicators = [
            "because", "reason", "approach", "method", "analysis", "pattern",
            "architecture", "implementation", "design", "mechanism", "flow"
        ]
        
        # Actionability indicators
        self.actionable_indicators = [
            "should", "recommend", "use", "implement", "fix", "update", "change",
            "replace", "avoid", "prefer", "do not", "never", "always"
        ]
        
        # Structure indicators
        self.structure_indicators = [
            "##", "###", "**", "-", "*", "1.", "2.", "3.",
            "summary", "analysis", "recommendation", "conclusion"
        ]
    
    def evaluate_output(
        self,
        response: str,
        query: str,
        expected_findings: Optional[List[Dict[str, Any]]] = None,
        category: str = "general"
    ) -> OutputMetrics:
        """
        Evaluate output quality comprehensively.
        
        Args:
            response: LLM response text
            query: Original query
            expected_findings: Expected vulnerabilities/findings (for efficiency metrics)
            category: Query category (security_analysis, dependency_resolution, etc.)
        
        Returns:
            OutputMetrics with all scores
        """
        response_lower = response.lower()
        query_lower = query.lower()
        
        # 1. CONTENT QUALITY METRICS (40% weight)
        relevance = self._calculate_relevance(response, query)
        completeness = self._calculate_completeness(response, category)
        accuracy = self._calculate_accuracy(response, category)
        coherence = self._calculate_coherence(response)
        
        # 2. TECHNICAL QUALITY METRICS (25% weight)
        technical_depth = self._calculate_technical_depth(response)
        security_awareness = self._calculate_security_awareness(response)
        code_understanding = self._calculate_code_understanding(response)
        
        # 3. ACTIONABILITY METRICS (15% weight)
        actionability = self._calculate_actionability(response)
        specificity = self._calculate_specificity(response)
        clarity = self._calculate_clarity(response)
        
        # 4. STRUCTURE QUALITY METRICS (10% weight)
        organization = self._calculate_organization(response)
        justification_present = 1.0 if self._has_justification(response) else 0.0
        sources_cited = self._calculate_sources_cited(response)
        
        # 5. EFFICIENCY METRICS (10% weight) - Precision, Recall, F1
        if expected_findings:
            precision, recall, f1_score = self._calculate_efficiency_metrics(
                response, expected_findings
            )
        else:
            precision = recall = f1_score = 0.0
        
        # Overall score (weighted)
        overall_score = (
            # Content Quality (40%)
            relevance * 0.15 +
            completeness * 0.12 +
            accuracy * 0.08 +
            coherence * 0.05 +
            
            # Technical Quality (25%)
            technical_depth * 0.10 +
            security_awareness * 0.10 +
            code_understanding * 0.05 +
            
            # Actionability (15%)
            actionability * 0.06 +
            specificity * 0.05 +
            clarity * 0.04 +
            
            # Structure (10%)
            organization * 0.04 +
            justification_present * 0.04 +
            sources_cited * 0.02 +
            
            # Efficiency (10%)
            precision * 0.04 +
            recall * 0.04 +
            f1_score * 0.02
        )
        
        return OutputMetrics(
            relevance=relevance,
            completeness=completeness,
            accuracy=accuracy,
            coherence=coherence,
            technical_depth=technical_depth,
            security_awareness=security_awareness,
            code_understanding=code_understanding,
            actionability=actionability,
            specificity=specificity,
            clarity=clarity,
            organization=organization,
            justification_present=justification_present,
            sources_cited=sources_cited,
            precision=precision,
            recall=recall,
            f1_score=f1_score,
            overall_score=overall_score
        )
    
    def _calculate_relevance(self, response: str, query: str) -> float:
        """
        Calculate relevance: Does response answer the query?
        
        Design Choice: Keyword overlap + semantic similarity
        Why: Need to ensure response addresses the question
        """
        query_keywords = set([w for w in query.lower().split() if len(w) > 3])
        response_lower = response.lower()
        
        # Keyword overlap
        matches = sum(1 for keyword in query_keywords if keyword in response_lower)
        keyword_score = matches / len(query_keywords) if query_keywords else 1.0
        
        # Query intent matching
        intent_keywords = {
            "how": ["how", "method", "approach", "way", "process"],
            "what": ["what", "is", "are", "definition", "explanation"],
            "why": ["why", "reason", "because", "explanation"],
            "is": ["yes", "no", "true", "false", "correct", "incorrect"]
        }
        
        query_lower = query.lower()
        intent_score = 0.0
        for intent, keywords in intent_keywords.items():
            if intent in query_lower:
                intent_matches = sum(1 for kw in keywords if kw in response_lower)
                intent_score = min(1.0, intent_matches / 2.0)
                break
        
        return (keyword_score * 0.7 + intent_score * 0.3)
    
    def _calculate_completeness(self, response: str, category: str) -> float:
        """
        Calculate completeness: Does response cover all aspects?
        
        Design Choice: Category-specific required elements
        Why: Different categories need different information
        """
        required_elements = {
            "security_analysis": [
                "vulnerability", "risk", "impact", "recommendation", "code",
                "exploit", "mitigation"
            ],
            "dependency_resolution": [
                "version", "dependency", "conflict", "solution", "upgrade",
                "compatibility"
            ],
            "code_practices": [
                "practice", "violation", "improvement", "code", "security",
                "recommendation"
            ],
            "complex_reasoning": [
                "reasoning", "justification", "approach", "analysis", "trade-off",
                "conclusion"
            ],
            "data_flow": [
                "flow", "path", "source", "sink", "data", "trace", "route"
            ],
            "bidirectional_severity": [
                "severity", "adjustment", "reasoning", "code", "alert",
                "increase", "decrease"
            ],
            "comprehensive_analysis": [
                "vulnerability", "security", "analysis", "recommendation",
                "code", "risk", "mitigation"
            ]
        }
        
        required = required_elements.get(category, [])
        response_lower = response.lower()
        
        matches = sum(1 for element in required if element in response_lower)
        return matches / len(required) if required else 1.0
    
    def _calculate_accuracy(self, response: str, category: str) -> float:
        """
        Calculate accuracy: Is the information technically correct?
        
        Design Choice: Check for common errors + technical correctness
        Why: Security analysis must be accurate
        """
        response_lower = response.lower()
        
        # Check for common errors (negative indicators)
        error_indicators = [
            "i don't know", "i'm not sure", "cannot determine",
            "insufficient information", "unable to"
        ]
        error_count = sum(1 for error in error_indicators if error in response_lower)
        error_penalty = min(0.5, error_count * 0.2)
        
        # Check for technical correctness indicators
        correctness_indicators = [
            "because", "reason", "analysis", "evidence", "pattern",
            "according to", "based on", "research shows"
        ]
        correctness_count = sum(1 for indicator in correctness_indicators 
                               if indicator in response_lower)
        correctness_score = min(1.0, correctness_count / 3.0)
        
        # Check for specific technical terms (category-specific)
        technical_terms = {
            "security_analysis": ["sql injection", "xss", "csrf", "authentication"],
            "dependency_resolution": ["semver", "dependency", "version", "constraint"],
            "code_practices": ["best practice", "owasp", "cwe", "secure coding"]
        }
        
        terms = technical_terms.get(category, [])
        term_score = 0.0
        if terms:
            term_matches = sum(1 for term in terms if term in response_lower)
            term_score = term_matches / len(terms)
        
        return max(0.0, (correctness_score * 0.6 + term_score * 0.4) - error_penalty)
    
    def _calculate_coherence(self, response: str) -> float:
        """
        Calculate coherence: Is response logically structured?
        
        Design Choice: Check for logical flow and transitions
        Why: Responses should be easy to follow
        """
        # Check for structure
        has_structure = any(marker in response for marker in ["##", "###", "**", "-", "1."])
        
        # Check for transitions
        transitions = ["however", "therefore", "furthermore", "additionally", "moreover", "consequently"]
        transition_count = sum(1 for trans in transitions if trans.lower() in response.lower())
        transition_score = min(1.0, transition_count / 2.0)
        
        # Check sentence length (too long = less coherent)
        sentences = response.split('.')
        avg_sentence_length = sum(len(s.split()) for s in sentences) / len(sentences) if sentences else 0
        length_score = 1.0 if 10 <= avg_sentence_length <= 25 else 0.7
        
        return (has_structure * 0.4 + transition_score * 0.3 + length_score * 0.3)
    
    def _calculate_technical_depth(self, response: str) -> float:
        """
        Calculate technical depth: How detailed is the technical explanation?
        
        Design Choice: Count technical indicators and explanations
        Why: Security analysis needs depth, not surface-level
        """
        response_lower = response.lower()
        
        # Technical indicators
        indicator_count = sum(1 for indicator in self.technical_indicators 
                            if indicator in response_lower)
        indicator_score = min(1.0, indicator_count / len(self.technical_indicators))
        
        # Code examples or snippets
        has_code = any(marker in response for marker in ["```", "`", "def ", "import ", "class "])
        code_score = 1.0 if has_code else 0.5
        
        # Detailed explanations
        explanation_phrases = [
            "this is because", "the reason is", "this happens when",
            "the mechanism", "how it works", "step by step"
        ]
        explanation_count = sum(1 for phrase in explanation_phrases 
                               if phrase in response_lower)
        explanation_score = min(1.0, explanation_count / 2.0)
        
        return (indicator_score * 0.4 + code_score * 0.3 + explanation_score * 0.3)
    
    def _calculate_security_awareness(self, response: str) -> float:
        """
        Calculate security awareness: Does response show security knowledge?
        
        Design Choice: Security-specific keywords and patterns
        Why: Critical for security analysis use case
        """
        response_lower = response.lower()
        
        # Security keywords
        security_matches = sum(1 for keyword in self.security_keywords 
                             if keyword in response_lower)
        keyword_score = min(1.0, security_matches / 5.0)  # At least 5 security terms
        
        # Security patterns
        security_patterns = [
            "vulnerability", "exploit", "attack", "defense", "mitigation",
            "secure", "insecure", "risk", "threat"
        ]
        pattern_matches = sum(1 for pattern in security_patterns 
                            if pattern in response_lower)
        pattern_score = min(1.0, pattern_matches / 3.0)
        
        # Security standards mentioned
        standards = ["owasp", "cwe", "cve", "nist", "iso"]
        standards_mentioned = sum(1 for std in standards if std in response_lower)
        standards_score = min(1.0, standards_mentioned / 2.0)
        
        return (keyword_score * 0.5 + pattern_score * 0.3 + standards_score * 0.2)
    
    def _calculate_code_understanding(self, response: str) -> float:
        """
        Calculate code understanding: Does response show understanding of code?
        
        Design Choice: Code-specific references and analysis
        Why: Need to understand code structure and patterns
        """
        response_lower = response.lower()
        
        # Code references
        code_indicators = [
            "function", "class", "module", "import", "variable", "parameter",
            "line", "file", "code", "implementation"
        ]
        code_matches = sum(1 for indicator in code_indicators 
                         if indicator in response_lower)
        code_score = min(1.0, code_matches / 4.0)
        
        # Code analysis depth
        analysis_indicators = [
            "data flow", "control flow", "call graph", "dependency",
            "structure", "pattern", "architecture"
        ]
        analysis_matches = sum(1 for indicator in analysis_indicators 
                             if indicator in response_lower)
        analysis_score = min(1.0, analysis_matches / 2.0)
        
        # Specific code mentions
        has_specific_code = any(marker in response for marker in 
                              [".py", "def ", "class ", "import ", "()"])
        specific_score = 1.0 if has_specific_code else 0.5
        
        return (code_score * 0.4 + analysis_score * 0.4 + specific_score * 0.2)
    
    def _calculate_actionability(self, response: str) -> float:
        """
        Calculate actionability: Can user act on this response?
        
        Design Choice: Action verbs and specific recommendations
        Why: Responses should be actionable, not just informative
        """
        response_lower = response.lower()
        
        # Action verbs
        action_matches = sum(1 for action in self.actionable_indicators 
                           if action in response_lower)
        action_score = min(1.0, action_matches / 3.0)  # At least 3 actionable items
        
        # Specific recommendations
        recommendation_phrases = [
            "you should", "recommend", "suggest", "use", "implement",
            "change to", "replace with", "avoid using"
        ]
        recommendation_count = sum(1 for phrase in recommendation_phrases 
                                  if phrase in response_lower)
        recommendation_score = min(1.0, recommendation_count / 2.0)
        
        # Examples or code snippets
        has_examples = any(marker in response for marker in 
                         ["example", "for instance", "such as", "```", "`"])
        example_score = 1.0 if has_examples else 0.5
        
        return (action_score * 0.4 + recommendation_score * 0.4 + example_score * 0.2)
    
    def _calculate_specificity(self, response: str) -> float:
        """
        Calculate specificity: Is response specific or generic?
        
        Design Choice: Check for specific details vs generic statements
        Why: Specific responses are more valuable
        """
        response_lower = response.lower()
        
        # Generic phrases (negative)
        generic_phrases = [
            "in general", "usually", "typically", "often", "sometimes",
            "may be", "could be", "might be"
        ]
        generic_count = sum(1 for phrase in generic_phrases if phrase in response_lower)
        generic_penalty = min(0.3, generic_count * 0.1)
        
        # Specific details (positive)
        specific_indicators = [
            "specifically", "exactly", "precisely", "in this case",
            "for this", "line", "file", "function", "variable"
        ]
        specific_count = sum(1 for indicator in specific_indicators 
                           if indicator in response_lower)
        specific_score = min(1.0, specific_count / 3.0)
        
        # Numbers or metrics
        has_numbers = bool(re.search(r'\d+', response))
        number_score = 1.0 if has_numbers else 0.5
        
        return max(0.0, (specific_score * 0.5 + number_score * 0.5) - generic_penalty)
    
    def _calculate_clarity(self, response: str) -> float:
        """
        Calculate clarity: Is response clear and understandable?
        
        Design Choice: Sentence structure, jargon, length
        Why: Responses should be clear to developers
        """
        # Sentence length (optimal: 10-20 words)
        sentences = [s.strip() for s in response.split('.') if s.strip()]
        if not sentences:
            return 0.0
        
        word_counts = [len(s.split()) for s in sentences]
        avg_length = sum(word_counts) / len(word_counts)
        
        # Optimal length score
        if 10 <= avg_length <= 20:
            length_score = 1.0
        elif 5 <= avg_length < 10 or 20 < avg_length <= 30:
            length_score = 0.7
        else:
            length_score = 0.4
        
        # Jargon check (some jargon is good, too much is bad)
        jargon_words = ["vulnerability", "exploit", "mitigation", "sanitization"]
        jargon_count = sum(1 for jargon in jargon_words if jargon.lower() in response.lower())
        jargon_score = min(1.0, jargon_count / 2.0)  # Some jargon shows expertise
        
        # Readability (simple words vs complex)
        simple_words = ["use", "get", "set", "call", "check", "fix"]
        complex_words = ["utilize", "retrieve", "establish", "invoke", "verify", "remediate"]
        
        simple_count = sum(1 for word in simple_words if word in response.lower())
        complex_count = sum(1 for word in complex_words if word in response.lower())
        
        readability_score = 0.8 if simple_count > complex_count else 0.6
        
        return (length_score * 0.4 + jargon_score * 0.3 + readability_score * 0.3)
    
    def _calculate_organization(self, response: str) -> float:
        """
        Calculate organization: Is response well-organized?
        
        Design Choice: Structure markers, sections, flow
        Why: Well-organized responses are easier to use
        """
        # Structure markers
        has_headers = any(marker in response for marker in ["##", "###"])
        has_lists = any(marker in response for marker in ["-", "*", "1.", "2."])
        has_bold = "**" in response
        
        structure_score = (has_headers * 0.4 + has_lists * 0.4 + has_bold * 0.2)
        
        # Section organization
        sections = ["summary", "analysis", "recommendation", "conclusion", "justification"]
        section_count = sum(1 for section in sections if section.lower() in response.lower())
        section_score = min(1.0, section_count / 2.0)
        
        # Logical flow (intro, body, conclusion)
        has_intro = any(phrase in response.lower()[:200] for phrase in 
                       ["yes", "no", "this", "the", "based on"])
        has_body = len(response) > 200
        has_conclusion = any(phrase in response.lower()[-200:] for phrase in 
                           ["recommend", "should", "conclusion", "summary"])
        
        flow_score = (has_intro * 0.3 + has_body * 0.4 + has_conclusion * 0.3)
        
        return (structure_score * 0.4 + section_score * 0.3 + flow_score * 0.3)
    
    def _has_justification(self, response: str) -> bool:
        """Check if response has justification section."""
        justification_markers = [
            "## 🔍 Approach Justification",
            "## Approach Justification",
            "### 🔍 Approach Justification",
            "justification",
            "why this approach",
            "reasoning"
        ]
        response_lower = response.lower()
        return any(marker.lower() in response_lower for marker in justification_markers)
    
    def _calculate_sources_cited(self, response: str) -> float:
        """
        Calculate sources cited: Are sources mentioned?
        
        Design Choice: Check for source mentions
        Why: Responses should cite sources for credibility
        """
        source_indicators = [
            "cve", "cwe", "owasp", "nvd", "osv", "github",
            "according to", "based on", "source", "reference"
        ]
        response_lower = response.lower()
        
        source_count = sum(1 for indicator in source_indicators 
                         if indicator in response_lower)
        return min(1.0, source_count / 3.0)  # At least 3 sources ideal
    
    def _calculate_efficiency_metrics(
        self,
        response: str,
        expected_findings: List[Dict[str, Any]]
    ) -> tuple:
        """
        Calculate efficiency metrics: Precision, Recall, F1 Score
        
        Design Choice: Precision/Recall for vulnerability detection
        Why: Standard metrics for evaluating detection systems
        
        Precision: How many of our findings were correct?
        Recall: How many expected findings did we find?
        F1: Harmonic mean of precision and recall
        """
        response_lower = response.lower()
        
        # Extract findings from response
        found_vuln_types = []
        vuln_keywords = {
            "SQL Injection": ["sql injection", "sql injection", "parameterized", "f-string"],
            "Pickle Deserialization": ["pickle", "unpickle", "deserialization", "pickle.loads"],
            "YAML Unsafe Load": ["yaml.load", "yaml", "unsafe", "safe_load"],
            "No Input Validation": ["validation", "validate", "input", "sanitize"],
            "XSS (Cross-Site Scripting)": ["xss", "cross-site", "template", "sanitize"],
            "Hardcoded Credentials": ["hardcoded", "password", "credential", "secret", "admin123"],
            "SSRF (Server-Side Request Forgery)": ["ssrf", "server-side request", "url", "requests.get"],
            "Command Injection": ["command injection", "os.system", "subprocess", "execute"],
            "Insecure Random": ["random", "secrets", "token", "random.randint"],
            "Missing Authentication": ["authentication", "auth", "login", "admin"]
        }
        
        for vuln_type, keywords in vuln_keywords.items():
            if any(keyword in response_lower for keyword in keywords):
                found_vuln_types.append(vuln_type)
        
        # Expected findings
        expected_types = [v["type"] for v in expected_findings]
        
        # True Positives: Found and expected
        true_positives = [vtype for vtype in found_vuln_types if vtype in expected_types]
        
        # False Positives: Found but not expected
        false_positives = [vtype for vtype in found_vuln_types if vtype not in expected_types]
        
        # False Negatives: Expected but not found
        false_negatives = [vtype for vtype in expected_types if vtype not in found_vuln_types]
        
        # Calculate metrics
        if len(found_vuln_types) == 0:
            precision = 1.0 if len(expected_types) == 0 else 0.0
        else:
            precision = len(true_positives) / len(found_vuln_types)
        
        if len(expected_types) == 0:
            recall = 1.0
        else:
            recall = len(true_positives) / len(expected_types)
        
        if precision + recall == 0:
            f1_score = 0.0
        else:
            f1_score = 2 * (precision * recall) / (precision + recall)
        
        return precision, recall, f1_score


def main():
    """Test output quality evaluator."""
    evaluator = OutputQualityEvaluator()
    
    # Example response
    response = """
    Yes, this SQL injection is exploitable. The code uses f-string formatting in the SQL query,
    which allows an attacker to inject malicious SQL code.
    
    ## 🔍 Approach Justification
    **Analysis Methods Used:**
    - RAG retrieval from CVE database
    - Code AST analysis
    
    **Sources Consulted:**
    - CVE database
    - OWASP guidelines
    
    **Why This Approach:**
    - Direct f-string in SQL is a known vulnerability pattern
    """
    
    expected_findings = [
        {"type": "SQL Injection", "severity": "CRITICAL"}
    ]
    
    metrics = evaluator.evaluate_output(
        response=response,
        query="Is this SQL injection exploitable?",
        expected_findings=expected_findings,
        category="security_analysis"
    )
    
    print("Output Quality Metrics:")
    print(f"Relevance: {metrics.relevance:.2f}")
    print(f"Completeness: {metrics.completeness:.2f}")
    print(f"Technical Depth: {metrics.technical_depth:.2f}")
    print(f"Security Awareness: {metrics.security_awareness:.2f}")
    print(f"Precision: {metrics.precision:.2f}")
    print(f"Recall: {metrics.recall:.2f}")
    print(f"F1 Score: {metrics.f1_score:.2f}")
    print(f"Overall Score: {metrics.overall_score:.2f}")


if __name__ == "__main__":
    main()

