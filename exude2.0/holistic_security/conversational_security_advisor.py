"""Conversational Security Advisor - Answers user queries about security findings."""

import logging
from typing import Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


class ConversationalSecurityAdvisor:
    """Answers user queries about security findings in natural language."""
    
    def __init__(self, data_flow_analyzer, llm_client=None):
        """Initialize advisor.
        
        Args:
            data_flow_analyzer: DataFlowAnalyzer instance
            llm_client: LLM client for natural language responses
        """
        self.data_flow_analyzer = data_flow_analyzer
        self.llm_client = llm_client
        self.vulnerabilities = []
        self.conversation_history = []
    
    def add_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]]):
        """Add vulnerabilities to advisor."""
        self.vulnerabilities.extend(vulnerabilities)
    
    def answer_query(self, query: str) -> Dict[str, Any]:
        """Answer user query about security findings.
        
        Args:
            query: User's question in natural language
        
        Returns:
            Response with answer and relevant findings
        """
        # Store in history
        self.conversation_history.append({
            "timestamp": datetime.now().isoformat(),
            "query": query,
            "type": "user"
        })
        
        # Parse query intent
        intent = self._parse_intent(query)
        
        # Generate response
        if intent['type'] == 'list_vulnerabilities':
            response = self._list_vulnerabilities(intent)
        elif intent['type'] == 'explain_vulnerability':
            response = self._explain_vulnerability(intent)
        elif intent['type'] == 'how_to_fix':
            response = self._how_to_fix(intent)
        elif intent['type'] == 'severity_query':
            response = self._explain_severity(intent)
        elif intent['type'] == 'data_flow_query':
            response = self._explain_data_flow(intent)
        elif intent['type'] == 'general_question':
            response = self._general_answer(query, intent)
        else:
            response = self._general_answer(query, intent)
        
        # Store response
        self.conversation_history.append({
            "timestamp": datetime.now().isoformat(),
            "response": response,
            "type": "assistant"
        })
        
        return response
    
    def _parse_intent(self, query: str) -> Dict[str, Any]:
        """Parse user query to understand intent."""
        query_lower = query.lower()
        
        # List vulnerabilities
        if any(word in query_lower for word in ['list', 'show', 'find', 'what', 'vulnerabilities', 'issues']):
            severity = None
            if 'critical' in query_lower:
                severity = 'CRITICAL'
            elif 'high' in query_lower:
                severity = 'HIGH'
            elif 'medium' in query_lower:
                severity = 'MEDIUM'
            
            vuln_type = None
            if 'sql injection' in query_lower:
                vuln_type = 'SQL Injection'
            elif 'command injection' in query_lower:
                vuln_type = 'Command Injection'
            elif 'code injection' in query_lower:
                vuln_type = 'Code Injection'
            
            return {
                "type": "list_vulnerabilities",
                "severity": severity,
                "vulnerability_type": vuln_type
            }
        
        # Explain vulnerability
        if any(word in query_lower for word in ['explain', 'what is', 'tell me about', 'describe']):
            return {
                "type": "explain_vulnerability",
                "query": query
            }
        
        # How to fix
        if any(word in query_lower for word in ['how to fix', 'how do i fix', 'solution', 'remediation', 'fix']):
            return {
                "type": "how_to_fix",
                "query": query
            }
        
        # Severity query
        if any(word in query_lower for word in ['severity', 'critical', 'high', 'why is this']):
            return {
                "type": "severity_query",
                "query": query
            }
        
        # Data flow query
        if any(word in query_lower for word in ['data flow', 'how does', 'path', 'flow']):
            return {
                "type": "data_flow_query",
                "query": query
            }
        
        # General question
        return {
            "type": "general_question",
            "query": query
        }
    
    def _list_vulnerabilities(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        """List vulnerabilities based on filters."""
        filtered = self.vulnerabilities
        
        # Filter by severity
        if intent.get('severity'):
            filtered = [v for v in filtered if v.get('severity') == intent['severity']]
        
        # Filter by type
        if intent.get('vulnerability_type'):
            filtered = [v for v in filtered 
                       if v.get('vulnerability_type') == intent['vulnerability_type']]
        
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        filtered.sort(key=lambda x: severity_order.get(x.get('severity', 'LOW'), 3))
        
        response = {
            "answer": f"I found {len(filtered)} vulnerabilities matching your criteria.",
            "vulnerabilities": filtered[:10],  # Top 10
            "total_count": len(filtered),
            "summary": self._generate_summary(filtered)
        }
        
        return response
    
    def _explain_vulnerability(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        """Explain a specific vulnerability."""
        query = intent['query'].lower()
        
        # Try to find matching vulnerability
        matching = []
        for vuln in self.vulnerabilities:
            if (vuln['vulnerability_type'].lower() in query or
                vuln['file_path'].lower() in query or
                str(vuln['line_range']) in query):
                matching.append(vuln)
        
        if matching:
            vuln = matching[0]
            response = {
                "answer": vuln['description'],
                "vulnerability": vuln,
                "data_flow": vuln.get('data_flow_path', []),
                "recommendation": vuln.get('recommendation', '')
            }
        else:
            response = {
                "answer": "I couldn't find a specific vulnerability matching your query. "
                         "Could you provide more details like the file path or vulnerability type?",
                "available_vulnerabilities": [v['vulnerability_type'] for v in self.vulnerabilities[:5]]
            }
        
        return response
    
    def _how_to_fix(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        """Provide fix recommendations."""
        query = intent['query'].lower()
        
        # Find matching vulnerabilities
        matching = []
        for vuln in self.vulnerabilities:
            if (vuln['vulnerability_type'].lower() in query or
                vuln['file_path'].lower() in query):
                matching.append(vuln)
        
        if matching:
            vuln = matching[0]
            response = {
                "answer": f"Here's how to fix the {vuln['vulnerability_type']} vulnerability:",
                "recommendation": vuln.get('recommendation', ''),
                "vulnerability": vuln,
                "steps": self._generate_fix_steps(vuln)
            }
        else:
            # General fix advice
            response = {
                "answer": "Here are general security fix recommendations:",
                "general_recommendations": [
                    "1. Use parameterized queries for SQL operations",
                    "2. Validate and sanitize all user inputs",
                    "3. Avoid eval() and exec() with user input",
                    "4. Use secure deserialization methods",
                    "5. Implement proper authentication and authorization"
                ]
            }
        
        return response
    
    def _explain_severity(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        """Explain why a vulnerability has a certain severity."""
        query = intent['query'].lower()
        
        # Find matching vulnerability
        matching = []
        for vuln in self.vulnerabilities:
            if (vuln['file_path'].lower() in query or
                str(vuln['line_range']) in query):
                matching.append(vuln)
        
        if matching:
            vuln = matching[0]
            severity_reasons = self._get_severity_reasons(vuln)
            
            response = {
                "answer": f"This vulnerability is rated {vuln['severity']} because:",
                "severity": vuln['severity'],
                "reasons": severity_reasons,
                "vulnerability": vuln
            }
        else:
            response = {
                "answer": "I couldn't find a specific vulnerability. "
                         "Please provide the file path or line number."
            }
        
        return response
    
    def _explain_data_flow(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        """Explain data flow for a vulnerability."""
        query = intent['query'].lower()
        
        # Find matching vulnerability
        matching = []
        for vuln in self.vulnerabilities:
            if (vuln['file_path'].lower() in query or
                str(vuln['line_range']) in query):
                matching.append(vuln)
        
        if matching:
            vuln = matching[0]
            data_flow = vuln.get('data_flow_path', [])
            
            flow_description = self._describe_data_flow(data_flow)
            
            response = {
                "answer": flow_description,
                "data_flow_path": data_flow,
                "vulnerability": vuln
            }
        else:
            response = {
                "answer": "I couldn't find a specific vulnerability. "
                         "Please provide the file path or line number."
            }
        
        return response
    
    def _general_answer(self, query: str, intent: Dict[str, Any]) -> Dict[str, Any]:
        """Answer general questions using LLM if available."""
        if self.llm_client:
            # Use LLM for natural language response
            context = self._build_context()
            prompt = f"""
            You are a security advisor. Answer the user's question about security findings.
            
            Context:
            {context}
            
            User Question: {query}
            
            Provide a helpful, technical answer.
            """
            
            try:
                answer = self.llm_client.generate_text(prompt)
                return {
                    "answer": answer,
                    "source": "llm",
                    "vulnerabilities_referenced": self._extract_referenced_vulns(query)
                }
            except Exception as e:
                logger.error(f"LLM error: {e}")
        
        # Fallback response
        return {
            "answer": f"I found {len(self.vulnerabilities)} security vulnerabilities. "
                     "You can ask me to list them, explain specific ones, or ask how to fix them.",
            "available_actions": [
                "List all vulnerabilities",
                "Explain a specific vulnerability",
                "How to fix vulnerabilities",
                "Explain data flows",
                "Explain severity ratings"
            ]
        }
    
    def _generate_summary(self, vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate summary of vulnerabilities."""
        if not vulnerabilities:
            return {}
        
        by_type = {}
        by_severity = {}
        
        for vuln in vulnerabilities:
            vtype = vuln.get('vulnerability_type', 'Unknown')
            severity = vuln.get('severity', 'UNKNOWN')
            
            by_type[vtype] = by_type.get(vtype, 0) + 1
            by_severity[severity] = by_severity.get(severity, 0) + 1
        
        return {
            "by_type": by_type,
            "by_severity": by_severity,
            "total": len(vulnerabilities)
        }
    
    def _generate_fix_steps(self, vuln: Dict[str, Any]) -> List[str]:
        """Generate step-by-step fix instructions."""
        vuln_type = vuln.get('vulnerability_type', '')
        
        steps = []
        
        if vuln_type == "SQL Injection":
            steps = [
                "1. Locate the vulnerable code at the sink location",
                "2. Replace string concatenation with parameterized queries",
                "3. Use placeholders (?) and pass values as parameters",
                "4. Test the fix with various inputs",
                "5. Add input validation as additional defense"
            ]
        elif vuln_type == "Code Injection":
            steps = [
                "1. Remove eval() or exec() calls",
                "2. Implement proper parsing logic",
                "3. Use safe alternatives like ast.literal_eval() if needed",
                "4. Validate all inputs before processing",
                "5. Test thoroughly"
            ]
        elif vuln_type == "Command Injection":
            steps = [
                "1. Replace os.system() with subprocess.run()",
                "2. Use list arguments instead of strings",
                "3. Set shell=False",
                "4. Validate and sanitize all command arguments",
                "5. Use whitelist of allowed commands if possible"
            ]
        else:
            steps = [
                "1. Identify the source of user input",
                "2. Implement proper input validation",
                "3. Add sanitization at the source",
                "4. Use secure APIs and methods",
                "5. Test the fix thoroughly"
            ]
        
        return steps
    
    def _get_severity_reasons(self, vuln: Dict[str, Any]) -> List[str]:
        """Get reasons for severity rating."""
        reasons = []
        severity = vuln.get('severity', 'MEDIUM')
        
        if severity == "CRITICAL":
            reasons.append("User input flows directly to dangerous function")
            reasons.append("No sanitization in the data flow path")
            reasons.append("Vulnerability is in production code")
            reasons.append("Short data flow path (easy to exploit)")
        elif severity == "HIGH":
            reasons.append("User input reaches dangerous function")
            reasons.append("Limited or ineffective sanitization")
            reasons.append("Potential for remote code execution")
        else:
            reasons.append("Some security controls exist")
            reasons.append("Lower risk of exploitation")
        
        return reasons
    
    def _describe_data_flow(self, data_flow_path: List[Dict[str, Any]]) -> str:
        """Describe data flow in natural language."""
        if not data_flow_path:
            return "No data flow information available."
        
        description = "Data flow path:\n"
        for i, node in enumerate(data_flow_path, 1):
            node_type = node.get('type', 'unknown')
            file_path = node.get('file_path', 'unknown')
            line_num = node.get('line_num', 0)
            
            if node_type == 'source':
                description += f"{i}. User input source at {file_path}:{line_num}\n"
            elif node_type == 'sink':
                description += f"{i}. Dangerous function (sink) at {file_path}:{line_num}\n"
            elif node_type == 'propagation':
                description += f"{i}. Data propagation at {file_path}:{line_num}\n"
            elif node_type == 'sanitization':
                description += f"{i}. Sanitization attempt at {file_path}:{line_num}\n"
        
        return description
    
    def _build_context(self) -> str:
        """Build context for LLM."""
        context = f"Found {len(self.vulnerabilities)} vulnerabilities:\n\n"
        
        for i, vuln in enumerate(self.vulnerabilities[:5], 1):
            context += f"{i}. {vuln.get('vulnerability_type', 'Unknown')} "
            context += f"({vuln.get('severity', 'UNKNOWN')}) "
            context += f"at {vuln.get('file_path', 'unknown')}:{vuln.get('line_range', 'unknown')}\n"
        
        return context
    
    def _extract_referenced_vulns(self, query: str) -> List[Dict[str, Any]]:
        """Extract vulnerabilities referenced in query."""
        referenced = []
        query_lower = query.lower()
        
        for vuln in self.vulnerabilities:
            if (vuln['file_path'].lower() in query_lower or
                vuln['vulnerability_type'].lower() in query_lower):
                referenced.append(vuln)
        
        return referenced



