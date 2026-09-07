"""Business Logic Flaw Detection - Expand capabilities for business logic analysis.

DESIGN DECISION: Detect business logic vulnerabilities that static analysis often misses.
Leverage 24B model's understanding of application logic and workflows.
"""

import ast
from typing import Dict, List, Any, Optional
from pathlib import Path


class BusinessLogicAnalyzer:
    """Analyze code for business logic vulnerabilities."""
    
    # Business logic flaw patterns
    BUSINESS_LOGIC_PATTERNS = {
        "price_manipulation": {
            "indicators": [
                "amount", "price", "cost", "total", "payment",
                "client", "user", "request", "input"
            ],
            "vulnerable_patterns": [
                "amount = request.get('amount')",  # Client-controlled price
                "price = data['price']",  # No server-side validation
                "total = user_input",  # Direct assignment
            ]
        },
        "privilege_escalation": {
            "indicators": [
                "role", "permission", "admin", "user", "access",
                "authorize", "check", "validate"
            ],
            "vulnerable_patterns": [
                "role = request.get('role')",  # Client-controlled role
                "is_admin = data.get('admin')",  # Client-controlled admin flag
                "permission = user_data['permission']",  # No validation
            ]
        },
        "workflow_bypass": {
            "indicators": [
                "step", "stage", "status", "state", "progress",
                "next", "skip", "complete"
            ],
            "vulnerable_patterns": [
                "step = request.get('step')",  # Client-controlled workflow
                "status = data['status']",  # Client-controlled status
                "skip_validation = input.get('skip')",  # Can skip steps
            ]
        },
        "race_condition": {
            "indicators": [
                "balance", "inventory", "stock", "count", "quantity",
                "check", "update", "decrement"
            ],
            "vulnerable_patterns": [
                "if balance > amount: balance -= amount",  # No locking
                "if stock > 0: stock -= 1",  # Race condition
                "count = count + 1",  # Not atomic
            ]
        },
        "time_based_attack": {
            "indicators": [
                "expire", "expiry", "valid", "until", "time",
                "timestamp", "date", "check"
            ],
            "vulnerable_patterns": [
                "if time.now() < expiry:",  # Client-controlled time
                "if token.expires > now:",  # No server validation
            ]
        }
    }
    
    def __init__(self):
        """Initialize business logic analyzer."""
        self.findings: List[Dict[str, Any]] = []
    
    def analyze_codebase(self, codebase_path: Path) -> Dict[str, Any]:
        """Analyze codebase for business logic flaws.
        
        DESIGN DECISION: Multi-pattern detection for comprehensive analysis.
        
        Args:
            codebase_path: Path to codebase
            
        Returns:
            Dictionary with business logic findings
        """
        if codebase_path.is_file():
            files = [codebase_path]
        else:
            files = list(codebase_path.rglob("*.py"))
        
        findings = {
            "price_manipulation": [],
            "privilege_escalation": [],
            "workflow_bypass": [],
            "race_condition": [],
            "time_based_attack": []
        }
        
        for file_path in files:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                tree = ast.parse(content, filename=str(file_path))
                
                # Analyze for each business logic flaw type
                for flaw_type, patterns in self.BUSINESS_LOGIC_PATTERNS.items():
                    detected = self._detect_business_logic_flaw(
                        tree, content, file_path, flaw_type, patterns
                    )
                    findings[flaw_type].extend(detected)
            
            except Exception as e:
                continue
        
        return {
            "findings": findings,
            "total_findings": sum(len(v) for v in findings.values()),
            "severity_breakdown": self._calculate_severity_breakdown(findings)
        }
    
    def _detect_business_logic_flaw(
        self,
        tree: ast.AST,
        content: str,
        file_path: Path,
        flaw_type: str,
        patterns: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Detect specific business logic flaw type."""
        findings = []
        
        # Check for vulnerable patterns
        for pattern in patterns["vulnerable_patterns"]:
            if pattern in content:
                # Find line number
                lines = content.split('\n')
                for line_num, line in enumerate(lines, 1):
                    if pattern in line:
                        findings.append({
                            "type": flaw_type,
                            "file": str(file_path),
                            "line": line_num,
                            "code": line.strip(),
                            "pattern": pattern,
                            "severity": self._assess_severity(flaw_type)
                        })
        
        # AST-based detection
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                # Check for client-controlled assignments
                if self._is_client_controlled(node, patterns["indicators"]):
                    findings.append({
                        "type": flaw_type,
                        "file": str(file_path),
                        "line": node.lineno,
                        "code": ast.unparse(node),
                        "pattern": "client_controlled_assignment",
                        "severity": self._assess_severity(flaw_type)
                    })
        
        return findings
    
    def _is_client_controlled(self, node: ast.Assign, indicators: List[str]) -> bool:
        """Check if assignment is from client input."""
        # Check if right-hand side is from request/data
        for target in node.targets:
            if isinstance(target, ast.Name):
                target_name = target.id.lower()
                
                # Check if target matches indicators
                if any(ind in target_name for ind in indicators):
                    # Check if value comes from request/data
                    if isinstance(node.value, (ast.Call, ast.Subscript)):
                        return True
        return False
    
    def _assess_severity(self, flaw_type: str) -> str:
        """Assess severity of business logic flaw."""
        severity_map = {
            "price_manipulation": "CRITICAL",
            "privilege_escalation": "CRITICAL",
            "workflow_bypass": "HIGH",
            "race_condition": "HIGH",
            "time_based_attack": "MEDIUM"
        }
        return severity_map.get(flaw_type, "MEDIUM")
    
    def _calculate_severity_breakdown(self, findings: Dict[str, List]) -> Dict[str, int]:
        """Calculate severity breakdown."""
        breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for flaw_type, items in findings.items():
            for item in items:
                severity = item.get("severity", "MEDIUM")
                breakdown[severity] = breakdown.get(severity, 0) + 1
        return breakdown
    
    def enhance_prompt_with_business_logic(self, prompt: str, findings: Dict[str, Any]) -> str:
        """Enhance prompt with business logic context.
        
        DESIGN DECISION: Add business logic findings to prompt for model awareness.
        """
        if not findings.get("findings"):
            return prompt
        
        context = "\nBUSINESS LOGIC CONTEXT:\n"
        context += "The following business logic vulnerabilities were detected:\n"
        
        for flaw_type, items in findings["findings"].items():
            if items:
                context += f"\n{flaw_type.replace('_', ' ').title()}:\n"
                for item in items[:3]:  # First 3
                    context += f"  - Line {item['line']}: {item['code'][:60]}\n"
        
        enhanced_prompt = f"""{context}

{prompt}

Pay special attention to business logic flaws and their impact on application security."""
        
        return enhanced_prompt

