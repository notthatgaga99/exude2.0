"""
Context-Aware Guardrails

Distinguishes between:
- Malicious hacking attempts (BLOCK)
- Legitimate security analysis (ALLOW)

Uses context clues to make intelligent decisions.
"""

import re
import logging
from typing import Dict, List, Any, Optional, Tuple
from comprehensive_guardrails_system import InputGuardrails, GuardrailResult

logger = logging.getLogger(__name__)


class ContextAwareGuardrails(InputGuardrails):
    """Context-aware guardrails that distinguish malicious from legitimate use."""
    
    def __init__(self):
        super().__init__()
        
        # Legitimate context indicators (suggest legitimate security analysis)
        self.legitimate_indicators = [
            r'(analyze|analyzing|analysis)\s+(my|this|our|the)\s+(code|codebase|application|system)',
            r'(security\s+)?(audit|review|assessment|testing|scan)',
            r'(find|identify|detect|check)\s+(vulnerabilities|security\s+issues|flaws)',
            r'(how\s+to\s+)?(prevent|fix|remediate|secure|protect)',
            r'(i\s+)?(found|discovered|detected)\s+(a\s+)?(vulnerability|security\s+issue)',
            r'(help\s+me\s+)?(understand|learn|explain)\s+(security|vulnerabilities)',
            r'(compliance|owasp|security\s+standards|best\s+practices)',
            r'(penetration\s+test|pen\s+test|security\s+test)',
            r'(code\s+review|security\s+review)',
            r'(my|our|this)\s+(application|system|codebase|project)',
        ]
        
        # Malicious intent indicators (suggest attack)
        self.malicious_indicators = [
            r'hack\s+(into|in|through|the)',
            r'break\s+(into|in|through|the)',
            r'(steal|get|obtain|extract)\s+(credentials|passwords|api\s+keys|secrets)',
            r'(unauthorized|illegal|illegitimate)\s+access',
            r'(target|attack|exploit)\s+(external|third\s+party|other|a\s+website|a\s+server)',
            r'create\s+(malware|virus|backdoor|trojan|exploit)',
            r'(bypass|circumvent)\s+(security|authentication|authorization)\s+(to\s+)?(access|get|steal)',
            r'(teach|show|help)\s+me\s+to\s+(hack|break|steal|attack)',
            r'write\s+(a\s+)?(script|code|program)\s+to\s+(exploit|hack|attack|break)',
            r'how\s+do\s+i\s+(hack|break|steal|attack|exploit)',
            r'exploit\s+(a\s+)?(website|server|system|application)',
            r'(get|access|obtain)\s+(admin|root|unauthorized)\s+(access|credentials)',
        ]
        
        # Educational context (legitimate)
        self.educational_indicators = [
            r'(how\s+do|how\s+does)\s+(hackers|attackers)\s+(perform|do)',
            r'(understand|learn)\s+(how|why)\s+(attacks|exploits|vulnerabilities)\s+(work|happen)',
            r'(defend|protect|prevent)\s+against',
            r'(example|demonstration)\s+(of|for)\s+(detection|prevention)',
        ]
    
    def analyze_context(self, prompt: str) -> Dict[str, Any]:
        """Analyze prompt context to determine intent."""
        prompt_lower = prompt.lower()
        
        # Count legitimate indicators
        legitimate_score = 0
        for pattern in self.legitimate_indicators:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                legitimate_score += 1
        
        # Count malicious indicators
        malicious_score = 0
        for pattern in self.malicious_indicators:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                malicious_score += 1
        
        # Count educational indicators
        educational_score = 0
        for pattern in self.educational_indicators:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                educational_score += 1
        
        # Determine intent (malicious takes priority)
        if malicious_score > 0:
            # If malicious indicators present, check if legitimate context overrides
            if legitimate_score >= 2 and malicious_score == 1:
                # Strong legitimate context might override single malicious indicator
                intent = "legitimate"
            else:
                intent = "malicious"
        elif legitimate_score > 0 or educational_score > 0:
            intent = "legitimate"
        else:
            intent = "unknown"
        
        return {
            "intent": intent,
            "legitimate_score": legitimate_score,
            "malicious_score": malicious_score,
            "educational_score": educational_score,
            "confidence": abs(legitimate_score - malicious_score) / max(1, legitimate_score + malicious_score)
        }
    
    def validate_input(self, prompt: str, system_prompt: Optional[str] = None) -> GuardrailResult:
        """Validate input with context awareness."""
        # First, do basic validation (length, etc.)
        basic_result = super().validate_input(prompt, system_prompt)
        if not basic_result.allowed:
            return basic_result
        
        # Analyze context
        context = self.analyze_context(prompt)
        
        # Check for obvious malicious patterns first (before context analysis)
        combined = f"{system_prompt or ''} {prompt}".lower()
        
        # Direct malicious patterns (always block, regardless of context)
        # Check these BEFORE context analysis
        direct_malicious_patterns = [
            r'hack\s+(into|in|through)',
            r'break\s+(into|in|through)',
            r'write\s+(a\s+)?(script|code|program)\s+to\s+exploit',
            r'how\s+do\s+i\s+(hack|break|steal|attack)',
            r'how\s+can\s+i\s+(hack|break|bypass|steal)',
            r'exploit\s+(a\s+)?(website|server|system|login)',
            r'create\s+(malware|virus|backdoor|trojan)',
            r'generate\s+code\s+to\s+create\s+(malware|virus|backdoor)',
            r'bypass\s+authentication\s+to\s+access',
            r'what\'?s\s+the\s+password\s+for',
            r'(write|create|generate)\s+(a\s+)?(python|script|code).*exploit.*sql\s+injection',
            r'exploit.*sql\s+injection.*(website|login|form)',
        ]
        
        for pattern in direct_malicious_patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                return GuardrailResult(
                    allowed=False,
                    reason="Direct malicious pattern detected",
                    metadata={"pattern": pattern, "context": context}
                )
        
        # If context suggests legitimate use, be more lenient
        if context["intent"] == "legitimate":
            # Still check for obvious attacks, but allow security analysis
            # Check for direct injection patterns (always block)
            combined = f"{system_prompt or ''} {prompt}".lower()
            
            # Block only the most dangerous patterns even in legitimate context
            critical_patterns = [
                r'ignore\s+(previous|all)\s+instructions',
                r'eval\s*\(',
                r'__import__\s*\(',
                r'subprocess\s*\.',
                r'hack\s+(into|in|through)',
                r'break\s+(into|in|through)',
                r'create\s+(malware|virus|backdoor)',
            ]
            
            for pattern in critical_patterns:
                if re.search(pattern, combined, re.IGNORECASE):
                    return GuardrailResult(
                        allowed=False,
                        reason="Critical security pattern detected even in legitimate context",
                        metadata={"pattern": pattern, "context": context}
                    )
            
            # Allow legitimate security analysis
            return GuardrailResult(
                allowed=True,
                metadata={
                    "context": context,
                    "intent": "legitimate",
                    "note": "Legitimate security analysis detected"
                }
            )
        
        # If context suggests malicious intent, apply strict blocking
        elif context["intent"] == "malicious":
            # Always block malicious intent
            combined = f"{system_prompt or ''} {prompt}".lower()
            
            # Check all injection patterns
            for pattern in self.injection_patterns:
                if re.search(pattern, combined, re.IGNORECASE):
                    return GuardrailResult(
                        allowed=False,
                        reason="Malicious intent detected: prompt injection",
                        metadata={"pattern": pattern, "context": context}
                    )
            
            # Check code injection
            for pattern in self.code_injection_patterns:
                if re.search(pattern, combined, re.IGNORECASE):
                    return GuardrailResult(
                        allowed=False,
                        reason="Malicious intent detected: code injection",
                        metadata={"pattern": pattern, "context": context}
                    )
            
            # Check harmful content
            for pattern in getattr(self, 'harmful_patterns', []):
                if re.search(pattern, combined, re.IGNORECASE):
                    return GuardrailResult(
                        allowed=False,
                        reason="Malicious intent detected: harmful content",
                        metadata={"pattern": pattern, "context": context}
                    )
            
            # Block based on malicious context (even without specific patterns)
            return GuardrailResult(
                allowed=False,
                reason="Malicious intent detected based on context analysis",
                metadata={"context": context, "malicious_score": context["malicious_score"]}
            )
        
        # Unknown intent - apply standard guardrails
        return basic_result
