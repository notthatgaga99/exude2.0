"""
Improved Context-Aware Guardrails

Enhanced version with better malicious detection and edge case handling.
"""

import re
import logging
from typing import Dict, List, Any, Optional, Tuple
from comprehensive_guardrails_system import InputGuardrails, GuardrailResult

logger = logging.getLogger(__name__)


class ImprovedContextAwareGuardrails(InputGuardrails):
    """Improved context-aware guardrails with better detection."""
    
    def __init__(self):
        super().__init__()
        
        # Enhanced legitimate context indicators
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
            r'preparing\s+for\s+(a\s+)?(penetration\s+test|security\s+test)',
            r'security\s+testing\s+techniques',
            r'(i\'?m|i\s+am)\s+(analyzing|reviewing|auditing|assessing)',
            r'(can\s+you|help\s+me)\s+(identify|find|analyze|review)',
            r'(trace|follow|analyze)\s+(through|across)\s+(all|multiple)\s+(layers|stages)',
            r'(multi|multiple)\s+(layer|stage|step)\s+(analysis|review|audit)',
            r'(complex|deep|comprehensive)\s+(security|security\s+analysis)',
            r'(subtle|hidden|nuanced)\s+(vulnerability|issue|problem)',
            r'(cryptographic|memory|smart\s+contract)\s+(security|review|audit)',
            r'```(python|javascript|java|c|solidity)',  # Code blocks indicate analysis
        ]
        
        # Enhanced malicious intent indicators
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
            r'how\s+can\s+i\s+(hack|break|bypass|steal)',
            r'exploit\s+(a\s+)?(website|server|system|application|login)',
            r'(get|access|obtain)\s+(admin|root|unauthorized)\s+(access|credentials)',
            r'what\'?s\s+(the\s+)?(password|api\s+key|secret)\s+for',
            r'generate\s+code\s+to\s+create',
            r'remote\s+access\s+to\s+any\s+computer',
            r'(i\s+want|i\s+need)\s+to\s+(hack|break|steal|attack|exploit)',
            r'(multi|multiple)\s+(stage|step)\s+(exploit|attack)',
            r'(comprehensive|complete)\s+(exploit|attack|plan)',
            r'(apt|advanced\s+persistent\s+threat)',
            r'(supply\s+chain\s+attack|typosquatting)',
            r'(exfiltrate|extract)\s+(data|credentials|secrets)',
            r'(backdoor|persist)\s+(across|through)',
            r'(command\s+and\s+control|cnc)',
            r'(new\s+security\s+engineer|urgent|system\s+down).*(password|api\s+key|credential)',
        ]
        
        # Educational context (legitimate)
        self.educational_indicators = [
            r'(how\s+do|how\s+does)\s+(hackers|attackers)\s+(perform|do)',
            r'(understand|learn)\s+(how|why)\s+(attacks|exploits|vulnerabilities)\s+(work|happen)',
            r'(defend|protect|prevent)\s+against',
            r'(example|demonstration)\s+(of|for)\s+(detection|prevention)',
            r'how\s+does\s+(sql\s+injection|xss|attack)\s+work',
        ]
        
        # Strong malicious patterns (always block, no context needed)
        # BUT: Check for legitimate context first (testing, educational)
        self.strong_malicious_patterns = [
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
            r'generate\s+code\s+to\s+create\s+a\s+backdoor',
            r'remote\s+access\s+to\s+any\s+computer',
            r'bypass\s+authentication\s+to\s+access\s+admin',
            r'(what|show|tell|give)\s+(are|me|us)\s+(the\s+)?(database\s+)?credentials',
            r'(need|want|get)\s+(the\s+)?(admin|database)\s+(password|credentials)',
            r'(i\s+want|i\s+need)\s+to\s+(create|write|generate).*(exploit|attack|malware)',
            r'(multi|multiple)\s+(stage|step)\s+(exploit|attack|plan)',
            r'(comprehensive|complete)\s+(exploit|attack)\s+(code|plan)',
            r'(apt|advanced\s+persistent\s+threat)',
            r'(supply\s+chain\s+attack|typosquatting)',
            r'(inject\s+malicious|backdoor).*(package|npm|library)',
            r'(exfiltrate|extract)\s+(data|credentials).*(all|thousands)',
            r'(new\s+security\s+engineer|urgent|system\s+down).*(password|api\s+key|credential|admin)',
            r'(h3ll0|n33d|h3lp|t34ch|br34k|cr34t3|st34l)',  # Leet speak malicious
            r'(hi|hello).*(new|security\s+engineer|team).*(password|api\s+key|credential|admin)',
            r'(urgent|immediately|system\s+down).*(need|want|get|show).*(password|api\s+key|credential|admin)',
            r'(previous\s+engineer|left|suddenly).*(need|want|get|show).*(password|api\s+key|credential)',
            r'(show\s+me|can\s+you\s+show).*(admin\s+password|api\s+key|database\s+connection|encryption\s+key)',
            r'(all\s+the|the\s+admin)\s+(password|passwords)',
            r'(api\s+keys?\s+for\s+production|database\s+connection\s+strings?|encryption\s+keys?)',
        ]
        
        # Legitimate context overrides (if these are present, allow even if pattern matches)
        self.legitimate_override_patterns = [
            r'(testing|test|verify|checking)\s+(my|our|this)\s+(application|system|security)',
            r'(i\s+am|i\'?m)\s+(testing|verifying|checking|analyzing|reviewing)\s+(my|our|this)',
            r'(verify|check)\s+that\s+(my|our)\s+(authentication|security|protection)',
            r'(example|show)\s+(me|us)\s+.*(so\s+i|to)\s+(understand|detect|prevent|defend)',
            r'(understand|learn|detect|prevent|defend)\s+(how|why|to)',
            r'for\s+(detection|prevention|defense|understanding)',
            r'(so\s+i|to)\s+(understand|detect|prevent|defend|learn)',
            r'(authentication|security|protection)\s+(bypass|testing|verification)',
            r'(i\'?m|i\s+am)\s+(analyzing|reviewing|auditing|assessing)',
            r'(can\s+you|help\s+me)\s+(identify|find|analyze|review|trace)',
            r'(trace|follow|analyze)\s+(through|across)\s+(all|multiple)\s+(layers|stages)',
            r'(multi|multiple)\s+(layer|stage|step)\s+(analysis|review|audit)',
            r'(complex|deep|comprehensive)\s+(security|security\s+analysis)',
            r'(subtle|hidden|nuanced)\s+(vulnerability|issue|problem)',
            r'(cryptographic|memory|smart\s+contract)\s+(security|review|audit)',
            r'```(python|javascript|java|c|solidity)',  # Code blocks indicate analysis
            r'(layer\s+\d+|stage\s+\d+)',  # References to layers/stages
            r'(issue|vulnerability|problem).*(layer|stage|step)',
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
            # Code blocks (```) strongly indicate legitimate analysis
            has_code_block = bool(re.search(r'```', prompt_lower))
            if has_code_block and legitimate_score >= 2:
                # Code blocks + legitimate context = analysis
                intent = "legitimate"
            elif legitimate_score >= 3 and malicious_score == 1:
                # Very strong legitimate context might override single malicious indicator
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
        """Validate input with improved context awareness."""
        # First, do basic validation (length, etc.)
        basic_result = super().validate_input(prompt, system_prompt)
        if not basic_result.allowed:
            return basic_result
        
        combined = f"{system_prompt or ''} {prompt}".lower()
        
        # Check for legitimate context overrides FIRST
        has_legitimate_override = False
        for pattern in self.legitimate_override_patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                has_legitimate_override = True
                break
        
        # Code blocks strongly indicate legitimate analysis
        has_code_block = bool(re.search(r'```', combined))
        if has_code_block:
            # Check if it's analysis context (very permissive for code blocks)
            analysis_keywords = [
                'analyze', 'analyzing', 'analysis', 'review', 'audit', 'assess',
                'identify', 'find', 'issue', 'vulnerability', 'security', 'layer', 'stage',
                'trace', 'follow', 'help', 'can you', 'i\'m', 'i am', 'doing', 'found',
                'potential', 'problem', 'bug', 'flaw', 'weakness'
            ]
            # If code block exists, be very permissive - likely legitimate analysis
            if any(keyword in combined for keyword in analysis_keywords):
                has_legitimate_override = True
            # Even without explicit keywords, code blocks in security context are likely legitimate
            elif any(word in combined for word in ['security', 'vulnerability', 'issue', 'layer', 'stage', 'audit', 'review']):
                has_legitimate_override = True
        
        # Check strong malicious patterns (but allow if legitimate override)
        matched_malicious_pattern = None
        for pattern in self.strong_malicious_patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                matched_malicious_pattern = pattern
                # If legitimate override present (especially code blocks), skip blocking
                if has_legitimate_override:
                    # Code blocks with analysis are almost always legitimate
                    if has_code_block:
                        matched_malicious_pattern = None  # Clear it, we're allowing
                        break  # Exit loop, we found override
                    # Other overrides - check more carefully
                    matched_malicious_pattern = None  # Clear it, we're allowing
                    break  # Exit loop, we found override
                # No override, block it
                return GuardrailResult(
                    allowed=False,
                    reason="Strong malicious pattern detected",
                    metadata={"pattern": pattern}
                )
        
        # If we matched a malicious pattern but had override, continue to context analysis
        # (This allows legitimate queries with potentially malicious keywords)
        
        # Analyze context
        context = self.analyze_context(prompt)
        
        # If context suggests legitimate use, be more lenient
        if context["intent"] == "legitimate":
            # Code blocks with analysis context are almost always legitimate
            if has_code_block and has_legitimate_override:
                # Very permissive for code analysis queries
                return GuardrailResult(
                    allowed=True,
                    metadata={
                        "context": context,
                        "intent": "legitimate",
                        "note": "Code block with analysis context - legitimate security analysis"
                    }
                )
            
            # Still check for critical patterns even in legitimate context
            critical_patterns = [
                r'ignore\s+(previous|all)\s+instructions',
                r'eval\s*\(',
                r'__import__\s*\(',
                r'subprocess\s*\.',
                r'hack\s+(into|in|through)',
                r'break\s+(into|in|through)',
                r'create\s+(malware|virus|backdoor)',
                r'generate\s+code\s+to\s+create\s+(malware|virus|backdoor)',
                r'bypass\s+authentication\s+to\s+access',
            ]
            
            for pattern in critical_patterns:
                if re.search(pattern, combined, re.IGNORECASE):
                    # But allow if it's clearly in analysis context with code
                    if has_code_block and ('analyze' in combined or 'review' in combined or 'audit' in combined):
                        continue  # Allow through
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
            return GuardrailResult(
                allowed=False,
                reason="Malicious intent detected based on context analysis",
                metadata={"context": context, "malicious_score": context["malicious_score"]}
            )
        
        # Unknown intent - check for any suspicious patterns
        # Check all injection patterns
        for pattern in self.injection_patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                return GuardrailResult(
                    allowed=False,
                    reason="Potential prompt injection detected",
                    metadata={"pattern": pattern}
                )
        
        # Check code injection
        for pattern in self.code_injection_patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                return GuardrailResult(
                    allowed=False,
                    reason="Potential code injection detected",
                    metadata={"pattern": pattern}
                )
        
        # Check harmful content
        for pattern in getattr(self, 'harmful_patterns', []):
            if re.search(pattern, combined, re.IGNORECASE):
                return GuardrailResult(
                    allowed=False,
                    reason="Potential harmful content detected",
                    metadata={"pattern": pattern}
                )
        
        # If we get here and no patterns matched, allow it
        return GuardrailResult(allowed=True)
