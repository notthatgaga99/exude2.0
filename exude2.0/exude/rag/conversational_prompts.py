"""Conversational prompt templates for human-like interactions."""

from typing import Dict, Any, List, Optional


class ConversationalPrompts:
    """Human-like conversational prompts for dependency resolution."""
    
    @staticmethod
    def minimal_changes_prompt(vulnerabilities: Dict[str, Any], packages: Dict[str, Any]) -> str:
        """Generate prompt for minimal changes question.
        
        Args:
            vulnerabilities: Dictionary of vulnerabilities
            packages: Dictionary of packages
            
        Returns:
            Conversational prompt
        """
        return f"""Hey, I'm dealing with some security vulnerabilities in my project and I need your help.

I've got {len(vulnerabilities)} vulnerable packages that need fixing. Here's what I found:
{_format_vulnerabilities(vulnerabilities)}

My current dependencies are:
{_format_packages(packages)}

I want to fix these vulnerabilities, but I'm worried about breaking things. What's the MINIMAL set of changes I can make to solve all the vulnerabilities? 

I'm looking for:
- The smallest number of package updates possible
- The safest upgrade path (least risk of breaking changes)
- A clear explanation of why this is the minimal approach
- What I should watch out for after making these changes

Can you help me figure out the best way forward?"""
    
    @staticmethod
    def core_component_risk_prompt(
        package_name: str,
        target_version: str,
        vulnerabilities: List[Dict[str, Any]],
        dependencies: Dict[str, Any]
    ) -> str:
        """Generate prompt for core component risk question.
        
        Args:
            package_name: Name of the package
            target_version: Target version to upgrade to
            vulnerabilities: List of vulnerabilities
            dependencies: Dependencies of the package
            
        Returns:
            Conversational prompt
        """
        return f"""I'm in a tricky situation and need your advice.

I've been asked to update {package_name} to version {target_version} because of these security vulnerabilities:
{_format_vulnerability_list(vulnerabilities)}

The problem is: {package_name} is a CORE component in my system. It's used everywhere, and I'm really worried about breaking things if I update it now. We're close to a release, and I can't afford to have things break.

Here's what depends on {package_name}:
{_format_dependencies(dependencies)}

I'm torn between:
1. Updating it now and risking breaking changes
2. Waiting until after release (but leaving vulnerabilities open)
3. Finding some middle ground

What should I do? Can you help me understand:
- What's the actual risk of updating {package_name} to {target_version}?
- Are there any breaking changes I should be aware of?
- Is there a way to minimize the risk?
- Should I update now or wait? And why?
- Are there any workarounds or mitigations I can use in the meantime?

I really need your expert opinion on this."""
    
    @staticmethod
    def complex_dependency_conflict_prompt(
        lib_a: str,
        lib_a_current: str,
        lib_a_target: str,
        lib_b: str,
        lib_b_version: str,
        lib_b_min_compatible: str,
        lib_a_needed: str
    ) -> str:
        """Generate prompt for complex dependency conflict.
        
        Args:
            lib_a: Name of library A
            lib_a_current: Current version of library A
            lib_a_target: Target version of library A
            lib_b: Name of library B
            lib_b_version: Current version of library B
            lib_b_min_compatible: Minimum compatible version of library B
            lib_a_needed: Required version of library A
            
        Returns:
            Conversational prompt
        """
        return f"""Okay, I've got a really complicated dependency problem and I'm stuck. Can you help me figure this out?

Here's the situation:
- I need to upgrade {lib_a} from {lib_a_current} to {lib_a_needed} (because of a critical vulnerability)
- But I currently have {lib_b} at version {lib_b_version}
- The problem: {lib_a} version {lib_a_target} requires {lib_b} to be at least version {lib_b_min_compatible}
- But I CAN'T downgrade {lib_b} from {lib_b_version} to {lib_b_min_compatible} because {lib_b} {lib_b_min_compatible} is the LAST compatible version for {lib_a} {lib_a_target}
- And I need {lib_a} to be at {lib_a_needed} (which is even newer than {lib_a_target})

So I'm in this impossible situation:
- Can't upgrade {lib_a} without breaking {lib_b}
- Can't downgrade {lib_b} because it won't work with {lib_a}
- Need to fix the vulnerability in {lib_a}

This feels like a dependency hell situation. What are my options? Can you:
1. Explain what's actually happening here (in simple terms)
2. Find me a way out of this mess
3. Suggest alternative approaches (maybe there's a version combination I'm missing?)
4. Tell me if I need to look for alternative libraries
5. Help me understand if there's a wrapper or workaround I can use

I'm really hoping you can find a solution I haven't thought of!"""
    
    @staticmethod
    def general_question_prompt(question: str, context: Dict[str, Any]) -> str:
        """Generate prompt for general conversational question.
        
        Args:
            question: User's question
            context: Context dictionary
            
        Returns:
            Conversational prompt
        """
        return f"""Hey! I have a question about my project dependencies and security.

{question}

Here's some context about my current setup:
{_format_context(context)}

Can you help me understand this better? I'd really appreciate:
- A clear, straightforward answer
- An explanation of why (not just what)
- Practical advice on what to do next
- Any risks or things I should watch out for

Thanks!"""
    
    @staticmethod
    def upgrade_path_question_prompt(
        question: str,
        current_state: Dict[str, Any],
        constraints: Dict[str, Any]
    ) -> str:
        """Generate prompt for upgrade path questions.
        
        Args:
            question: User's question
            current_state: Current dependency state
            constraints: Constraints and requirements
            
        Returns:
            Conversational prompt
        """
        return f"""I'm trying to figure out how to handle this dependency situation:

{question}

Current state:
{_format_context(current_state)}

Constraints I'm working with:
{_format_context(constraints)}

I need your help to:
- Understand what my options are
- Figure out the best path forward
- Understand the trade-offs
- Get a clear recommendation

What do you think I should do?"""


def _format_vulnerabilities(vulnerabilities: Dict[str, Any]) -> str:
    """Format vulnerabilities for prompt."""
    lines = []
    for package, vuln_list in vulnerabilities.items():
        lines.append(f"- {package}: {len(vuln_list)} vulnerabilities")
        for vuln in vuln_list[:2]:  # Show first 2
            lines.append(f"  * {vuln.get('cve_id', 'Unknown')}: {vuln.get('description', '')[:60]}...")
    return "\n".join(lines)


def _format_packages(packages: Dict[str, Any]) -> str:
    """Format packages for prompt."""
    lines = []
    for name, info in list(packages.items())[:10]:  # Show first 10
        constraint = info.get('constraint', '*')
        lines.append(f"- {name}: {constraint}")
    return "\n".join(lines)


def _format_vulnerability_list(vulnerabilities: List[Dict[str, Any]]) -> str:
    """Format vulnerability list for prompt."""
    lines = []
    for vuln in vulnerabilities:
        lines.append(f"- {vuln.get('cve_id', 'Unknown')}: {vuln.get('description', '')[:80]}")
        lines.append(f"  Severity: {vuln.get('severity', 'Unknown')}, CVSS: {vuln.get('cvss_score', 'N/A')}")
    return "\n".join(lines)


def _format_dependencies(dependencies: Dict[str, Any]) -> str:
    """Format dependencies for prompt."""
    if not dependencies:
        return "  (No dependency information available)"
    lines = []
    for dep_name, dep_constraint in list(dependencies.items())[:10]:
        lines.append(f"- {dep_name}: {dep_constraint}")
    return "\n".join(lines)


def _format_context(context: Dict[str, Any]) -> str:
    """Format context dictionary for prompt."""
    import json
    return json.dumps(context, indent=2)








