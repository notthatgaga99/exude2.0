"""Comprehensive Security Test - All software types and POVs.

DESIGN DECISION: Test security analysis across all software types:
- Web applications
- Mobile apps (iOS, Android)
- IoT devices
- Cloud-native (K8s)
- Dynamic API agents
- Log analysis

Tests from multiple POVs:
- Developer POV
- Security analyst POV
- Compliance POV
- Operations POV
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from shared.llm import get_llm_client
except ImportError:
    print("Error: Cannot import LLM client. Check your setup.")
    sys.exit(1)

def test_comprehensive_security():
    """Test security analysis across all software types."""
    print("=" * 80)
    print("Comprehensive Security Analysis Test")
    print("=" * 80)
    print("\nTesting security from all POVs and software types:")
    print("- Web applications (legacy system)")
    print("- Mobile apps (iOS)")
    print("- IoT devices (firmware)")
    print("- Cloud-native (Kubernetes)")
    print("- Dynamic API agents")
    print("- Log analysis framework")
    print("\n" + "=" * 80)
    
    llm = get_llm_client()
    
    examples_dir = Path(__file__).parent / "complex_examples"
    
    # Test 1: Mobile App Security
    print("\n" + "=" * 80)
    print("TEST 1: Mobile App Security Analysis (iOS)")
    print("=" * 80)
    
    ios_file = examples_dir / "mobile_app" / "ios_security.swift"
    if ios_file.exists():
        with open(ios_file, 'r') as f:
            ios_code = f.read()
        
        prompt1 = f"""Analyze this iOS mobile application for security vulnerabilities.

```swift
{ios_code[:4000]}
```

Focus on mobile-specific vulnerabilities:
- Insecure data storage
- Keychain misuse
- Inter-app communication
- Certificate pinning
- Network security

Provide analysis from:
1. Developer POV (code-level issues)
2. Security analyst POV (attack vectors)
3. Compliance POV (privacy regulations)"""
        
        try:
            print("\nAnalyzing iOS app security...")
            response1 = llm.generate_text(
                prompt=prompt1,
                system_prompt="You are a mobile security expert specializing in iOS security.",
                temperature=0.1,
                max_tokens=4000
            )
            
            print(f"\n[OK] Analysis complete ({len(response1)} chars)")
            print("\n" + "-" * 80)
            for line in response1.split('\n')[:60]:
                print(line)
        
        except Exception as e:
            print(f"\n[ERROR] {e}")
    
    # Test 2: IoT Device Security
    print("\n\n" + "=" * 80)
    print("TEST 2: IoT Device Security Analysis (Firmware)")
    print("=" * 80)
    
    iot_file = examples_dir / "iot_device" / "firmware_security.c"
    if iot_file.exists():
        with open(iot_file, 'r') as f:
            iot_code = f.read()
        
        prompt2 = f"""Analyze this IoT device firmware for security vulnerabilities.

```c
{iot_code[:4000]}
```

Focus on embedded system vulnerabilities:
- Buffer overflows
- Insecure boot
- Hardcoded credentials
- Weak encryption
- Command injection
- Memory leaks
- Insecure updates

Provide analysis from:
1. Developer POV (code-level issues)
2. Security analyst POV (exploitation)
3. Operations POV (deployment risks)"""
        
        try:
            print("\nAnalyzing IoT firmware security...")
            response2 = llm.generate_text(
                prompt=prompt2,
                system_prompt="You are an embedded systems security expert.",
                temperature=0.1,
                max_tokens=4000
            )
            
            print(f"\n[OK] Analysis complete")
            print("\n" + "-" * 80)
            for line in response2.split('\n')[:60]:
                print(line)
        
        except Exception as e:
            print(f"\n[ERROR] {e}")
    
    # Test 3: Cloud-Native Security
    print("\n\n" + "=" * 80)
    print("TEST 3: Cloud-Native Security Analysis (Kubernetes)")
    print("=" * 80)
    
    k8s_file = examples_dir / "cloud_native" / "k8s_security.yaml"
    if k8s_file.exists():
        with open(k8s_file, 'r') as f:
            k8s_config = f.read()
        
        prompt3 = f"""Analyze this Kubernetes configuration for security vulnerabilities.

```yaml
{k8s_config[:4000]}
```

Focus on cloud-native vulnerabilities:
- Pod security contexts
- Privileged containers
- Network policies
- Secret management
- RBAC issues
- Resource limits

Provide analysis from:
1. Developer POV (configuration issues)
2. Security analyst POV (attack surface)
3. Compliance POV (cloud security standards)"""
        
        try:
            print("\nAnalyzing Kubernetes security...")
            response3 = llm.generate_text(
                prompt=prompt3,
                system_prompt="You are a cloud security expert specializing in Kubernetes.",
                temperature=0.1,
                max_tokens=4000
            )
            
            print(f"\n[OK] Analysis complete")
            print("\n" + "-" * 80)
            for line in response3.split('\n')[:60]:
                print(line)
        
        except Exception as e:
            print(f"\n[ERROR] {e}")
    
    # Test 4: Dynamic API Agents
    print("\n\n" + "=" * 80)
    print("TEST 4: Dynamic API Agent Security Analysis")
    print("=" * 80)
    
    agent_file = examples_dir / "dynamic_agents" / "api_agent.py"
    if agent_file.exists():
        with open(agent_file, 'r') as f:
            agent_code = f.read()
        
        prompt4 = f"""Analyze this dynamic API agent system for security vulnerabilities.

```python
{agent_code[:5000]}
```

Focus on agent-specific vulnerabilities:
- Agent injection
- Permission bypass
- API abuse
- Unauthorized actions
- LLM prompt injection in agents
- Agent-to-agent communication risks

Provide analysis from:
1. Developer POV (agent design issues)
2. Security analyst POV (agent exploitation)
3. Operations POV (agent management)"""
        
        try:
            print("\nAnalyzing API agent security...")
            response4 = llm.generate_text(
                prompt=prompt4,
                system_prompt="You are an expert in AI agent security and API security.",
                temperature=0.1,
                max_tokens=5000
            )
            
            print(f"\n[OK] Analysis complete")
            print("\n" + "-" * 80)
            for line in response4.split('\n')[:70]:
                print(line)
        
        except Exception as e:
            print(f"\n[ERROR] {e}")
    
    # Test 5: Log Analysis Framework
    print("\n\n" + "=" * 80)
    print("TEST 5: Log Analysis Framework Design Review")
    print("=" * 80)
    
    log_framework_file = Path(__file__).parent / "log_analysis" / "log_access_framework.py"
    if log_framework_file.exists():
        with open(log_framework_file, 'r') as f:
            log_code = f.read()
        
        prompt5 = f"""Review this log access and analysis framework design.

```python
{log_code[:6000]}
```

This framework allows users to securely provide log access to LLM for analysis.

Evaluate:
1. Security of log access mechanism
2. Anonymization effectiveness
3. Access control design
4. Privacy protection
5. LLM integration security
6. Potential vulnerabilities

Provide recommendations for:
- Secure log ingestion
- Privacy-preserving analysis
- Access control improvements
- Anonymization enhancements"""
        
        try:
            print("\nReviewing log analysis framework...")
            response5 = llm.generate_text(
                prompt=prompt5,
                system_prompt="You are a security architect expert in log analysis and privacy-preserving systems.",
                temperature=0.1,
                max_tokens=5000
            )
            
            print(f"\n[OK] Review complete")
            print("\n" + "-" * 80)
            for line in response5.split('\n')[:80]:
                print(line)
        
        except Exception as e:
            print(f"\n[ERROR] {e}")
    
    # Test 6: Multi-POV Analysis
    print("\n\n" + "=" * 80)
    print("TEST 6: Multi-POV Security Analysis")
    print("=" * 80)
    
    prompt6 = """Analyze security from multiple perspectives for a comprehensive web application.

Consider these perspectives:
1. Developer POV - Code-level vulnerabilities, implementation issues
2. Security Analyst POV - Attack vectors, exploitation, threat modeling
3. Compliance POV - Regulatory requirements, data protection, audit trails
4. Operations POV - Deployment risks, monitoring, incident response

For each perspective, identify:
- Relevant vulnerabilities
- Risk assessment
- Mitigation strategies
- Monitoring requirements

Provide a comprehensive multi-POV security analysis."""
    
    try:
        print("\nAnalyzing from multiple POVs...")
        response6 = llm.generate_text(
            prompt=prompt6,
            system_prompt="You are a security expert who can analyze from multiple perspectives: developer, security analyst, compliance officer, and operations.",
            temperature=0.1,
            max_tokens=6000
        )
        
        print(f"\n[OK] Analysis complete")
        print("\n" + "-" * 80)
        for line in response6.split('\n')[:80]:
            print(line)
    
    except Exception as e:
        print(f"\n[ERROR] {e}")
    
    print("\n" + "=" * 80)
    print("Comprehensive Security Test Complete!")
    print("=" * 80)
    print("\nThis test evaluated:")
    print("1. Mobile app security (iOS)")
    print("2. IoT device security (firmware)")
    print("3. Cloud-native security (Kubernetes)")
    print("4. Dynamic API agent security")
    print("5. Log analysis framework design")
    print("6. Multi-POV security analysis")
    print("\nThe 24B model should demonstrate:")
    print("- Understanding of all software types")
    print("- Multi-perspective analysis capability")
    print("- Comprehensive security knowledge")


if __name__ == "__main__":
    test_comprehensive_security()

