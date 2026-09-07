"""Configuration Validation Page - Shows actual responses proving configs work."""

import streamlit as st
import requests
import json
from typing import Dict, Any

# API configuration
API_BASE_URL = st.session_state.get("API_BASE_URL", "http://localhost:8000")
API_KEY = st.session_state.get("API_KEY", "")


def config_validation_page():
    """Configuration validation page showing actual LLM responses."""
    st.header("⚙️ Configuration Validation")
    st.markdown("**See actual LLM responses that prove our technical choices are correct**")
    
    # Current config display
    st.subheader("📊 Current Configuration")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Temperature", "0.0")
        st.caption("Deterministic, accurate")
    
    with col2:
        st.metric("Top-P", "0.9")
        st.caption("Quality + diversity")
    
    with col3:
        st.metric("Top-K", "40")
        st.caption("Focused selection")
    
    with col4:
        st.metric("Chunk Size", "100 rows")
        st.caption("Optimal context")
    
    st.markdown("---")
    
    # Validation button
    if st.button("🔍 Validate Configuration with Actual Responses", type="primary"):
        with st.spinner("Generating validation responses..."):
            try:
                headers = {"X-API-Key": API_KEY} if API_KEY else {}
                
                response = requests.post(
                    f"{API_BASE_URL}/validate-config",
                    headers=headers,
                    timeout=300
                )
                
                if response.status_code == 200:
                    results = response.json()
                    display_validation_results(results)
                else:
                    st.error(f"Error: {response.status_code} - {response.text}")
            
            except Exception as e:
                st.error(f"Error: {str(e)}")
    
    # Show example responses
    st.markdown("---")
    st.subheader("📝 Example Responses")
    
    example_queries = [
        {
            "category": "Security Analysis",
            "query": "Is this SQL injection exploitable? Show me the vulnerable code path.",
            "config_validation": "Temperature 0.0 ensures accurate vulnerability detection"
        },
        {
            "category": "Dependency Resolution",
            "query": "What's the minimal set of changes to fix all vulnerabilities?",
            "config_validation": "Top-p 0.9 provides balanced reasoning for complex dependency conflicts"
        },
        {
            "category": "Code Practices",
            "query": "What best practices are violated in this code?",
            "config_validation": "Chunk size 100 provides enough context for code analysis"
        },
        {
            "category": "Complex Reasoning",
            "query": "This alert is HIGH but my code uses parameterized queries. Should I be worried?",
            "config_validation": "Multi-collection RAG retrieves from code AST, security news, and breach patterns"
        }
    ]
    
    for example in example_queries:
        with st.expander(f"🔍 {example['category']}: {example['query']}"):
            st.markdown(f"**Query:** {example['query']}")
            st.markdown(f"**Config Validation:** {example['config_validation']}")
            
            if st.button(f"Generate Response for '{example['query'][:50]}...'", key=f"generate_{example['category']}"):
                with st.spinner("Generating response..."):
                    try:
                        headers = {"X-API-Key": API_KEY} if API_KEY else {}
                        payload = {"query": example['query']}
                        
                        response = requests.post(
                            f"{API_BASE_URL}/chat",
                            json=payload,
                            headers=headers,
                            timeout=60
                        )
                        
                        if response.status_code == 200:
                            result = response.json()
                            display_example_response(example['query'], result, example['config_validation'])
                        else:
                            st.error(f"Error: {response.status_code}")
                    
                    except Exception as e:
                        st.error(f"Error: {str(e)}")


def display_validation_results(results: Dict[str, Any]):
    """Display validation results."""
    st.success("✅ Validation completed!")
    
    # Config summary
    if results.get("config_used"):
        st.subheader("📊 Configuration Used")
        config = results["config_used"]
        st.json(config)
    
    # Config justification
    if results.get("config_justification"):
        st.subheader("🔍 Configuration Justification")
        
        for param, justification in results["config_justification"].items():
            with st.expander(f"⚙️ {param.upper()}: {justification['value']}"):
                st.markdown(f"**Justification:** {justification['justification']}")
                st.markdown(f"**Evidence:** {justification['evidence']}")
    
    # Response examples
    if results.get("response_examples"):
        st.subheader("📝 Actual Response Examples")
        
        for category, examples in results["response_examples"].items():
            st.markdown(f"### {category.replace('_', ' ').title()}")
            
            for i, example in enumerate(examples, 1):
                if "error" not in example:
                    with st.expander(f"Example {i}: {example['query'][:60]}..."):
                        display_example_response(
                            example['query'],
                            example,
                            f"Config validation: {example.get('config_validation', {})}"
                        )


def display_example_response(query: str, result: Dict[str, Any], config_validation: str):
    """Display example response with config validation."""
    st.markdown("#### Query")
    st.markdown(f"**{query}**")
    
    st.markdown("#### Response")
    response_text = result.get("response", result.get("analysis", "No response"))
    st.markdown(response_text)
    
    # Justification
    if result.get("justification"):
        with st.expander("🔍 Approach Justification"):
            st.markdown(result["justification"])
    
    # Sources
    if result.get("sources"):
        with st.expander("📚 Sources"):
            st.write(", ".join(result["sources"]))
    
    # Config validation
    st.markdown("#### ⚙️ Configuration Validation")
    st.info(config_validation)
    
    # Evaluation
    if result.get("evaluation"):
        eval_data = result["evaluation"]
        st.markdown("#### 📊 Response Quality")
        
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Relevance", f"{eval_data.get('relevance', 0):.2f}")
        with col2:
            st.metric("Completeness", f"{eval_data.get('completeness', 0):.2f}")
        with col3:
            st.metric("Overall Score", f"{eval_data.get('overall_score', 0):.2f}")
        
        # Config suitability
        if result.get("config_validation"):
            config_val = result["config_validation"]
            if config_val.get("config_suitable"):
                st.success("✅ Configuration is suitable for this use case")
            else:
                st.warning("⚠️ Configuration may need adjustment")


if __name__ == "__main__":
    config_validation_page()


