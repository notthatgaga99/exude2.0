"""Enhanced Streamlit UI for Exude with all new modules integrated."""

import streamlit as st
import requests
import json
import zipfile
import tempfile
import os
from typing import Dict, Any, Optional
import pandas as pd

# Page configuration
st.set_page_config(
    page_title="Exude - Enhanced Security Scanner",
    page_icon="🔒",
    layout="wide"
)

# API configuration
API_BASE_URL = os.getenv("EXUDE_API_URL", "http://localhost:8000")
API_KEY = os.getenv("API_KEY", "")


def main():
    """Main Streamlit application."""
    st.title("🔒 Exude - Enhanced Security Scanner")
    st.markdown("**GenAI-powered security analysis with code practice enforcement, library translation, and dynamic learning**")
    
    # Sidebar
    st.sidebar.title("Navigation")
    page = st.sidebar.radio(
        "Select Page",
        [
            "Upload & Scan",
            "Code Practice Analysis",
            "Library Call Translation",
            "Security News & Learning",
            "Config Validation",
            "Chat Interface",
            "About"
        ]
    )
    
    if page == "Upload & Scan":
        upload_scan_page()
    elif page == "Code Practice Analysis":
        code_practice_page()
    elif page == "Library Call Translation":
        library_translation_page()
    elif page == "Security News & Learning":
        security_news_page()
    elif page == "Config Validation":
        from exude.ui.config_validation_page import config_validation_page
        config_validation_page()
    elif page == "Chat Interface":
        chat_page()
    else:
        about_page()


def upload_scan_page():
    """Upload and scan codebase page."""
    st.header("Upload & Scan Codebase")
    
    # File upload
    uploaded_file = st.file_uploader(
        "Upload your codebase (ZIP file)",
        type="zip",
        help="Upload a ZIP file containing your Python codebase"
    )
    
    if uploaded_file:
        # Options
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            include_ast = st.checkbox("Include AST Analysis", value=True)
        
        with col2:
            include_static = st.checkbox("Include Static Checks", value=True)
        
        with col3:
            include_llm = st.checkbox("Include LLM Analysis", value=True)
        
        with col4:
            include_practices = st.checkbox("Include Code Practices", value=True)
        
        # Scan button
        if st.button("🔍 Scan Codebase", type="primary"):
            with st.spinner("Scanning codebase..."):
                try:
                    # Prepare file for upload
                    files = {"file": (uploaded_file.name, uploaded_file.getvalue(), "application/zip")}
                    
                    # API request
                    headers = {"X-API-Key": API_KEY} if API_KEY else {}
                    params = {
                        "include_ast": include_ast,
                        "include_static_checks": include_static,
                        "include_llm_analysis": include_llm,
                        "include_code_practices": include_practices
                    }
                    
                    response = requests.post(
                        f"{API_BASE_URL}/scan",
                        files=files,
                        headers=headers,
                        params=params,
                        timeout=300
                    )
                    
                    if response.status_code == 200:
                        result = response.json()
                        display_scan_results(result)
                    else:
                        st.error(f"Error: {response.status_code} - {response.text}")
                
                except Exception as e:
                    st.error(f"Error scanning codebase: {str(e)}")


def display_scan_results(result: Dict[str, Any]):
    """Display scan results with all new modules."""
    st.success("✅ Scan completed successfully!")
    
    # Tabs for different result types
    tabs = st.tabs([
        "Overview",
        "AST Representation",
        "Static Findings",
        "Code Practices",
        "Library Analysis",
        "LLM Analysis"
    ])
    
    with tabs[0]:
        st.subheader("Scan Overview")
        st.json(result)
    
    with tabs[1]:
        if result.get("ast_representation"):
            st.subheader("AST Representation")
            ast_data = result["ast_representation"]
            
            if isinstance(ast_data, dict) and "ast_representation" in ast_data:
                nodes = ast_data["ast_representation"]
                st.write(f"**Total Nodes:** {len(nodes)}")
                
                if nodes:
                    df = pd.DataFrame(nodes)
                    st.dataframe(df, use_container_width=True)
            else:
                st.json(ast_data)
        else:
            st.info("AST representation not included in scan")
    
    with tabs[2]:
        if result.get("static_findings"):
            st.subheader("Static Security Findings")
            findings = result["static_findings"]
            
            if isinstance(findings, dict):
                if "findings" in findings:
                    for file_path, file_findings in findings["findings"].items():
                        if file_findings:
                            st.write(f"**File:** {file_path}")
                            display_findings_table(file_findings)
                else:
                    if "findings" in findings:
                        display_findings_table(findings["findings"])
                    else:
                        st.json(findings)
            elif isinstance(findings, list):
                display_findings_table(findings)
            else:
                st.json(findings)
        else:
            st.info("Static findings not included in scan")
    
    with tabs[3]:
        if result.get("code_practices"):
            st.subheader("Code Practice Analysis")
            practices = result["code_practices"]
            
            if isinstance(practices, dict):
                # Violations
                if practices.get("violations"):
                    st.markdown("### ❌ Violations Found")
                    violations_df = pd.DataFrame(practices["violations"])
                    st.dataframe(violations_df, use_container_width=True)
                
                # Suggestions
                if practices.get("suggestions"):
                    st.markdown("### ✅ Good Practices Found")
                    suggestions_df = pd.DataFrame(practices["suggestions"])
                    st.dataframe(suggestions_df, use_container_width=True)
                
                # Summary
                if practices.get("summary"):
                    st.markdown("### 📊 Summary")
                    summary = practices["summary"]
                    col1, col2, col3 = st.columns(3)
                    with col1:
                        st.metric("Total Violations", summary.get("total_violations", 0))
                    with col2:
                        st.metric("Total Suggestions", summary.get("total_suggestions", 0))
                    with col3:
                        st.metric("Good Practices", summary.get("good_practices_found", 0))
            else:
                st.json(practices)
        else:
            st.info("Code practice analysis not included in scan")
    
    with tabs[4]:
        if result.get("library_analysis"):
            st.subheader("Library Call Analysis")
            lib_analysis = result["library_analysis"]
            
            if isinstance(lib_analysis, dict):
                # Library information
                if lib_analysis.get("library_information"):
                    st.markdown("### 📚 Library Information")
                    for lib_name, lib_info in lib_analysis["library_information"].items():
                        with st.expander(f"📦 {lib_name}"):
                            st.json(lib_info)
                
                # Function translations
                if lib_analysis.get("translations"):
                    st.markdown("### 🔍 Function Translations")
                    translations_df = pd.DataFrame(lib_analysis["translations"])
                    st.dataframe(translations_df, use_container_width=True)
            else:
                st.json(lib_analysis)
        else:
            st.info("Library analysis not included in scan")
    
    with tabs[5]:
        if result.get("llm_analysis"):
            st.subheader("LLM Analysis")
            llm_data = result["llm_analysis"]
            
            if isinstance(llm_data, dict):
                if "analysis" in llm_data:
                    st.markdown("### Analysis")
                    st.markdown(llm_data["analysis"])
                
                if "justification" in llm_data:
                    st.markdown("### 🔍 Approach Justification")
                    st.markdown(llm_data["justification"])
                
                if "recommendations" in llm_data:
                    st.markdown("### Recommendations")
                    for rec in llm_data["recommendations"]:
                        st.markdown(f"- {rec}")
                
                if "sources" in llm_data:
                    st.markdown("### Sources")
                    st.write(", ".join(llm_data["sources"]))
            else:
                st.json(llm_data)
        else:
            st.info("LLM analysis not included in scan")


def display_findings_table(findings: list):
    """Display findings in a table."""
    if findings:
        df = pd.DataFrame(findings)
        st.dataframe(df, use_container_width=True)
        
        if "severity" in df.columns:
            st.markdown("### Summary by Severity")
            severity_counts = df["severity"].value_counts()
            st.bar_chart(severity_counts)
    else:
        st.success("✅ No security findings detected!")


def code_practice_page():
    """Code practice enforcement page."""
    st.header("🔍 Code Practice Analysis")
    st.markdown("Analyze your codebase for best practices violations and suggestions")
    
    uploaded_file = st.file_uploader(
        "Upload codebase for practice analysis",
        type="zip",
        help="Upload a ZIP file containing your Python codebase"
    )
    
    if uploaded_file and st.button("Analyze Code Practices", type="primary"):
        with st.spinner("Analyzing code practices..."):
            try:
                files = {"file": (uploaded_file.name, uploaded_file.getvalue(), "application/zip")}
                headers = {"X-API-Key": API_KEY} if API_KEY else {}
                
                response = requests.post(
                    f"{API_BASE_URL}/analyze-practices",
                    files=files,
                    headers=headers,
                    timeout=300
                )
                
                if response.status_code == 200:
                    result = response.json()
                    display_practice_results(result)
                else:
                    st.error(f"Error: {response.status_code} - {response.text}")
            
            except Exception as e:
                st.error(f"Error: {str(e)}")


def display_practice_results(result: Dict[str, Any]):
    """Display code practice results."""
    st.success("✅ Analysis completed!")
    
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Total Violations", result.get("total_violations", 0))
    with col2:
        st.metric("Total Suggestions", result.get("total_suggestions", 0))
    with col3:
        st.metric("Files Analyzed", result.get("total_files", 0))
    
    # Violations
    if result.get("violations"):
        st.markdown("### ❌ Violations")
        violations_df = pd.DataFrame(result["violations"])
        st.dataframe(violations_df, use_container_width=True)
    
    # Suggestions
    if result.get("suggestions"):
        st.markdown("### ✅ Good Practices")
        suggestions_df = pd.DataFrame(result["suggestions"])
        st.dataframe(suggestions_df, use_container_width=True)
    
    # Library information
    if result.get("library_information"):
        st.markdown("### 📚 Library Information")
        for lib_name, lib_info in result["library_information"].items():
            with st.expander(f"📦 {lib_name}"):
                st.json(lib_info)


def library_translation_page():
    """Library call translation page."""
    st.header("🔍 Library Call Translation")
    st.markdown("Translate library calls to understand what they do, security implications, and best practices")
    
    code_input = st.text_area(
        "Enter Python code with library calls",
        height=200,
        help="Paste code containing library function calls"
    )
    
    if code_input and st.button("Translate Library Calls", type="primary"):
        with st.spinner("Translating library calls..."):
            try:
                headers = {"X-API-Key": API_KEY} if API_KEY else {}
                payload = {"code": code_input}
                
                response = requests.post(
                    f"{API_BASE_URL}/translate-calls",
                    json=payload,
                    headers=headers,
                    timeout=60
                )
                
                if response.status_code == 200:
                    result = response.json()
                    display_translation_results(result)
                else:
                    st.error(f"Error: {response.status_code} - {response.text}")
            
            except Exception as e:
                st.error(f"Error: {str(e)}")


def display_translation_results(result: Dict[str, Any]):
    """Display library call translation results."""
    st.success("✅ Translation completed!")
    
    if isinstance(result, list):
        for translation in result:
            with st.expander(f"🔍 {translation.get('function', 'Unknown')} - {translation.get('library', 'Unknown')}"):
                st.markdown(f"**Purpose:** {translation.get('purpose', 'Unknown')}")
                st.markdown(f"**Security Level:** {translation.get('security_level', 'Unknown')}")
                
                if translation.get('security_implications'):
                    st.markdown("**Security Implications:**")
                    for impl in translation['security_implications']:
                        st.markdown(f"- {impl}")
                
                if translation.get('best_practices'):
                    st.markdown("**Best Practices:**")
                    for practice in translation['best_practices']:
                        st.markdown(f"- {practice}")
                
                if translation.get('documentation_url'):
                    st.markdown(f"**Documentation:** {translation['documentation_url']}")


def security_news_page():
    """Security news and learning page."""
    st.header("📰 Security News & Dynamic Learning")
    st.markdown("View recent security news and learn from breaches to adjust weights dynamically")
    
    days = st.slider("Days to look back", 1, 30, 7)
    
    if st.button("Fetch Security News", type="primary"):
        with st.spinner("Fetching security news..."):
            try:
                headers = {"X-API-Key": API_KEY} if API_KEY else {}
                params = {"days": days}
                
                response = requests.get(
                    f"{API_BASE_URL}/security-news",
                    headers=headers,
                    params=params,
                    timeout=60
                )
                
                if response.status_code == 200:
                    result = response.json()
                    display_security_news(result)
                else:
                    st.error(f"Error: {response.status_code} - {response.text}")
            
            except Exception as e:
                st.error(f"Error: {str(e)}")
    
    # Weight adjustments
    if st.button("View Weight Adjustments", type="secondary"):
        with st.spinner("Loading weight adjustments..."):
            try:
                headers = {"X-API-Key": API_KEY} if API_KEY else {}
                
                response = requests.get(
                    f"{API_BASE_URL}/weight-adjustments",
                    headers=headers,
                    timeout=60
                )
                
                if response.status_code == 200:
                    result = response.json()
                    display_weight_adjustments(result)
                else:
                    st.error(f"Error: {response.status_code} - {response.text}")
            
            except Exception as e:
                st.error(f"Error: {str(e)}")


def display_security_news(result: Dict[str, Any]):
    """Display security news results."""
    st.success("✅ News fetched!")
    
    news_items = result.get("news", [])
    patterns = result.get("patterns", [])
    
    st.markdown(f"### 📰 Recent Security News ({len(news_items)} items)")
    
    for item in news_items[:10]:  # Show first 10
        with st.expander(f"{item.get('source', 'Unknown')} - {item.get('id', 'Unknown')}"):
            st.markdown(f"**Summary:** {item.get('summary', 'N/A')}")
            st.markdown(f"**Severity:** {item.get('severity', 'N/A')}")
            st.markdown(f"**Published:** {item.get('published', 'N/A')}")
    
    if patterns:
        st.markdown(f"### 🔍 Learned Patterns ({len(patterns)} patterns)")
        patterns_df = pd.DataFrame(patterns)
        st.dataframe(patterns_df, use_container_width=True)


def display_weight_adjustments(result: Dict[str, Any]):
    """Display weight adjustments."""
    st.success("✅ Weight adjustments loaded!")
    
    adjustments = result.get("adjustments", {})
    
    if adjustments:
        st.markdown("### ⚖️ Dynamic Weight Adjustments")
        adjustments_df = pd.DataFrame([
            {"Issue": k, "Adjustment": v} for k, v in adjustments.items()
        ])
        st.dataframe(adjustments_df, use_container_width=True)
        
        st.info("💡 These adjustments are applied gradually (5% of learned value) to prevent destabilization")
    else:
        st.info("No weight adjustments available yet")


def chat_page():
    """Enhanced chat interface with justifications."""
    st.header("💬 Chat Interface")
    st.markdown("Ask questions about your codebase - responses include approach justifications")
    
    # Initialize chat history
    if "chat_history" not in st.session_state:
        st.session_state.chat_history = []
    
    # Display chat history
    for message in st.session_state.chat_history:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])
            
            # Show justification if available
            if message.get("justification"):
                with st.expander("🔍 Approach Justification"):
                    st.markdown(message["justification"])
    
    # Chat input
    user_query = st.chat_input("Ask a question about your codebase...")
    
    if user_query:
        # Add user message to history
        st.session_state.chat_history.append({
            "role": "user",
            "content": user_query
        })
        
        with st.chat_message("user"):
            st.markdown(user_query)
        
        # Get response from API
        with st.chat_message("assistant"):
            with st.spinner("Thinking..."):
                try:
                    headers = {"X-API-Key": API_KEY} if API_KEY else {}
                    payload = {"query": user_query}
                    
                    response = requests.post(
                        f"{API_BASE_URL}/chat",
                        json=payload,
                        headers=headers,
                        timeout=60
                    )
                    
                    if response.status_code == 200:
                        result = response.json()
                        assistant_response = result.get("response", "No response received")
                        justification = result.get("justification", "")
                        
                        st.markdown(assistant_response)
                        
                        # Show justification
                        if justification:
                            with st.expander("🔍 Approach Justification"):
                                st.markdown(justification)
                        
                        # Add assistant message to history
                        st.session_state.chat_history.append({
                            "role": "assistant",
                            "content": assistant_response,
                            "justification": justification
                        })
                        
                        # Display sources if available
                        if result.get("sources"):
                            with st.expander("📚 Sources"):
                                st.write(", ".join(result["sources"]))
                    else:
                        error_msg = f"Error: {response.status_code} - {response.text}"
                        st.error(error_msg)
                        st.session_state.chat_history.append({
                            "role": "assistant",
                            "content": error_msg
                        })
                
                except Exception as e:
                    error_msg = f"Error: {str(e)}"
                    st.error(error_msg)
                    st.session_state.chat_history.append({
                        "role": "assistant",
                        "content": error_msg
                    })
    
    # Clear chat button
    if st.button("Clear Chat"):
        st.session_state.chat_history = []
        st.rerun()


def about_page():
    """Enhanced about page."""
    st.header("About Exude")
    
    st.markdown("""
    **Exude** is a GenAI-powered security scanner that uses Abstract Syntax Trees (ASTs) 
    to analyze Python codebases for vulnerabilities.
    
    ### Features:
    - 🔍 **AST Analysis**: Deep code structure analysis
    - 🛡️ **Static Security Checks**: Automated vulnerability detection
    - 🤖 **LLM Analysis**: AI-powered security recommendations with justifications
    - 💬 **RAG Chat Interface**: Ask questions about your codebase
    - 📊 **Multi-Vector RAG**: Advanced retrieval from multiple knowledge bases
    - ✅ **Code Practice Enforcement**: Automatically detect violations and suggest improvements
    - 🔍 **Library Call Translation**: Understand what library calls do and their security implications
    - 📰 **Security News Analysis**: Learn from recent breaches and adjust weights dynamically
    - ⚖️ **Bidirectional Severity Adjustment**: Code can increase OR decrease alert severity
    - 🧠 **Dynamic Learning**: System learns from security news (stable, doesn't destabilize)
    
    ### Architecture:
    - **Backend**: FastAPI (async)
    - **Frontend**: Streamlit
    - **LLM**: Ollama (local, quantized)
    - **Vector DB**: Milvus
    - **Graph DB**: Neo4j
    - **Embeddings**: sentence-transformers
    
    ### Security:
    Following OWASP Top 10 best practices for secure coding.
    """)


if __name__ == "__main__":
    main()

