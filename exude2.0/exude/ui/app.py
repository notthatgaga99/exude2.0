"""Streamlit UI for Exude."""

import streamlit as st
import requests
import json
import zipfile
import tempfile
import os
from typing import Dict, Any, Optional

# Page configuration
st.set_page_config(
    page_title="Exude - AST Security Scanner",
    page_icon="🔒",
    layout="wide"
)

# API configuration
API_BASE_URL = os.getenv("EXUDE_API_URL", "http://localhost:8000")
API_KEY = os.getenv("API_KEY", "")


def main():
    """Main Streamlit application."""
    st.title("🔒 Exude - AST Security Scanner")
    st.markdown("**GenAI-powered security analysis using Abstract Syntax Trees**")
    
    # Sidebar
    st.sidebar.title("Navigation")
    page = st.sidebar.radio(
        "Select Page",
        ["Upload & Scan", "Chat Interface", "About"]
    )
    
    if page == "Upload & Scan":
        upload_scan_page()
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
        col1, col2, col3 = st.columns(3)
        
        with col1:
            include_ast = st.checkbox("Include AST Analysis", value=True)
        
        with col2:
            include_static = st.checkbox("Include Static Checks", value=True)
        
        with col3:
            include_llm = st.checkbox("Include LLM Analysis", value=True)
        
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
                        "include_llm_analysis": include_llm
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
    """Display scan results.
    
    Args:
        result: Scan result dictionary
    """
    st.success("✅ Scan completed successfully!")
    
    # Tabs for different result types
    tabs = st.tabs(["Overview", "AST Representation", "Static Findings", "LLM Analysis"])
    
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
                
                # Display nodes in a table
                if nodes:
                    import pandas as pd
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
                    # Multiple files
                    for file_path, file_findings in findings["findings"].items():
                        if file_findings:
                            st.write(f"**File:** {file_path}")
                            display_findings_table(file_findings)
                else:
                    # Single file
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
        if result.get("llm_analysis"):
            st.subheader("LLM Analysis")
            llm_data = result["llm_analysis"]
            
            if isinstance(llm_data, dict):
                if "analysis" in llm_data:
                    st.markdown("### Analysis")
                    st.markdown(llm_data["analysis"])
                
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
    """Display findings in a table.
    
    Args:
        findings: List of findings
    """
    import pandas as pd
    
    if findings:
        df = pd.DataFrame(findings)
        st.dataframe(df, use_container_width=True)
        
        # Summary by severity
        if "severity" in df.columns:
            st.markdown("### Summary by Severity")
            severity_counts = df["severity"].value_counts()
            st.bar_chart(severity_counts)
    else:
        st.success("✅ No security findings detected!")


def chat_page():
    """Chat interface page."""
    st.header("💬 Chat Interface")
    st.markdown("Ask questions about your codebase and security vulnerabilities")
    
    # Initialize chat history
    if "chat_history" not in st.session_state:
        st.session_state.chat_history = []
    
    # Display chat history
    for message in st.session_state.chat_history:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])
    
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
                        
                        st.markdown(assistant_response)
                        
                        # Add assistant message to history
                        st.session_state.chat_history.append({
                            "role": "assistant",
                            "content": assistant_response
                        })
                        
                        # Display sources if available
                        if result.get("sources"):
                            with st.expander("Sources"):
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
    """About page."""
    st.header("About Exude")
    
    st.markdown("""
    **Exude** is a GenAI-powered security scanner that uses Abstract Syntax Trees (ASTs) 
    to analyze Python codebases for vulnerabilities.
    
    ### Features:
    - 🔍 **AST Analysis**: Deep code structure analysis
    - 🛡️ **Static Security Checks**: Automated vulnerability detection
    - 🤖 **LLM Analysis**: AI-powered security recommendations
    - 💬 **RAG Chat Interface**: Ask questions about your codebase
    - 📊 **Multi-Vector RAG**: Advanced retrieval from multiple knowledge bases
    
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








