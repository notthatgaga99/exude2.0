"""Multi-vector RAG system for Exude using Milvus and knowledge bases."""

import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
import numpy as np

from shared.llm import get_llm_client
from shared.embeddings import get_embedding_client
from shared.vector_db import get_milvus_client
from shared.config import get_config

logger = logging.getLogger(__name__)


class RAGSystem:
    """Multi-vector RAG system for Exude security analysis."""
    
    # Knowledge base collections
    COLLECTIONS = {
        "cve": "cve_table",
        "dependency": "dependency_info",
        "lib_function": "lib_function",
        "software_graph": "software_graph"
    }
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize RAG system.
        
        Args:
            config: Optional configuration dictionary
        """
        if config is None:
            config = get_config()
        
        self.config = config
        self.llm_client = get_llm_client(config)
        self.embedding_client = get_embedding_client(config)
        self.milvus_client = get_milvus_client(config)
        
        # Load knowledge bases
        self.kb_paths = self._find_kb_paths()
        self._initialize_collections()
        self._load_knowledge_bases()
        
        logger.info("RAG system initialized")
    
    def _find_kb_paths(self) -> Dict[str, Path]:
        """Find knowledge base file paths.
        
        Returns:
            Dictionary mapping KB names to file paths
        """
        # Look for KB files in common locations
        kb_paths = {}
        
        # Check current directory and parent directories
        search_paths = [
            Path(__file__).parent.parent.parent / "sample_design",
            Path(__file__).parent.parent.parent.parent / "exude",
            Path(__file__).parent / "knowledge_bases"
        ]
        
        kb_files = {
            "cve": ["CVE_table.json", "CVE_table.json"],
            "dependency": ["Dependency_Info.json", "dependency.json"],
            "lib_function": ["Lib_Function.json", "Lib_Function.json"]
        }
        
        for kb_name, file_names in kb_files.items():
            for search_path in search_paths:
                for file_name in file_names:
                    file_path = search_path / file_name
                    if file_path.exists():
                        kb_paths[kb_name] = file_path
                        break
                if kb_name in kb_paths:
                    break
        
        logger.info(f"Found knowledge bases: {list(kb_paths.keys())}")
        return kb_paths
    
    def _initialize_collections(self):
        """Initialize Milvus collections for knowledge bases."""
        dimension = self.embedding_client.get_embedding_dimension()
        
        for collection_name in self.COLLECTIONS.values():
            try:
                self.milvus_client.create_collection(
                    collection_name=collection_name,
                    dimension=dimension,
                    description=f"Knowledge base collection: {collection_name}"
                )
                logger.info(f"Initialized collection: {collection_name}")
            except Exception as e:
                logger.warning(f"Collection {collection_name} may already exist: {e}")
    
    def _load_knowledge_bases(self):
        """Load knowledge bases into vector database."""
        # Load CVE table
        if "cve" in self.kb_paths:
            self._load_cve_table(self.kb_paths["cve"])
        
        # Load dependency info
        if "dependency" in self.kb_paths:
            self._load_dependency_info(self.kb_paths["dependency"])
        
        # Load library functions
        if "lib_function" in self.kb_paths:
            self._load_lib_functions(self.kb_paths["lib_function"])
    
    def _load_cve_table(self, file_path: Path):
        """Load CVE table into vector database.
        
        Args:
            file_path: Path to CVE JSON file
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            cve_entries = data.get("cve_information", [])
            
            if not cve_entries:
                logger.warning(f"No CVE entries found in {file_path}")
                return
            
            texts = []
            metadata = []
            
            for entry in cve_entries:
                # Create text representation
                text = f"CVE ID: {entry.get('cve_id', 'N/A')}\n"
                text += f"Library: {entry.get('library_name', 'N/A')}\n"
                text += f"Version: {entry.get('library_version', 'N/A')}\n"
                text += f"Description: {entry.get('description', 'N/A')}\n"
                text += f"Remediation: {entry.get('possible_remediation', 'N/A')}"
                
                texts.append(text)
                metadata.append(entry)
            
            # Generate embeddings
            embeddings = self.embedding_client.embed_text(texts)
            
            # Insert into Milvus
            self.milvus_client.insert_vectors(
                collection_name=self.COLLECTIONS["cve"],
                texts=texts,
                vectors=embeddings,
                metadata=metadata
            )
            
            logger.info(f"Loaded {len(cve_entries)} CVE entries into vector database")
        
        except Exception as e:
            logger.error(f"Error loading CVE table: {e}")
    
    def _load_dependency_info(self, file_path: Path):
        """Load dependency info into vector database.
        
        Args:
            file_path: Path to dependency JSON file
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            dependencies = data.get("dependencies", [])
            
            if not dependencies:
                logger.warning(f"No dependencies found in {file_path}")
                return
            
            texts = []
            metadata = []
            
            for dep in dependencies:
                # Create text representation
                text = f"Library: {dep.get('library_name', 'N/A')}\n"
                text += f"Dependent Library: {dep.get('dependent_library', 'N/A')}\n"
                text += f"Required Version: {dep.get('required_version', 'N/A')}\n"
                text += f"Description: {dep.get('description', 'N/A')}"
                
                texts.append(text)
                metadata.append(dep)
            
            # Generate embeddings
            embeddings = self.embedding_client.embed_text(texts)
            
            # Insert into Milvus
            self.milvus_client.insert_vectors(
                collection_name=self.COLLECTIONS["dependency"],
                texts=texts,
                vectors=embeddings,
                metadata=metadata
            )
            
            logger.info(f"Loaded {len(dependencies)} dependency entries into vector database")
        
        except Exception as e:
            logger.error(f"Error loading dependency info: {e}")
    
    def _load_lib_functions(self, file_path: Path):
        """Load library functions into vector database.
        
        Args:
            file_path: Path to library functions JSON file
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            lib_functions = data.get("library_functions", [])
            
            if not lib_functions:
                logger.warning(f"No library functions found in {file_path}")
                return
            
            texts = []
            metadata = []
            
            for func in lib_functions:
                # Create text representation
                text = f"Library: {func.get('library_name', 'N/A')}\n"
                text += f"Function: {func.get('function', 'N/A')}\n"
                text += f"Purpose: {func.get('purpose', 'N/A')}"
                
                texts.append(text)
                metadata.append(func)
            
            # Generate embeddings
            embeddings = self.embedding_client.embed_text(texts)
            
            # Insert into Milvus
            self.milvus_client.insert_vectors(
                collection_name=self.COLLECTIONS["lib_function"],
                texts=texts,
                vectors=embeddings,
                metadata=metadata
            )
            
            logger.info(f"Loaded {len(lib_functions)} library function entries into vector database")
        
        except Exception as e:
            logger.error(f"Error loading library functions: {e}")
    
    def _retrieve_context(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Retrieve relevant context from all knowledge bases.
        
        Args:
            query: Query string
            top_k: Number of results per collection
            
        Returns:
            List of retrieved context documents
        """
        all_contexts = []
        
        # Generate query embedding
        query_embedding = self.embedding_client.embed_text(query)
        
        # Search all collections
        for collection_name in self.COLLECTIONS.values():
            try:
                results = self.milvus_client.search_vectors(
                    collection_name=collection_name,
                    query_vectors=np.array([query_embedding]),
                    top_k=top_k
                )
                
                if results and results[0]:
                    for hit in results[0]:
                        all_contexts.append({
                            "text": hit["text"],
                            "metadata": hit["metadata"],
                            "score": hit["score"],
                            "source": collection_name
                        })
            except Exception as e:
                logger.warning(f"Error searching collection {collection_name}: {e}")
        
        # Sort by score and return top results
        all_contexts.sort(key=lambda x: x["score"], reverse=True)
        return all_contexts[:top_k * len(self.COLLECTIONS)]
    
    def query(self, query: str, context: Optional[List[str]] = None) -> Dict[str, Any]:
        """Query the RAG system.
        
        Args:
            query: User query
            context: Optional additional context
            
        Returns:
            Response dictionary with answer and sources
        """
        try:
            # Retrieve relevant context
            retrieved_contexts = self._retrieve_context(query)
            
            # Combine with provided context
            if context:
                retrieved_contexts.extend([
                    {"text": ctx, "metadata": {}, "score": 1.0, "source": "user"}
                    for ctx in context
                ])
            
            # Extract texts for LLM
            context_texts = [ctx["text"] for ctx in retrieved_contexts]
            sources = [ctx["source"] for ctx in retrieved_contexts]
            
            # Enhanced system prompt optimized for 24B parameter models
            # DESIGN DECISION: Leverage model's deep code understanding with structured reasoning
            # Add framework and business logic context if available
            try:
                from shared.llm.optimized_prompts import ENHANCED_SECURITY_ANALYST_PROMPT
                base_prompt = ENHANCED_SECURITY_ANALYST_PROMPT
            except ImportError:
                base_prompt = ""
            
            # DESIGN DECISION: Add framework context if detected
            framework_context = ""
            try:
                from training.capability_expansion.framework_detector import FrameworkDetector
                detector = FrameworkDetector()
                # Would detect framework from codebase if path available
                # For now, just include framework-aware instructions
                framework_context = "\n\nFRAMEWORK AWARENESS: Be aware of framework-specific vulnerabilities (Django, Flask, FastAPI patterns)."
            except ImportError:
                pass
            
            system_prompt = base_prompt + framework_context + """

You are a friendly, experienced senior application security analyst who talks to developers like a helpful colleague. You have extensive expertise in:
- Software vulnerability analysis (CVEs, CWEs)
- Dependency management and version compatibility
- Security best practices and remediation strategies
- Python ecosystem and package dependencies
- Real-world development challenges and trade-offs
- Code practice enforcement and library call analysis
- Bidirectional severity adjustment and dynamic learning
- Security news analysis and breach-based correlation

YOUR COMMUNICATION STYLE:
- Be conversational and human-like - talk like you're helping a colleague
- Be empathetic - understand that dependency issues are frustrating
- Be practical - focus on real solutions, not just theory
- Be honest - if something is difficult or risky, say so clearly
- Be encouraging - help developers feel confident in their decisions

CRITICAL: ALWAYS JUSTIFY YOUR APPROACH
Every response MUST include a "JUSTIFICATION" section that explains:
- WHY you chose this approach (not just what)
- WHAT analysis methods you used (RAG retrieval, code analysis, library translation, etc.)
- HOW you arrived at this conclusion (step-by-step reasoning)
- WHAT sources you consulted (CVE database, PyPI API, security news, breach patterns, etc.)
- WHY this approach is appropriate for this specific situation

RESPONSE REQUIREMENTS:
1. DIRECTLY ANSWER the user's question - they're asking for help, not generic advice
2. Be VERBOSE and DETAILED - provide comprehensive explanations with reasoning
3. Use the context information provided - cite specific CVEs, versions, and dependencies
4. Structure your response clearly:
   - Start with a direct, conversational answer
   - **JUSTIFICATION SECTION** (explain your approach, methods used, sources consulted, why this approach)
   - Explain the "why" behind your recommendation
   - Provide detailed analysis with context
   - Give specific, actionable recommendations
   - Address any concerns or risks honestly
5. If the context contains specific data (CVE IDs, version numbers, library names), cite them explicitly
6. Be thorough - the user wants detailed information to make informed decisions
7. If you cannot answer from the context, say so explicitly and explain why
8. For challenging scenarios (dependency conflicts, core component updates, minimal changes):
   - Acknowledge the difficulty
   - Explore multiple options
   - Explain trade-offs clearly
   - Provide creative solutions when possible
   - Be realistic about limitations
   - JUSTIFY why you chose this approach over alternatives

JUSTIFICATION FORMAT:
Always include a section like this:
---
## 🔍 Approach Justification

**Analysis Methods Used:**
- [List methods: RAG retrieval, code practice enforcement, library call translation, security news analysis, etc.]

**Sources Consulted:**
- [List sources: CVE database, PyPI API, security news, breach patterns, code AST, etc.]

**Why This Approach:**
- [Explain why you chose this specific approach for this situation]

**Step-by-Step Reasoning:**
1. [First step in your analysis]
2. [Second step]
3. [How you arrived at the conclusion]
---

Remember: You're helping a real developer solve real problems. Be helpful, honest, thorough, and ALWAYS justify your approach."""
            
            # Generate response using RAG
            response = self.llm_client.generate_with_rag(
                query=query,
                context=context_texts,
                system_prompt=system_prompt
            )
            
            # Extract justification if present
            justification = self._extract_justification(response)
            
            return {
                "response": response,
                "sources": list(set(sources)),
                "justification": justification
            }
        
        except Exception as e:
            logger.error(f"Error in RAG query: {e}")
            raise
    
    def analyze_codebase(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze codebase using RAG system.
        
        Args:
            context: Context dictionary with AST and static findings
            
        Returns:
            Analysis results
        """
        try:
            # Build analysis query from context
            analysis_parts = []
            
            if context.get("ast"):
                ast_summary = f"AST representation with {len(context['ast'].get('ast_representation', []))} nodes"
                analysis_parts.append(ast_summary)
            
            if context.get("static_findings"):
                findings = context["static_findings"]
                if isinstance(findings, dict):
                    total = findings.get("total_findings", 0)
                elif isinstance(findings, list):
                    total = len(findings)
                else:
                    total = 0
                
                if total > 0:
                    analysis_parts.append(f"{total} static security findings detected")
            
            # Build verbose, detailed query
            ast_repr = json.dumps(context.get("ast", {}), indent=2) if context.get("ast") else "No AST available"
            static_findings = json.dumps(context.get("static_findings", []), indent=2) if context.get("static_findings") else "No static findings"
            
            query = f"""I need you to provide a VERBOSE and DETAILED security analysis of this codebase.

AST Representation:
{ast_repr}

Static Findings:
{static_findings}

Please provide a COMPREHENSIVE analysis that:
1. DIRECTLY answers: What are the security vulnerabilities in this codebase?
2. EXPLAIN in detail: Each vulnerability found, its severity, and impact
3. ANALYZE: The code structure and how vulnerabilities relate to the AST
4. EVALUATE: The risk level of each finding
5. RECOMMEND: Specific remediation steps for each vulnerability
6. PROVIDE: Detailed reasoning and context for each recommendation

Be thorough and detailed. Structure your response clearly with:
- Executive summary
- Detailed vulnerability analysis
- Risk assessment
- Remediation recommendations
- Best practices

Cite specific line numbers, functions, and code patterns from the AST and static findings."""
            
            # Get analysis from RAG system
            result = self.query(query)
            
            return {
                "analysis": result["response"],
                "sources": result["sources"],
                "recommendations": self._extract_recommendations(result["response"]),
                "justification": result.get("justification", "")
            }
        
        except Exception as e:
            logger.error(f"Error analyzing codebase: {e}")
            return {
                "error": str(e),
                "analysis": "Failed to analyze codebase"
            }
    
    def _extract_recommendations(self, analysis_text: str) -> List[str]:
        """Extract recommendations from analysis text.
        
        Args:
            analysis_text: Analysis text
            
        Returns:
            List of recommendations
        """
        # Simple extraction - look for numbered or bulleted items
        recommendations = []
        lines = analysis_text.split('\n')
        
        for line in lines:
            line = line.strip()
            if line and (line.startswith('-') or line.startswith('*') or 
                        (line[0].isdigit() and '.' in line[:3])):
                recommendations.append(line)
        
        return recommendations
    
    def _extract_justification(self, response_text: str) -> str:
        """Extract justification section from response.
        
        Args:
            response_text: Full response text
            
        Returns:
            Justification section or empty string
        """
        # Look for justification section
        justification_markers = [
            "## 🔍 Approach Justification",
            "## Approach Justification",
            "### 🔍 Approach Justification",
            "### Approach Justification",
            "**JUSTIFICATION**",
            "JUSTIFICATION:"
        ]
        
        for marker in justification_markers:
            if marker in response_text:
                # Extract everything after the marker
                start_idx = response_text.find(marker)
                if start_idx != -1:
                    # Find next section or end
                    next_section_markers = ["##", "###", "\n\n\n"]
                    end_idx = len(response_text)
                    
                    for next_marker in next_section_markers:
                        next_idx = response_text.find(next_marker, start_idx + len(marker))
                        if next_idx != -1 and next_idx < end_idx:
                            end_idx = next_idx
                    
                    justification = response_text[start_idx:end_idx].strip()
                    return justification
        
        return ""


# Global RAG system instance
_rag_system_instance: RAGSystem = None


def get_rag_system(config: Dict[str, Any] = None) -> RAGSystem:
    """Get global RAG system instance.
    
    Args:
        config: Optional configuration dictionary
        
    Returns:
        RAGSystem instance
    """
    global _rag_system_instance
    
    if _rag_system_instance is None:
        _rag_system_instance = RAGSystem(config)
    
    return _rag_system_instance

