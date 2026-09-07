"""
Anti-Hallucination RAG System

Prevents hallucinations by:
1. Grounding responses in retrieved code
2. Requiring citations
3. Verifying claims against actual code
4. Confidence scoring
"""

import logging
from typing import Dict, List, Any, Optional, Tuple
from pathlib import Path

logger = logging.getLogger(__name__)


class AntiHallucinationRAG:
    """RAG system with anti-hallucination measures."""
    
    def __init__(self, rag_system):
        """Initialize anti-hallucination RAG.
        
        Args:
            rag_system: Base RAG system to use
        """
        self.rag_system = rag_system
        self.citation_required = True
        self.verification_enabled = True
    
    def query_with_grounding(
        self,
        query: str,
        codebase_id: Optional[str] = None,
        top_k: int = 5,
        min_confidence: float = 0.7
    ) -> Dict[str, Any]:
        """Query with anti-hallucination measures.
        
        Args:
            query: User query
            codebase_id: Optional codebase ID to filter
            top_k: Number of code chunks to retrieve
            min_confidence: Minimum confidence threshold
            
        Returns:
            Response with citations and verification
        """
        # Step 1: Retrieve relevant code chunks
        retrieved_chunks = self._retrieve_code_chunks(query, codebase_id, top_k)
        
        # Step 2: Build grounded prompt
        grounded_prompt = self._build_grounded_prompt(query, retrieved_chunks)
        
        # Step 3: Generate response with citation requirements
        response = self._generate_with_citations(grounded_prompt, retrieved_chunks)
        
        # Step 4: Verify response against retrieved code
        if self.verification_enabled:
            verification = self._verify_response(response, retrieved_chunks)
            response["verification"] = verification
        
        # Step 5: Calculate confidence score
        confidence = self._calculate_confidence(response, retrieved_chunks)
        response["confidence"] = confidence
        
        # Step 6: Filter low-confidence responses
        if confidence < min_confidence:
            response["response"] = self._low_confidence_message(confidence, query)
            response["needs_more_context"] = True
        
        return response
    
    def _retrieve_code_chunks(
        self,
        query: str,
        codebase_id: Optional[str],
        top_k: int
    ) -> List[Dict[str, Any]]:
        """Retrieve relevant code chunks from vector DB."""
        try:
            # Use RAG system to retrieve
            results = self.rag_system.retrieve_knowledge(query, top_k=top_k)
            
            # Filter by codebase_id if provided
            if codebase_id:
                results = [
                    r for r in results
                    if r.get("metadata", {}).get("codebase_id") == codebase_id
                ]
            
            return results
        except Exception as e:
            logger.error(f"Error retrieving code chunks: {e}")
            return []
    
    def _build_grounded_prompt(
        self,
        query: str,
        retrieved_chunks: List[Dict[str, Any]]
    ) -> str:
        """Build prompt with grounded context."""
        # Build context from retrieved chunks
        context_parts = []
        
        for i, chunk in enumerate(retrieved_chunks, 1):
            file_path = chunk.get("metadata", {}).get("file_path", "unknown")
            line_number = chunk.get("metadata", {}).get("line_number", "unknown")
            code = chunk.get("text", "")[:500]  # Limit code length
            
            context_parts.append(
                f"[Code Reference {i}]\n"
                f"File: {file_path}\n"
                f"Line: {line_number}\n"
                f"Code:\n{code}\n"
            )
        
        context = "\n".join(context_parts)
        
        # Build grounded prompt
        prompt = f"""You are analyzing a codebase for security vulnerabilities.

**IMPORTANT RULES:**
1. ONLY reference code that is provided in the context below
2. ALWAYS cite file paths and line numbers for your findings
3. If you cannot find evidence in the provided code, say "No evidence found in the provided code"
4. DO NOT make up or infer code that is not shown
5. Be specific: reference exact file paths and line numbers

**User Query:** {query}

**Code Context:**
{context}

**Instructions:**
- Analyze ONLY the code provided above
- Cite specific file paths and line numbers
- If the vulnerability is not in the provided code, say so
- Be precise and factual

**Response:**
"""
        return prompt
    
    def _generate_with_citations(
        self,
        prompt: str,
        retrieved_chunks: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate response with citation requirements."""
        try:
            from shared.llm.llm_client import get_llm_client
            from shared.config import get_config
            
            config = get_config()
            client = get_llm_client(config)
            
            system_prompt = """You are a security analyst. Your responses must:
1. Be grounded in the provided code
2. Include citations (file paths and line numbers)
3. Only reference code that is actually shown
4. If you cannot find evidence, explicitly state this
5. Never make up code or file paths"""
            
            response_text = client.generate_text(
                prompt=prompt,
                system_prompt=system_prompt,
                temperature=0.1  # Lower temperature for more factual responses
            )
            
            # Extract citations from response
            citations = self._extract_citations(response_text, retrieved_chunks)
            
            return {
                "response": response_text,
                "citations": citations,
                "source_chunks": len(retrieved_chunks)
            }
            
        except Exception as e:
            logger.error(f"Error generating response: {e}")
            return {
                "response": f"Error generating response: {e}",
                "citations": [],
                "source_chunks": 0
            }
    
    def _extract_citations(
        self,
        response: str,
        retrieved_chunks: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Extract citations from response."""
        citations = []
        
        # Look for file paths in response
        for chunk in retrieved_chunks:
            file_path = chunk.get("metadata", {}).get("file_path", "")
            if file_path and file_path in response:
                citations.append({
                    "file_path": file_path,
                    "line_number": chunk.get("metadata", {}).get("line_number"),
                    "code_snippet": chunk.get("text", "")[:200]
                })
        
        return citations
    
    def _verify_response(
        self,
        response: Dict[str, Any],
        retrieved_chunks: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Verify response claims against retrieved code."""
        response_text = response.get("response", "")
        citations = response.get("citations", [])
        
        # Check if citations match retrieved chunks
        verified_citations = []
        unverified_claims = []
        
        # Extract file paths mentioned in response
        mentioned_files = set()
        for citation in citations:
            mentioned_files.add(citation.get("file_path", ""))
        
        # Check if all mentioned files are in retrieved chunks
        retrieved_files = {
            chunk.get("metadata", {}).get("file_path", "")
            for chunk in retrieved_chunks
        }
        
        for file_path in mentioned_files:
            if file_path in retrieved_files:
                verified_citations.append(file_path)
            else:
                unverified_claims.append(file_path)
        
        return {
            "verified_citations": len(verified_citations),
            "unverified_claims": len(unverified_claims),
            "verification_status": "verified" if not unverified_claims else "partial",
            "all_claims_grounded": len(unverified_claims) == 0
        }
    
    def _calculate_confidence(
        self,
        response: Dict[str, Any],
        retrieved_chunks: List[Dict[str, Any]]
    ) -> float:
        """Calculate confidence score for response."""
        citations = response.get("citations", [])
        verification = response.get("verification", {})
        
        # Base confidence from citations
        citation_score = min(1.0, len(citations) / max(1, len(retrieved_chunks)))
        
        # Verification score
        if verification.get("all_claims_grounded", False):
            verification_score = 1.0
        elif verification.get("verified_citations", 0) > 0:
            verification_score = 0.7
        else:
            verification_score = 0.3
        
        # Combined confidence
        confidence = (citation_score * 0.6) + (verification_score * 0.4)
        
        return confidence
    
    def _low_confidence_message(self, confidence: float, query: str) -> str:
        """Generate message for low confidence responses."""
        return f"""I cannot provide a confident answer to "{query}" based on the available code context.

**Confidence Score:** {confidence:.1%}

**Reason:** The retrieved code chunks do not contain sufficient evidence to answer your question with high confidence.

**Suggestions:**
- Try a more specific query
- Upload more code files
- Ask about a specific file or function
- The vulnerability might not be present in the provided code

**Note:** I only provide answers based on the actual code provided, to prevent hallucinations."""
    
    def query_codebase(
        self,
        query: str,
        codebase_id: str,
        top_k: int = 5
    ) -> Dict[str, Any]:
        """Query specific codebase with anti-hallucination measures.
        
        Args:
            query: User query
            codebase_id: Codebase ID
            top_k: Number of chunks to retrieve
            
        Returns:
            Grounded response with citations
        """
        return self.query_with_grounding(
            query=query,
            codebase_id=codebase_id,
            top_k=top_k
        )
