"""Advanced RAG Techniques.

Features:
- Hybrid search (dense + sparse)
- Query rewriting/expansion
- Multi-step reasoning
- Context window management
- Result ranking and fusion
"""

import logging
from typing import List, Dict, Any, Optional, Tuple
import numpy as np
from collections import defaultdict

from shared.embeddings import get_embedding_client
from shared.vector_db import get_milvus_client

logger = logging.getLogger(__name__)


class HybridSearchRAG:
    """Hybrid RAG combining dense (vector) and sparse (keyword) search."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.embedding_client = get_embedding_client(config)
        self.milvus_client = get_milvus_client(config)
        self.alpha = 0.7  # Weight for dense search (1-alpha for sparse)
    
    def hybrid_search(self, 
                     query: str,
                     collection_name: str,
                     top_k: int = 10,
                     dense_weight: float = 0.7) -> List[Dict[str, Any]]:
        """Perform hybrid search (dense + sparse)."""
        # Dense search (vector similarity)
        query_embedding = self.embedding_client.embed_text(query)
        dense_results = self.milvus_client.search_vectors(
            collection_name=collection_name,
            query_vectors=np.array([query_embedding]),
            top_k=top_k * 2  # Get more for fusion
        )
        
        # Sparse search (keyword matching - simplified)
        sparse_results = self._sparse_search(query, collection_name, top_k * 2)
        
        # Score fusion
        fused_results = self._fuse_scores(dense_results, sparse_results, dense_weight)
        
        # Return top-k
        return fused_results[:top_k]
    
    def _sparse_search(self, query: str, collection_name: str, top_k: int) -> List[Dict[str, Any]]:
        """Sparse search using keyword matching (simplified - would use BM25 in production)."""
        # In production, would use BM25 or similar
        # For now, simplified keyword matching
        query_terms = set(query.lower().split())
        
        # This would query Milvus with metadata filters
        # Simplified for demo
        return []
    
    def _fuse_scores(self, 
                    dense_results: List[Dict[str, Any]],
                    sparse_results: List[Dict[str, Any]],
                    dense_weight: float) -> List[Dict[str, Any]]:
        """Fuse scores from dense and sparse search."""
        # Normalize scores
        def normalize_scores(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            if not results:
                return []
            max_score = max(r.get('score', 0) for r in results)
            if max_score == 0:
                return results
            return [{**r, 'normalized_score': r.get('score', 0) / max_score} for r in results]
        
        dense_norm = normalize_scores(dense_results)
        sparse_norm = normalize_scores(sparse_results)
        
        # Create result map
        result_map = {}
        
        # Add dense results
        for result in dense_norm:
            doc_id = result.get('id') or result.get('text', '')[:50]
            result_map[doc_id] = {
                **result,
                'dense_score': result.get('normalized_score', 0),
                'sparse_score': 0
            }
        
        # Add sparse results
        for result in sparse_norm:
            doc_id = result.get('id') or result.get('text', '')[:50]
            if doc_id in result_map:
                result_map[doc_id]['sparse_score'] = result.get('normalized_score', 0)
            else:
                result_map[doc_id] = {
                    **result,
                    'dense_score': 0,
                    'sparse_score': result.get('normalized_score', 0)
                }
        
        # Fuse scores
        fused = []
        for doc_id, result in result_map.items():
            fused_score = (
                dense_weight * result['dense_score'] +
                (1 - dense_weight) * result['sparse_score']
            )
            fused.append({
                **result,
                'fused_score': fused_score
            })
        
        # Sort by fused score
        fused.sort(key=lambda x: x['fused_score'], reverse=True)
        
        return fused


class QueryRewriter:
    """Query rewriting and expansion for better retrieval."""
    
    def __init__(self, llm_client):
        self.llm_client = llm_client
    
    def rewrite_query(self, original_query: str) -> List[str]:
        """Rewrite query into multiple variations."""
        prompt = f"""Rewrite the following query into 3 different variations that would help retrieve relevant information. 
Each variation should use different wording but maintain the same intent.

Original query: {original_query}

Provide 3 variations, one per line:"""
        
        try:
            response = self.llm_client.generate_text(prompt, temperature=0.3)
            variations = [line.strip() for line in response.strip().split('\n') if line.strip()]
            return variations[:3]  # Return up to 3 variations
        except Exception as e:
            logger.warning(f"Query rewriting failed: {e}")
            return [original_query]  # Fallback to original
    
    def expand_query(self, query: str) -> str:
        """Expand query with related terms."""
        prompt = f"""Expand the following query with related terms and synonyms to improve search results.

Query: {query}

Expanded query:"""
        
        try:
            expanded = self.llm_client.generate_text(prompt, temperature=0.2)
            return expanded.strip()
        except Exception as e:
            logger.warning(f"Query expansion failed: {e}")
            return query  # Fallback to original


class MultiStepRAG:
    """Multi-step RAG for complex queries."""
    
    def __init__(self, rag_system, llm_client):
        self.rag_system = rag_system
        self.llm_client = llm_client
    
    def answer_complex_query(self, query: str, max_steps: int = 3) -> Dict[str, Any]:
        """Answer complex query using multi-step reasoning."""
        steps = []
        current_query = query
        accumulated_context = []
        
        for step_num in range(max_steps):
            # Step 1: Retrieve relevant context
            context = self.rag_system.query(current_query, top_k=5)
            accumulated_context.extend(context)
            
            # Step 2: Determine if we have enough information
            reasoning_prompt = f"""Based on the following context, determine if we have enough information to answer the original query.

Original Query: {query}

Context Retrieved:
{chr(10).join([f"- {c}" for c in context[:3]])}

Do we have enough information? If yes, provide the answer. If no, suggest what additional information is needed."""
            
            reasoning = self.llm_client.generate_text(reasoning_prompt, temperature=0.1)
            
            steps.append({
                "step": step_num + 1,
                "query": current_query,
                "context_retrieved": len(context),
                "reasoning": reasoning
            })
            
            # Check if reasoning indicates we have enough
            if "yes" in reasoning.lower() and "enough" in reasoning.lower():
                # Generate final answer
                final_answer = self.llm_client.generate_with_rag(
                    query=query,
                    context=accumulated_context
                )
                
                return {
                    "answer": final_answer,
                    "steps": steps,
                    "total_context_used": len(accumulated_context),
                    "reasoning_steps": len(steps)
                }
            
            # Otherwise, refine query for next step
            refinement_prompt = f"""Based on the reasoning, suggest a refined query to get the missing information.

Original Query: {query}
Reasoning: {reasoning}

Refined query:"""
            
            current_query = self.llm_client.generate_text(refinement_prompt, temperature=0.2)
        
        # Max steps reached - return best answer
        final_answer = self.llm_client.generate_with_rag(
            query=query,
            context=accumulated_context
        )
        
        return {
            "answer": final_answer,
            "steps": steps,
            "total_context_used": len(accumulated_context),
            "reasoning_steps": len(steps),
            "note": "Max steps reached"
        }


class ContextWindowManager:
    """Manages context window to fit within token limits."""
    
    def __init__(self, max_tokens: int = 4000):
        self.max_tokens = max_tokens
        self.avg_chars_per_token = 4
    
    def _estimate_tokens(self, text: str) -> int:
        """Estimate token count."""
        return len(text) // self.avg_chars_per_token
    
    def prioritize_context(self, 
                          query: str,
                          contexts: List[str],
                          max_tokens: Optional[int] = None) -> List[str]:
        """Prioritize and select contexts to fit within token limit."""
        if max_tokens is None:
            max_tokens = self.max_tokens
        
        # Score contexts by relevance (simplified)
        scored_contexts = []
        query_lower = query.lower()
        query_terms = set(query_lower.split())
        
        for i, context in enumerate(contexts):
            context_lower = context.lower()
            context_terms = set(context_lower.split())
            
            # Relevance score (term overlap)
            overlap = len(query_terms & context_terms) / len(query_terms) if query_terms else 0
            
            # Position score (earlier is better)
            position_score = 1.0 / (i + 1)
            
            # Combined score
            score = overlap * 0.7 + position_score * 0.3
            
            scored_contexts.append({
                "context": context,
                "score": score,
                "tokens": self._estimate_tokens(context)
            })
        
        # Sort by score
        scored_contexts.sort(key=lambda x: x['score'], reverse=True)
        
        # Select contexts that fit
        selected = []
        total_tokens = 0
        
        for item in scored_contexts:
            if total_tokens + item['tokens'] <= max_tokens:
                selected.append(item['context'])
                total_tokens += item['tokens']
            else:
                break
        
        return selected



