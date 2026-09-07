"""RAG system module for Exude."""

# Lazy imports to avoid requiring all dependencies
def _lazy_import_rag_system():
    """Lazy import RAG system."""
    from .rag_system import RAGSystem, get_rag_system
    return RAGSystem, get_rag_system

def _lazy_import_prompts():
    """Lazy import conversational prompts."""
    from .conversational_prompts import ConversationalPrompts
    return ConversationalPrompts

# Direct imports for conversational_prompts (doesn't require RAG)
from .conversational_prompts import ConversationalPrompts

__all__ = ["RAGSystem", "get_rag_system", "ConversationalPrompts"]
