"""
Structured Agent Communication Framework
Ensures perfect cross-agent communication with no confusion
"""

from typing import Dict, Any, List, Optional
from enum import Enum
from dataclasses import dataclass, asdict
from datetime import datetime
import json
import uuid

class MessageType(Enum):
    """Message types for agent communication"""
    REQUEST = "request"
    RESPONSE = "response"
    QUERY = "query"
    FINDING = "finding"
    ERROR = "error"
    ACKNOWLEDGE = "acknowledge"
    CLARIFY = "clarify"
    SHARE_CONTEXT = "share_context"

class MessagePriority(Enum):
    """Message priority levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

@dataclass
class AgentMessage:
    """Structured message format for agent communication"""
    # Message identity
    message_id: str
    timestamp: datetime
    
    # Sender/Receiver
    from_agent: str
    to_agent: str
    message_type: MessageType
    priority: MessagePriority
    
    # Content
    subject: str  # Clear subject line
    content: Dict[str, Any]  # Structured content
    context: Dict[str, Any]  # Shared context
    
    # Metadata
    requires_response: bool = False
    response_timeout: Optional[float] = None
    correlation_id: Optional[str] = None  # Links related messages
    
    # Validation
    schema_version: str = "1.0"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for transmission"""
        return {
            "message_id": self.message_id,
            "timestamp": self.timestamp.isoformat(),
            "from_agent": self.from_agent,
            "to_agent": self.to_agent,
            "message_type": self.message_type.value,
            "priority": self.priority.value,
            "subject": self.subject,
            "content": self.content,
            "context": self.context,
            "requires_response": self.requires_response,
            "response_timeout": self.response_timeout,
            "correlation_id": self.correlation_id,
            "schema_version": self.schema_version
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'AgentMessage':
        """Create from dictionary"""
        return cls(
            message_id=data["message_id"],
            timestamp=datetime.fromisoformat(data["timestamp"]),
            from_agent=data["from_agent"],
            to_agent=data["to_agent"],
            message_type=MessageType(data["message_type"]),
            priority=MessagePriority(data["priority"]),
            subject=data["subject"],
            content=data["content"],
            context=data["context"],
            requires_response=data.get("requires_response", False),
            response_timeout=data.get("response_timeout"),
            correlation_id=data.get("correlation_id"),
            schema_version=data.get("schema_version", "1.0")
        )
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate message structure"""
        if not self.message_id:
            return False, "Missing message_id"
        if not self.from_agent or not self.to_agent:
            return False, "Missing agent identifiers"
        if not self.subject:
            return False, "Missing subject"
        if not isinstance(self.content, dict):
            return False, "Content must be dictionary"
        return True, None
    
    def __str__(self) -> str:
        """String representation"""
        return (
            f"Message[{self.message_type.value}] "
            f"{self.from_agent} -> {self.to_agent}: {self.subject}"
        )


