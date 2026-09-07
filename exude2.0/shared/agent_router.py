"""
Agent Message Router
Routes and validates agent messages with perfect communication
"""

import uuid
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
import logging

from shared.agent_communication import AgentMessage, MessageType, MessagePriority

logger = logging.getLogger(__name__)

class AgentMessageRouter:
    """Routes and validates agent messages"""
    
    def __init__(self):
        self.message_history: List[AgentMessage] = []
        self.pending_responses: Dict[str, AgentMessage] = {}
        self.agent_registry: Dict[str, Dict] = {}
        self.conversation_threads: Dict[str, List[str]] = {}  # correlation_id -> message_ids
    
    def register_agent(self, agent_name: str, capabilities: List[str], description: str = ""):
        """Register an agent and its capabilities"""
        self.agent_registry[agent_name] = {
            "capabilities": capabilities,
            "description": description,
            "registered_at": datetime.now().isoformat()
        }
        logger.info(f"Agent registered: {agent_name} with capabilities: {capabilities}")
    
    def send_message(
        self,
        from_agent: str,
        to_agent: str,
        message_type: MessageType,
        subject: str,
        content: Dict[str, Any],
        context: Dict[str, Any] = None,
        priority: MessagePriority = MessagePriority.MEDIUM,
        requires_response: bool = False,
        response_timeout: float = 30.0,
        correlation_id: Optional[str] = None
    ) -> AgentMessage:
        """Send a structured message between agents"""
        
        # Validate agents exist
        if from_agent not in self.agent_registry:
            raise ValueError(f"Sender agent not registered: {from_agent}")
        if to_agent not in self.agent_registry:
            raise ValueError(f"Receiver agent not registered: {to_agent}")
        
        # Create correlation ID if not provided
        if not correlation_id:
            correlation_id = str(uuid.uuid4())
        
        # Create message
        message = AgentMessage(
            message_id=str(uuid.uuid4()),
            timestamp=datetime.now(),
            from_agent=from_agent,
            to_agent=to_agent,
            message_type=message_type,
            priority=priority,
            subject=subject,
            content=content,
            context=context or {},
            requires_response=requires_response,
            response_timeout=response_timeout,
            correlation_id=correlation_id
        )
        
        # Validate message
        is_valid, error = message.validate()
        if not is_valid:
            raise ValueError(f"Invalid message: {error}")
        
        # Store in history
        self.message_history.append(message)
        
        # Track conversation thread
        if correlation_id not in self.conversation_threads:
            self.conversation_threads[correlation_id] = []
        self.conversation_threads[correlation_id].append(message.message_id)
        
        # Track if response required
        if requires_response:
            self.pending_responses[message.message_id] = message
        
        logger.info(
            f"Message sent: {from_agent} -> {to_agent} | "
            f"Type: {message_type.value} | Subject: {subject} | ID: {message.message_id[:8]}"
        )
        
        return message
    
    def acknowledge_message(
        self,
        original_message_id: str,
        acknowledging_agent: str,
        acknowledgment: str = "Received"
    ) -> AgentMessage:
        """Acknowledge receipt of a message"""
        
        # Find original message
        original = None
        for msg in self.message_history:
            if msg.message_id == original_message_id:
                original = msg
                break
        
        if not original:
            raise ValueError(f"Original message not found: {original_message_id}")
        
        # Create acknowledgment
        ack = AgentMessage(
            message_id=str(uuid.uuid4()),
            timestamp=datetime.now(),
            from_agent=acknowledging_agent,
            to_agent=original.from_agent,
            message_type=MessageType.ACKNOWLEDGE,
            priority=MessagePriority.LOW,
            subject=f"Acknowledgment: {original.subject}",
            content={"acknowledgment": acknowledgment, "original_message_id": original_message_id},
            context=original.context,
            correlation_id=original.message_id
        )
        
        self.message_history.append(ack)
        
        # Remove from pending if response received
        if original.message_id in self.pending_responses:
            del self.pending_responses[original.message_id]
        
        logger.info(f"Message acknowledged: {original_message_id[:8]} by {acknowledging_agent}")
        return ack
    
    def get_messages_for_agent(self, agent_name: str) -> List[AgentMessage]:
        """Get all messages for a specific agent"""
        return [
            msg for msg in self.message_history
            if msg.to_agent == agent_name
        ]
    
    def get_conversation_thread(self, correlation_id: str) -> List[AgentMessage]:
        """Get all messages in a conversation thread"""
        message_ids = self.conversation_threads.get(correlation_id, [])
        return [
            msg for msg in self.message_history
            if msg.message_id in message_ids or msg.correlation_id == correlation_id
        ]
    
    def check_timeouts(self) -> List[AgentMessage]:
        """Check for timed-out pending responses"""
        now = datetime.now()
        timed_out = []
        
        for message_id, message in list(self.pending_responses.items()):
            timeout_time = message.timestamp + timedelta(seconds=message.response_timeout)
            if now > timeout_time:
                timed_out.append(message)
                del self.pending_responses[message_id]
                logger.warning(
                    f"Message timeout: {message.from_agent} -> {message.to_agent} | "
                    f"Subject: {message.subject} | ID: {message.message_id[:8]}"
                )
        
        return timed_out
    
    def get_router_stats(self) -> Dict[str, Any]:
        """Get router statistics"""
        return {
            "total_messages": len(self.message_history),
            "pending_responses": len(self.pending_responses),
            "registered_agents": list(self.agent_registry.keys()),
            "conversation_threads": len(self.conversation_threads),
            "messages_by_type": {
                msg_type.value: sum(1 for m in self.message_history if m.message_type == msg_type)
                for msg_type in MessageType
            }
        }

