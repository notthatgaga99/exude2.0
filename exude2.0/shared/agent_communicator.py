"""
Agent Communicator
Wrapper for agents to communicate clearly and structured
"""

from typing import Dict, Any, Optional, List
import uuid
from datetime import datetime
import logging

from shared.agent_communication import AgentMessage, MessageType, MessagePriority
from shared.agent_router import AgentMessageRouter

logger = logging.getLogger(__name__)

class AgentCommunicator:
    """Wrapper for agents to communicate clearly"""
    
    def __init__(self, agent_name: str, router: AgentMessageRouter):
        self.agent_name = agent_name
        self.router = router
        self.conversation_context: Dict[str, Any] = {}
        self.sent_messages: List[str] = []  # message IDs
        self.received_messages: List[str] = []  # message IDs
    
    def request(
        self,
        to_agent: str,
        subject: str,
        request_content: Dict[str, Any],
        context: Dict[str, Any] = None,
        priority: MessagePriority = MessagePriority.MEDIUM,
        timeout: float = 30.0
    ) -> AgentMessage:
        """Send a request to another agent"""
        
        # Merge with conversation context
        full_context = {**self.conversation_context, **(context or {})}
        
        message = self.router.send_message(
            from_agent=self.agent_name,
            to_agent=to_agent,
            message_type=MessageType.REQUEST,
            subject=subject,
            content=request_content,
            context=full_context,
            priority=priority,
            requires_response=True,
            response_timeout=timeout
        )
        
        self.sent_messages.append(message.message_id)
        logger.info(f"{self.agent_name} requested from {to_agent}: {subject}")
        return message
    
    def respond(
        self,
        to_message: AgentMessage,
        response_content: Dict[str, Any],
        success: bool = True
    ) -> AgentMessage:
        """Respond to a message"""
        
        response = AgentMessage(
            message_id=str(uuid.uuid4()),
            timestamp=datetime.now(),
            from_agent=self.agent_name,
            to_agent=to_message.from_agent,
            message_type=MessageType.RESPONSE,
            priority=to_message.priority,
            subject=f"Response: {to_message.subject}",
            content={
                "success": success,
                "response": response_content,
                "original_message_id": to_message.message_id
            },
            context=to_message.context,
            correlation_id=to_message.message_id
        )
        
        # Validate and add to history
        is_valid, error = response.validate()
        if not is_valid:
            raise ValueError(f"Invalid response: {error}")
        
        self.router.message_history.append(response)
        self.sent_messages.append(response.message_id)
        logger.info(f"{self.agent_name} responded to {to_message.from_agent}: {to_message.subject}")
        return response
    
    def share_finding(
        self,
        finding: Dict[str, Any],
        to_agents: List[str],
        priority: MessagePriority = MessagePriority.HIGH
    ) -> List[AgentMessage]:
        """Share a finding with multiple agents"""
        
        messages = []
        for agent in to_agents:
            message = self.router.send_message(
                from_agent=self.agent_name,
                to_agent=agent,
                message_type=MessageType.FINDING,
                subject=f"Security Finding: {finding.get('type', 'Unknown')}",
                content=finding,
                context=self.conversation_context,
                priority=priority,
                requires_response=False
            )
            messages.append(message)
            self.sent_messages.append(message.message_id)
        
        logger.info(f"{self.agent_name} shared finding with {len(to_agents)} agents")
        return messages
    
    def clarify(
        self,
        to_agent: str,
        question: str,
        context: Dict[str, Any] = None
    ) -> AgentMessage:
        """Ask for clarification"""
        
        message = self.router.send_message(
            from_agent=self.agent_name,
            to_agent=to_agent,
            message_type=MessageType.CLARIFY,
            subject="Clarification Request",
            content={"question": question},
            context=context or {},
            priority=MessagePriority.MEDIUM,
            requires_response=True
        )
        
        self.sent_messages.append(message.message_id)
        logger.info(f"{self.agent_name} requested clarification from {to_agent}")
        return message
    
    def share_context(
        self,
        to_agent: str,
        context_data: Dict[str, Any],
        description: str = "Context sharing"
    ) -> AgentMessage:
        """Share context with another agent"""
        
        message = self.router.send_message(
            from_agent=self.agent_name,
            to_agent=to_agent,
            message_type=MessageType.SHARE_CONTEXT,
            subject=description,
            content=context_data,
            context=self.conversation_context,
            priority=MessagePriority.MEDIUM,
            requires_response=False
        )
        
        self.sent_messages.append(message.message_id)
        logger.info(f"{self.agent_name} shared context with {to_agent}")
        return message
    
    def update_context(self, context_updates: Dict[str, Any]):
        """Update conversation context"""
        self.conversation_context.update(context_updates)
        logger.debug(f"{self.agent_name} updated context: {list(context_updates.keys())}")
    
    def get_pending_messages(self) -> List[AgentMessage]:
        """Get messages waiting for this agent"""
        return [
            msg for msg in self.router.message_history
            if msg.to_agent == self.agent_name and msg.requires_response
            and msg.message_id not in self.received_messages
        ]
    
    def mark_received(self, message_id: str):
        """Mark a message as received"""
        if message_id not in self.received_messages:
            self.received_messages.append(message_id)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get communication statistics for this agent"""
        return {
            "agent_name": self.agent_name,
            "messages_sent": len(self.sent_messages),
            "messages_received": len(self.received_messages),
            "pending_messages": len(self.get_pending_messages()),
            "context_keys": list(self.conversation_context.keys())
        }


