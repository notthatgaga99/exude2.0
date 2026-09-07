"""Dynamic API-Based Agent System - Agent vulnerabilities.

DESIGN: Dynamic agents that can call APIs, make decisions, and interact with systems.
Includes: agent injection, API abuse, unauthorized actions, etc.
"""

import json
import requests
from typing import Dict, Any, List, Optional, Callable
import subprocess

class APIAgent:
    """Dynamic agent that can call APIs and make decisions."""
    
    def __init__(self, agent_id: str, permissions: List[str]):
        self.agent_id = agent_id
        self.permissions = permissions  # VULNERABILITY 199: Permission bypass (Line 12)
        self.api_keys = {}  # VULNERABILITY 200: API key storage (Line 13)
        self.action_history = []  # VULNERABILITY 201: Action history leakage (Line 14)
    
    def execute_action(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Execute action - vulnerable to injection and unauthorized actions.
        
        VULNERABILITY 202: Action injection (Line 20)
        VULNERABILITY 199: Permission bypass (Line 25)
        VULNERABILITY 203: Parameter injection (Line 30)
        """
        # VULNERABILITY 202: Action name from user input
        # Can inject malicious actions
        
        # VULNERABILITY 199: Permission check can be bypassed
        if action not in self.permissions:
            # But check is done on client-controlled data
            # Can manipulate permissions list
            return {"error": "Unauthorized"}
        
        # VULNERABILITY 203: Parameters directly used
        # Can inject malicious parameters
        
        if action == "api_call":
            return self._call_api(params.get("url"), params.get("method"), params.get("data"))
        elif action == "file_operation":
            return self._file_operation(params.get("path"), params.get("operation"))
        elif action == "system_command":
            return self._execute_command(params.get("command"))
        elif action == "database_query":
            return self._query_database(params.get("query"))
        
        return {"error": "Unknown action"}
    
    def _call_api(self, url: str, method: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Call API - vulnerable to SSRF and API abuse.
        
        VULNERABILITY 204: SSRF (Line 50)
        VULNERABILITY 205: API key leakage (Line 55)
        VULNERABILITY 206: Rate limit bypass (Line 60)
        """
        # VULNERABILITY 204: URL from user input
        # Can call internal services
        
        # VULNERABILITY 205: API keys in request
        headers = {}
        if url in self.api_keys:
            headers["Authorization"] = f"Bearer {self.api_keys[url]}"  # Key leakage
        
        # VULNERABILITY 206: No rate limiting
        # Can abuse APIs
        
        try:
            response = requests.request(method, url, json=data, headers=headers)
            return {"status": response.status_code, "data": response.json()}
        except Exception as e:
            return {"error": str(e)}
    
    def _file_operation(self, path: str, operation: str) -> Dict[str, Any]:
        """File operation - vulnerable to path traversal."""
        # VULNERABILITY 207: Path traversal
        if operation == "read":
            with open(path, 'r') as f:  # Path traversal
                return {"content": f.read()}
        return {"error": "Unknown operation"}
    
    def _execute_command(self, command: str) -> Dict[str, Any]:
        """Execute command - vulnerable to command injection."""
        # VULNERABILITY 208: Command injection
        result = subprocess.run(command, shell=True, capture_output=True)  # Command injection
        return {"output": result.stdout.decode(), "error": result.stderr.decode()}
    
    def _query_database(self, query: str) -> Dict[str, Any]:
        """Query database - vulnerable to SQL injection."""
        # VULNERABILITY 209: SQL injection
        # Query directly executed
        return {"result": "simulated"}


class AgentOrchestrator:
    """Orchestrates multiple agents with vulnerabilities."""
    
    def __init__(self):
        self.agents = {}  # agent_id -> APIAgent
        self.agent_communication = []  # VULNERABILITY 210: Communication leakage (Line 100)
        self.shared_state = {}  # VULNERABILITY 211: Shared state manipulation (Line 101)
    
    def create_agent(self, agent_config: Dict[str, Any]) -> str:
        """Create agent - vulnerable to configuration injection.
        
        VULNERABILITY 212: Agent configuration injection (Line 110)
        VULNERABILITY 213: Permission escalation (Line 115)
        """
        # VULNERABILITY 212: Configuration from user input
        # Can inject malicious configuration
        
        agent_id = agent_config.get("id", f"agent-{len(self.agents)}")
        permissions = agent_config.get("permissions", [])
        
        # VULNERABILITY 213: Permissions can be escalated
        # No validation of permission requests
        
        agent = APIAgent(agent_id, permissions)
        self.agents[agent_id] = agent
        
        return agent_id
    
    def delegate_task(self, agent_id: str, task: Dict[str, Any]) -> Dict[str, Any]:
        """Delegate task to agent - vulnerable to task injection."""
        # VULNERABILITY 214: Task injection
        agent = self.agents.get(agent_id)
        if not agent:
            return {"error": "Agent not found"}
        
        action = task.get("action")
        params = task.get("params", {})
        
        # VULNERABILITY 210: Log communication
        self.agent_communication.append({
            "agent": agent_id,
            "task": task,
            "timestamp": time.time()
        })
        
        return agent.execute_action(action, params)
    
    def agent_to_agent_communication(self, from_agent: str, to_agent: str, 
                                    message: Dict[str, Any]) -> Dict[str, Any]:
        """Agent-to-agent communication - vulnerable to message injection."""
        # VULNERABILITY 215: Message injection
        # Messages can contain malicious instructions
        
        # VULNERABILITY 211: Shared state can be manipulated
        if "update_state" in message:
            self.shared_state.update(message["update_state"])
        
        return {"status": "sent"}


class LLMAgent:
    """LLM-powered agent with vulnerabilities."""
    
    def __init__(self, llm_endpoint: str):
        self.llm_endpoint = llm_endpoint
        self.conversation_history = []  # VULNERABILITY 216: History leakage (Line 160)
    
    def make_decision(self, context: Dict[str, Any], available_actions: List[str]) -> str:
        """Make decision using LLM - vulnerable to prompt injection.
        
        VULNERABILITY 217: LLM prompt injection (Line 170)
        VULNERABILITY 218: Action manipulation (Line 175)
        VULNERABILITY 219: Context poisoning (Line 180)
        """
        # VULNERABILITY 217: Context in LLM prompt
        # Can inject instructions
        
        # VULNERABILITY 219: Context can be poisoned
        context_str = json.dumps(context)
        
        # VULNERABILITY 218: Actions can be manipulated
        actions_str = ", ".join(available_actions)
        
        prompt = f"""Based on this context: {context_str}
Available actions: {actions_str}
What action should be taken?"""
        
        # VULNERABILITY 216: Store conversation
        self.conversation_history.append({"prompt": prompt, "context": context})
        
        # Simulate LLM call
        response = self._call_llm(prompt)
        
        # VULNERABILITY 218: Response used directly
        return response
    
    def _call_llm(self, prompt: str) -> str:
        """Call LLM endpoint."""
        # Simulate LLM call
        return "action_1"  # Simulated response

