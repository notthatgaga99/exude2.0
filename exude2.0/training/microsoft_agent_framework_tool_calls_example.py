"""
Microsoft Agent Framework: Tool Calls with Custom ELI Chat Client

This example demonstrates how to implement tool calls in Microsoft Agent Framework
using your custom ELI chat client.

Key Components:
1. Custom Chat Client Adapter - Wraps ELI client for framework compatibility
2. Tool Registration - Defines tools agents can use
3. Tool Call Handler - Processes tool calls and executes them
4. Agent Implementation - Custom agent using ELI client with tool support
"""

import logging
import json
import re
from typing import Dict, List, Any, Optional, Union
from dataclasses import dataclass
from pathlib import Path
import sys

# Add parent directory to import your existing components
sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.llm.eli_client import get_eli_client, ELIClient
from shared.llm.llm_client import get_llm_client, LLMClient
from shared.config import get_config

logger = logging.getLogger(__name__)


# ============================================================================
# Step 1: Custom Chat Client Adapter for Microsoft Agent Framework
# ============================================================================

class ELIChatClientAdapter:
    """
    Adapter that wraps ELI client to work with Microsoft Agent Framework.
    
    This adapter:
    - Converts framework messages to ELI API format
    - Handles tool calls in conversation
    - Manages conversation history
    - Processes tool execution results
    """
    
    def __init__(self, eli_client: ELIClient):
        """Initialize adapter with ELI client."""
        self.eli_client = eli_client
        self.conversation_history: List[Dict[str, Any]] = []
    
    def _format_messages_for_eli(self, messages: List[Dict[str, Any]]) -> str:
        """
        Convert framework message format to ELI API prompt format.
        
        ELI API expects a single prompt string, not a messages array.
        """
        prompt_parts = []
        
        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            
            if role == "system":
                prompt_parts.append(f"System: {content}")
            elif role == "user":
                prompt_parts.append(f"User: {content}")
            elif role == "assistant":
                prompt_parts.append(f"Assistant: {content}")
            elif role == "tool":
                # Tool results are included in conversation
                tool_call_id = msg.get("tool_call_id", "")
                prompt_parts.append(f"Tool Result ({tool_call_id}): {content}")
        
        return "\n\n".join(prompt_parts)
    
    def _extract_tool_calls_from_response(self, response: str) -> List[Dict[str, Any]]:
        """
        Extract tool calls from LLM response.
        
        Since ELI API returns plain text, we need to parse tool calls from the response.
        The LLM should be instructed to format tool calls in a specific way.
        """
        tool_calls = []
        
        # Pattern 1: JSON tool call format
        # Look for: {"tool": "tool_name", "arguments": {...}}
        json_pattern = r'\{"tool":\s*"([^"]+)",\s*"arguments":\s*(\{[^}]+\})\}'
        matches = re.finditer(json_pattern, response, re.IGNORECASE)
        
        for i, match in enumerate(matches):
            tool_name = match.group(1)
            arguments_str = match.group(2)
            
            try:
                arguments = json.loads(arguments_str)
                tool_calls.append({
                    "id": f"call_{i}_{tool_name}",
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "arguments": arguments_str
                    }
                })
            except json.JSONDecodeError:
                logger.warning(f"Failed to parse tool arguments: {arguments_str}")
        
        # Pattern 2: Function call format
        # Look for: CALL_TOOL(tool_name, arg1=value1, arg2=value2)
        function_pattern = r'CALL_TOOL\s*\(\s*"([^"]+)"\s*,\s*([^)]+)\)'
        matches = re.finditer(function_pattern, response, re.IGNORECASE)
        
        for i, match in enumerate(matches):
            tool_name = match.group(1)
            args_str = match.group(2)
            
            # Parse arguments (simple key=value format)
            arguments = {}
            for arg in args_str.split(','):
                if '=' in arg:
                    key, value = arg.split('=', 1)
                    key = key.strip()
                    value = value.strip().strip('"\'')
                    arguments[key] = value
            
            tool_calls.append({
                "id": f"call_{i}_{tool_name}",
                "type": "function",
                "function": {
                    "name": tool_name,
                    "arguments": json.dumps(arguments)
                }
            })
        
        return tool_calls
    
    def chat_completion(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Send chat completion request to ELI API with tool support.
        
        Args:
            messages: Conversation messages
            tools: Available tools (function definitions)
            tool_choice: Tool choice strategy ("auto", "none", or specific tool)
        
        Returns:
            Response with content and optional tool calls
        """
        # Build system prompt with tool definitions
        system_prompt = self._build_system_prompt_with_tools(tools)
        
        # Format messages for ELI API
        user_prompt = self._format_messages_for_eli(messages)
        
        # Add tool usage instructions to prompt
        if tools:
            tool_instructions = self._format_tool_instructions(tools)
            user_prompt = f"{tool_instructions}\n\n{user_prompt}"
        
        # Call ELI API
        response_text = self.eli_client.generate_text(
            prompt=user_prompt,
            system_prompt=system_prompt,
            temperature=0.1
        )
        
        # Extract tool calls from response
        tool_calls = self._extract_tool_calls_from_response(response_text)
        
        # Build response in framework format
        response = {
            "id": "eli_response",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": response_text if not tool_calls else None,
                    "tool_calls": tool_calls if tool_calls else None
                },
                "finish_reason": "tool_calls" if tool_calls else "stop"
            }]
        }
        
        return response
    
    def _build_system_prompt_with_tools(self, tools: Optional[List[Dict[str, Any]]]) -> str:
        """Build system prompt that includes tool definitions."""
        base_prompt = """You are a helpful AI assistant that can use tools to help users.

When you need to use a tool, format your response as:
{"tool": "tool_name", "arguments": {"param1": "value1", "param2": "value2"}}

Or use the function call format:
CALL_TOOL("tool_name", param1="value1", param2="value2")

After tool execution, you will receive the results and can provide a final answer.
"""
        
        if tools:
            tool_descriptions = []
            for tool in tools:
                func_def = tool.get("function", {})
                tool_name = func_def.get("name", "")
                tool_desc = func_def.get("description", "")
                params = func_def.get("parameters", {}).get("properties", {})
                
                param_descriptions = []
                for param_name, param_spec in params.items():
                    param_type = param_spec.get("type", "string")
                    param_desc = param_spec.get("description", "")
                    param_descriptions.append(f"  - {param_name} ({param_type}): {param_desc}")
                
                tool_descriptions.append(
                    f"Tool: {tool_name}\n"
                    f"Description: {tool_desc}\n"
                    f"Parameters:\n" + "\n".join(param_descriptions)
                )
            
            base_prompt += "\n\nAvailable Tools:\n" + "\n\n".join(tool_descriptions)
        
        return base_prompt
    
    def _format_tool_instructions(self, tools: List[Dict[str, Any]]) -> str:
        """Format tool usage instructions for the prompt."""
        return """IMPORTANT: You have access to tools. When you need to use a tool, format your response as:
{"tool": "tool_name", "arguments": {"param1": "value1"}}

The available tools are listed in the system prompt above."""


# ============================================================================
# Step 2: Tool Definitions
# ============================================================================

def get_tool_definitions() -> List[Dict[str, Any]]:
    """
    Define tools that agents can use.
    
    Each tool follows the OpenAI function calling format.
    """
    tools = [
        {
            "type": "function",
            "function": {
                "name": "parse_ast",
                "description": "Parse Python code and extract AST structure (functions, classes, imports)",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "codebase_path": {
                            "type": "string",
                            "description": "Path to the codebase directory to parse"
                        }
                    },
                    "required": ["codebase_path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "analyze_data_flow",
                "description": "Analyze data flow for security vulnerabilities (taint propagation, source-to-sink paths)",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "codebase_path": {
                            "type": "string",
                            "description": "Path to the codebase directory to analyze"
                        }
                    },
                    "required": ["codebase_path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "detect_vulnerabilities",
                "description": "Detect security vulnerabilities in code (SQL injection, code injection, etc.)",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "codebase_path": {
                            "type": "string",
                            "description": "Path to the codebase directory to analyze"
                        }
                    },
                    "required": ["codebase_path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "grade_exploitability",
                "description": "Grade vulnerability exploitability and reduce false positives",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "vulnerabilities": {
                            "type": "array",
                            "description": "List of vulnerabilities to grade",
                            "items": {"type": "object"}
                        },
                        "data_flows": {
                            "type": "array",
                            "description": "Optional data flow information",
                            "items": {"type": "object"}
                        }
                    },
                    "required": ["vulnerabilities"]
                }
            }
        }
    ]
    
    return tools


# ============================================================================
# Step 3: Tool Execution Handler
# ============================================================================

class ToolExecutor:
    """Executes tools based on tool calls from the LLM."""
    
    def __init__(self):
        """Initialize tool executor with available tools."""
        self.tools: Dict[str, Any] = {}
        self._register_default_tools()
    
    def _register_default_tools(self):
        """Register default tools (stubs - replace with your actual tool implementations)."""
        # These are stubs - replace with your actual tool implementations
        # from exude_maf.agent_framework.tools import ASTParserTool, etc.
        
        self.tools["parse_ast"] = self._stub_parse_ast
        self.tools["analyze_data_flow"] = self._stub_analyze_data_flow
        self.tools["detect_vulnerabilities"] = self._stub_detect_vulnerabilities
        self.tools["grade_exploitability"] = self._stub_grade_exploitability
    
    def execute_tool(self, tool_name: str, arguments: Dict[str, Any]) -> str:
        """
        Execute a tool with given arguments.
        
        Args:
            tool_name: Name of the tool to execute
            arguments: Tool arguments
        
        Returns:
            Tool execution result as string
        """
        if tool_name not in self.tools:
            return json.dumps({"error": f"Tool {tool_name} not found"})
        
        try:
            tool_func = self.tools[tool_name]
            result = tool_func(**arguments)
            
            # Convert result to string if needed
            if isinstance(result, dict):
                return json.dumps(result)
            elif isinstance(result, str):
                return result
            else:
                return str(result)
        
        except Exception as e:
            logger.error(f"Tool execution failed: {e}")
            return json.dumps({"error": str(e)})
    
    # Stub implementations (replace with your actual tools)
    def _stub_parse_ast(self, codebase_path: str) -> Dict[str, Any]:
        """Stub for AST parsing tool."""
        return {
            "status": "success",
            "message": f"AST parsing for {codebase_path} (stub implementation)",
            "functions": [],
            "classes": [],
            "imports": []
        }
    
    def _stub_analyze_data_flow(self, codebase_path: str) -> Dict[str, Any]:
        """Stub for data flow analysis tool."""
        return {
            "status": "success",
            "message": f"Data flow analysis for {codebase_path} (stub implementation)",
            "vulnerabilities": [],
            "data_flows": []
        }
    
    def _stub_detect_vulnerabilities(self, codebase_path: str) -> Dict[str, Any]:
        """Stub for vulnerability detection tool."""
        return {
            "status": "success",
            "message": f"Vulnerability detection for {codebase_path} (stub implementation)",
            "vulnerabilities": [],
            "count": 0
        }
    
    def _stub_grade_exploitability(self, vulnerabilities: List[Dict], data_flows: List[Dict] = None) -> Dict[str, Any]:
        """Stub for exploitability grading tool."""
        return {
            "status": "success",
            "message": f"Graded {len(vulnerabilities)} vulnerabilities (stub implementation)",
            "graded_vulnerabilities": vulnerabilities
        }


# ============================================================================
# Step 4: Custom Agent with Tool Support
# ============================================================================

class CustomAgentWithTools:
    """
    Custom agent that uses ELI client with tool calling support.
    
    This agent:
    - Uses ELI chat client adapter
    - Handles tool calls in conversation
    - Executes tools and includes results in conversation
    - Maintains conversation history
    """
    
    def __init__(
        self,
        name: str,
        system_prompt: str,
        eli_client: ELIClient,
        tools: Optional[List[Dict[str, Any]]] = None
    ):
        """Initialize agent with ELI client and tools."""
        self.name = name
        self.system_prompt = system_prompt
        self.chat_client = ELIChatClientAdapter(eli_client)
        self.tools = tools or []
        self.tool_executor = ToolExecutor()
        self.conversation_history: List[Dict[str, Any]] = []
    
    def run(
        self,
        message: str,
        max_iterations: int = 5
    ) -> Dict[str, Any]:
        """
        Run agent with a message, handling tool calls as needed.
        
        Args:
            message: User message
            max_iterations: Maximum number of tool call iterations
        
        Returns:
            Final response from agent
        """
        # Add user message to conversation
        self.conversation_history.append({
            "role": "user",
            "content": message
        })
        
        # Add system message if not present
        if not any(msg.get("role") == "system" for msg in self.conversation_history):
            self.conversation_history.insert(0, {
                "role": "system",
                "content": self.system_prompt
            })
        
        # Iterate until we get a final response (no tool calls)
        for iteration in range(max_iterations):
            logger.info(f"Agent iteration {iteration + 1}/{max_iterations}")
            
            # Get response from LLM
            response = self.chat_client.chat_completion(
                messages=self.conversation_history,
                tools=self.tools
            )
            
            # Extract message and tool calls
            choice = response["choices"][0]
            assistant_message = choice["message"]
            tool_calls = assistant_message.get("tool_calls")
            
            # Add assistant message to conversation
            self.conversation_history.append({
                "role": "assistant",
                "content": assistant_message.get("content"),
                "tool_calls": tool_calls
            })
            
            # If no tool calls, we're done
            if not tool_calls:
                return {
                    "response": assistant_message.get("content", ""),
                    "conversation": self.conversation_history,
                    "iterations": iteration + 1
                }
            
            # Execute tool calls
            for tool_call in tool_calls:
                tool_name = tool_call["function"]["name"]
                arguments_str = tool_call["function"]["arguments"]
                
                try:
                    arguments = json.loads(arguments_str)
                except json.JSONDecodeError:
                    logger.error(f"Failed to parse tool arguments: {arguments_str}")
                    arguments = {}
                
                # Execute tool
                tool_result = self.tool_executor.execute_tool(tool_name, arguments)
                
                # Add tool result to conversation
                self.conversation_history.append({
                    "role": "tool",
                    "content": tool_result,
                    "tool_call_id": tool_call["id"]
                })
        
        # If we've exhausted iterations, return last response
        return {
            "response": self.conversation_history[-1].get("content", ""),
            "conversation": self.conversation_history,
            "iterations": max_iterations,
            "warning": "Maximum iterations reached"
        }


# ============================================================================
# Step 5: Example Usage
# ============================================================================

def main():
    """Example usage of custom agent with tool calls."""
    logging.basicConfig(level=logging.INFO)
    
    # Initialize ELI client
    config = get_config()
    eli_client = get_eli_client(config)
    
    # Define tools
    tools = get_tool_definitions()
    
    # Create agent
    agent = CustomAgentWithTools(
        name="security_agent",
        system_prompt="""You are a security analysis agent. You can analyze codebases for security vulnerabilities.

When a user asks you to analyze code, use the available tools:
1. parse_ast - Parse the code structure
2. analyze_data_flow - Analyze data flow for vulnerabilities
3. detect_vulnerabilities - Detect specific vulnerabilities
4. grade_exploitability - Grade how exploitable vulnerabilities are

Provide comprehensive security analysis based on tool results.""",
        eli_client=eli_client,
        tools=tools
    )
    
    # Run agent with a query
    query = "Analyze the codebase at ./sample_code for security vulnerabilities"
    
    print(f"Query: {query}")
    print("=" * 60)
    
    result = agent.run(query)
    
    print(f"\nResponse: {result['response']}")
    print(f"\nIterations: {result['iterations']}")
    print(f"\nConversation length: {len(result['conversation'])} messages")


if __name__ == "__main__":
    main()





