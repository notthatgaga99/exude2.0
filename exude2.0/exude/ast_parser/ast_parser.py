"""AST parser for multi-file codebase analysis with graph generation."""

import ast
import os
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
import json

from shared.graph_db import get_neo4j_client
from exude.network.connection_extractor import NetworkConnectionExtractor, NetworkConnectionGraphStore

logger = logging.getLogger(__name__)


class ASTParser:
    """Parser for converting Python code into AST representation with graph storage.
    
    DESIGN DECISION: Integrated framework detection for framework-aware analysis.
    """
    
    def __init__(self, extract_network_connections: bool = True):
        """Initialize AST parser.
        
        Args:
            extract_network_connections: Whether to extract and store network connections
        """
        self.graph_client = get_neo4j_client()
        self.node_counter = 0
        self.extract_network_connections = extract_network_connections
        
        # Network connection extraction
        if self.extract_network_connections:
            self.connection_extractor = NetworkConnectionExtractor()
            self.connection_store = NetworkConnectionGraphStore(self.graph_client)
        else:
            self.connection_extractor = None
            self.connection_store = None
        
        # Framework detection (optional, for capability expansion)
        try:
            from training.capability_expansion.framework_detector import FrameworkDetector
            self.framework_detector = FrameworkDetector()
            self.framework_available = True
        except ImportError:
            self.framework_detector = None
            self.framework_available = False
    
    def parse_file(self, file_path: str) -> Dict[str, Any]:
        """Parse a single Python file into AST representation.
        
        Args:
            file_path: Path to Python file
            
        Returns:
            AST representation dictionary
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            tree = ast.parse(source_code, filename=file_path)
            file_name = os.path.basename(file_path)
            
            # Parse AST
            ast_representation = []
            modules = {}
            functions = {}
            classes = {}
            
            # First pass: collect modules, functions, classes
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        modules[alias.asname or alias.name] = alias.name
                elif isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        modules[alias.asname or alias.name] = node.module or ""
                elif isinstance(node, ast.FunctionDef):
                    functions[node.name] = node
                elif isinstance(node, ast.ClassDef):
                    classes[node.name] = node
            
            # Create module node
            module_node_id = f"{file_name}_module"
            self.node_counter += 1
            module_node = {
                "node_id": self.node_counter,
                "parent_node": "root",
                "node_type": "Module",
                "node_description": f"This module is responsible for {file_name}. File: {file_name}",
                "associated_library": "No library directly associated with the module itself",
                "associated_function": "No function directly associated with the module itself",
                "file_path": file_path
            }
            ast_representation.append(module_node)
            
            # Store in Neo4j
            self.graph_client.create_ast_node(
                node_id=module_node_id,
                node_type="Module",
                node_description=module_node["node_description"],
                file_path=file_path
            )
            
            # Process libraries
            for alias, lib_name in modules.items():
                if lib_name:  # Skip empty imports
                    lib_node_id = f"{file_name}_{lib_name}_lib"
                    self.node_counter += 1
                    lib_node = {
                        "node_id": self.node_counter,
                        "parent_node": module_node_id,
                        "node_type": "Library",
                        "node_description": f"This node represents the {lib_name} library used in the {file_name} module.",
                        "associated_library": lib_name,
                        "associated_function": "No specific function, just the library usage",
                        "file_path": file_path
                    }
                    ast_representation.append(lib_node)
                    
                    # Store in Neo4j
                    self.graph_client.create_ast_node(
                        node_id=lib_node_id,
                        node_type="Library",
                        node_description=lib_node["node_description"],
                        associated_library=lib_name,
                        parent_node=module_node_id,
                        file_path=file_path
                    )
                    
                    # Create relationship
                    self.graph_client.create_relationship(module_node_id, lib_node_id, "USES")
            
            # Process functions and their calls
            for func_name, func_node in functions.items():
                func_node_id = f"{file_name}_{func_name}_func"
                self.node_counter += 1
                func_node_data = {
                    "node_id": self.node_counter,
                    "parent_node": module_node_id,
                    "node_type": "Function",
                    "node_description": f"This node represents the function {func_name} in the {file_name} module.",
                    "associated_library": "No library directly associated with the function itself",
                    "associated_function": func_name,
                    "file_path": file_path
                }
                ast_representation.append(func_node_data)
                
                # Store in Neo4j
                self.graph_client.create_ast_node(
                    node_id=func_node_id,
                    node_type="Function",
                    node_description=func_node_data["node_description"],
                    associated_function=func_name,
                    parent_node=module_node_id,
                    file_path=file_path
                )
                
                # Create relationship
                self.graph_client.create_relationship(module_node_id, func_node_id, "CONTAINS")
                
                # Find function calls within this function
                for node in ast.walk(func_node):
                    if isinstance(node, ast.Call):
                        func_call_name = self._get_call_name(node)
                        if func_call_name:
                            # Check if it's a library function call
                            if isinstance(node.func, ast.Attribute):
                                if isinstance(node.func.value, ast.Name):
                                    obj_name = node.func.value.id
                                    if obj_name in modules:
                                        lib_name = modules[obj_name]
                                        func_name_in_lib = node.func.attr
                                        
                                        # Create function call node
                                        call_node_id = f"{file_name}_{lib_name}_{func_name_in_lib}_call"
                                        self.node_counter += 1
                                        call_node = {
                                            "node_id": self.node_counter,
                                            "parent_node": func_node_id,
                                            "node_type": "Function Call",
                                            "node_description": f"Calls the {lib_name} {func_name_in_lib} function.",
                                            "associated_library": lib_name,
                                            "associated_function": func_name_in_lib,
                                            "file_path": file_path
                                        }
                                        ast_representation.append(call_node)
                                        
                                        # Store in Neo4j
                                        self.graph_client.create_ast_node(
                                            node_id=call_node_id,
                                            node_type="Function Call",
                                            node_description=call_node["node_description"],
                                            associated_library=lib_name,
                                            associated_function=func_name_in_lib,
                                            parent_node=func_node_id,
                                            file_path=file_path
                                        )
                                        
                                        # Create relationship
                                        self.graph_client.create_relationship(func_node_id, call_node_id, "CALLS")
            
            return {
                "file_path": file_path,
                "file_name": file_name,
                "ast_representation": ast_representation
            }
        
        except SyntaxError as e:
            logger.error(f"Syntax error in {file_path}: {e}")
            return {
                "file_path": file_path,
                "file_name": os.path.basename(file_path),
                "error": str(e),
                "ast_representation": []
            }
        except Exception as e:
            logger.error(f"Error parsing {file_path}: {e}")
            return {
                "file_path": file_path,
                "file_name": os.path.basename(file_path),
                "error": str(e),
                "ast_representation": []
            }
    
    def _get_call_name(self, node: ast.Call) -> Optional[str]:
        """Extract function call name from AST node.
        
        Args:
            node: AST Call node
            
        Returns:
            Function call name or None
        """
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            return node.func.attr
        return None
    
    def parse_directory(self, directory_path: str) -> Dict[str, Any]:
        """Parse all Python files in a directory.
        
        Args:
            directory_path: Path to directory
            
        Returns:
            Combined AST representation for all files
        """
        all_representations = []
        
        for root, dirs, files in os.walk(directory_path):
            # Skip hidden directories
            dirs[:] = [d for d in dirs if not d.startswith('.')]
            
            for file in files:
                if file.endswith('.py'):
                    file_path = os.path.join(root, file)
                    representation = self.parse_file(file_path)
                    all_representations.append(representation)
        
        return {
            "directory_path": directory_path,
            "files": all_representations,
            "total_files": len(all_representations)
        }


def parse_codebase(codebase_path: str) -> Dict[str, Any]:
    """Parse a codebase (file or directory) into AST representation.
    
    Args:
        codebase_path: Path to Python file or directory
        
    Returns:
        AST representation dictionary
    """
    parser = ASTParser()
    path = Path(codebase_path)
    
    if path.is_file():
        return parser.parse_file(str(path))
    elif path.is_dir():
        return parser.parse_directory(str(path))
    else:
        raise ValueError(f"Invalid path: {codebase_path}")


def generate_ast_representation(codebase_path: str) -> Dict[str, Any]:
    """Generate AST representation in the format specified by the user.
    
    Args:
        codebase_path: Path to Python file or directory
        
    Returns:
        AST representation in specified JSON format
    """
    result = parse_codebase(codebase_path)
    
    # Flatten into single array format
    if "files" in result:
        # Multiple files
        all_nodes = []
        for file_result in result["files"]:
            all_nodes.extend(file_result.get("ast_representation", []))
        
        return {
            "ast_representation": all_nodes
        }
    else:
        # Single file
        return {
            "ast_representation": result.get("ast_representation", [])
        }








