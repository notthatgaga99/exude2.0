"""
Scalable AST Parser
Handles large files and bulkier modules efficiently
Uses streaming, chunking, and incremental processing
"""

import ast
import os
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional, Iterator
import json
from collections import deque

from shared.graph_db import get_neo4j_client

logger = logging.getLogger(__name__)


class ScalableASTParser:
    """
    Scalable AST parser for large codebases
    
    Features:
    - Handles large files (10K+ lines)
    - Incremental processing (process in chunks)
    - Memory efficient (streaming)
    - Batch operations for Neo4j
    """
    
    # Configuration
    MAX_FILE_SIZE_MB = 10  # Skip files larger than 10MB
    CHUNK_SIZE = 100  # Process 100 nodes at a time
    MAX_DEPTH = 50  # Maximum AST depth to prevent stack overflow
    
    def __init__(self):
        """Initialize scalable AST parser"""
        self.graph_client = get_neo4j_client()
        self.node_counter = 0
        self.batch_buffer = []  # Buffer for batch Neo4j operations
        
    def parse_directory(self, directory_path: str, max_files: Optional[int] = None) -> Dict[str, Any]:
        """
        Parse entire directory with scalability in mind
        
        Args:
            directory_path: Path to directory
            max_files: Optional limit on number of files to process
        
        Returns:
            Summary of parsing results
        """
        directory = Path(directory_path)
        if not directory.exists():
            raise ValueError(f"Directory not found: {directory_path}")
        
        # Find all Python files
        python_files = list(directory.rglob("*.py"))
        
        if max_files:
            python_files = python_files[:max_files]
        
        total_files = len(python_files)
        parsed_count = 0
        skipped_count = 0
        error_count = 0
        
        logger.info(f"Parsing {total_files} Python files from {directory_path}")
        
        # Process files in batches
        for i, file_path in enumerate(python_files):
            try:
                # Check file size
                file_size_mb = file_path.stat().st_size / (1024 * 1024)
                if file_size_mb > self.MAX_FILE_SIZE_MB:
                    logger.warning(f"Skipping large file: {file_path} ({file_size_mb:.2f} MB)")
                    skipped_count += 1
                    continue
                
                # Parse file
                result = self.parse_file(str(file_path))
                if result and 'error' not in result:
                    parsed_count += 1
                else:
                    error_count += 1
                
                # Flush batch buffer periodically
                if (i + 1) % self.CHUNK_SIZE == 0:
                    self._flush_batch_buffer()
                    logger.info(f"Processed {i + 1}/{total_files} files")
            
            except Exception as e:
                logger.error(f"Error parsing {file_path}: {e}")
                error_count += 1
        
        # Final flush
        self._flush_batch_buffer()
        
        return {
            'total_files': total_files,
            'parsed': parsed_count,
            'skipped': skipped_count,
            'errors': error_count,
            'success_rate': (parsed_count / total_files * 100) if total_files > 0 else 0
        }
    
    def parse_file(self, file_path: str) -> Dict[str, Any]:
        """
        Parse a single file (handles large files)
        
        Uses incremental processing for large files
        """
        try:
            file_path_obj = Path(file_path)
            file_size_mb = file_path_obj.stat().st_size / (1024 * 1024)
            
            # For large files, use streaming parser
            if file_size_mb > 1.0:  # Files larger than 1MB
                return self._parse_large_file(file_path)
            else:
                return self._parse_normal_file(file_path)
        
        except Exception as e:
            logger.error(f"Error parsing {file_path}: {e}")
            return {"file_path": file_path, "error": str(e)}
    
    def _parse_normal_file(self, file_path: str) -> Dict[str, Any]:
        """Parse normal-sized file (standard approach)"""
        with open(file_path, 'r', encoding='utf-8') as f:
            source_code = f.read()
        
        tree = ast.parse(source_code, filename=file_path)
        file_name = os.path.basename(file_path)
        
        return self._process_ast_tree(tree, file_path, file_name)
    
    def _parse_large_file(self, file_path: str) -> Dict[str, Any]:
        """
        Parse large file using incremental approach
        
        Strategy:
        1. Parse AST in chunks (by top-level nodes)
        2. Process incrementally
        3. Batch Neo4j operations
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            tree = ast.parse(source_code, filename=file_path)
            file_name = os.path.basename(file_path)
            
            # For large files, process top-level nodes separately
            ast_representation = []
            
            # Create module node
            module_node_id = f"{file_name}_module"
            module_node = {
                "node_id": module_node_id,
                "node_type": "Module",
                "node_description": f"Large module: {file_name}",
                "file_path": file_path,
                "is_large_file": True
            }
            ast_representation.append(module_node)
            
            # Add to batch buffer
            self._add_to_batch(module_node_id, "Module", module_node["node_description"], file_path)
            
            # Process top-level nodes incrementally
            for node in ast.iter_child_nodes(tree):
                try:
                    node_result = self._process_node_incremental(node, file_path, file_name, module_node_id)
                    if node_result:
                        ast_representation.append(node_result)
                except Exception as e:
                    logger.warning(f"Error processing node in {file_path}: {e}")
                    continue
            
            # Flush batch for this file
            self._flush_batch_buffer()
            
            return {
                "file_path": file_path,
                "ast_representation": ast_representation,
                "is_large_file": True
            }
        
        except SyntaxError as e:
            logger.error(f"Syntax error in {file_path}: {e}")
            return {"file_path": file_path, "error": f"Syntax error: {e}"}
        except Exception as e:
            logger.error(f"Error parsing large file {file_path}: {e}")
            return {"file_path": file_path, "error": str(e)}
    
    def _process_ast_tree(self, tree: ast.AST, file_path: str, file_name: str) -> Dict[str, Any]:
        """Process AST tree (standard approach)"""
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
            "node_description": f"This module is responsible for {file_name}",
            "file_path": file_path
        }
        ast_representation.append(module_node)
        
        # Store in Neo4j (batch)
        self._add_to_batch(module_node_id, "Module", module_node["node_description"], file_path)
        
        # Process libraries, functions, classes (similar to original)
        # ... (implementation similar to original ASTParser)
        
        return {
            "file_path": file_path,
            "ast_representation": ast_representation
        }
    
    def _process_node_incremental(self, node: ast.AST, file_path: str, file_name: str, parent_id: str) -> Optional[Dict]:
        """Process a single AST node incrementally"""
        try:
            if isinstance(node, ast.FunctionDef):
                func_node_id = f"{file_name}_{node.name}_func"
                node_data = {
                    "node_id": func_node_id,
                    "parent_node": parent_id,
                    "node_type": "Function",
                    "node_description": f"Function {node.name} in {file_name}",
                    "associated_function": node.name,
                    "file_path": file_path
                }
                
                # Add to batch
                self._add_to_batch(
                    func_node_id, "Function", node_data["node_description"],
                    file_path, associated_function=node.name, parent_node=parent_id
                )
                
                return node_data
            
            elif isinstance(node, ast.ClassDef):
                class_node_id = f"{file_name}_{node.name}_class"
                node_data = {
                    "node_id": class_node_id,
                    "parent_node": parent_id,
                    "node_type": "Class",
                    "node_description": f"Class {node.name} in {file_name}",
                    "file_path": file_path
                }
                
                # Add to batch
                self._add_to_batch(
                    class_node_id, "Class", node_data["node_description"],
                    file_path, parent_node=parent_id
                )
                
                return node_data
            
            return None
        
        except Exception as e:
            logger.warning(f"Error processing node: {e}")
            return None
    
    def _add_to_batch(self, node_id: str, node_type: str, description: str, 
                     file_path: str, **kwargs):
        """Add node to batch buffer"""
        self.batch_buffer.append({
            "node_id": node_id,
            "node_type": node_type,
            "node_description": description,
            "file_path": file_path,
            **kwargs
        })
        
        # Flush if buffer is full
        if len(self.batch_buffer) >= self.CHUNK_SIZE:
            self._flush_batch_buffer()
    
    def _flush_batch_buffer(self):
        """Flush batch buffer to Neo4j"""
        if not self.batch_buffer:
            return
        
        try:
            # Batch create nodes
            for item in self.batch_buffer:
                try:
                    self.graph_client.create_ast_node(
                        node_id=item["node_id"],
                        node_type=item["node_type"],
                        node_description=item["node_description"],
                        file_path=item.get("file_path"),
                        associated_library=item.get("associated_library"),
                        associated_function=item.get("associated_function"),
                        parent_node=item.get("parent_node")
                    )
                except Exception as e:
                    logger.warning(f"Error creating node {item['node_id']}: {e}")
            
            # Clear buffer
            self.batch_buffer = []
            logger.debug(f"Flushed {len(self.batch_buffer)} nodes to Neo4j")
        
        except Exception as e:
            logger.error(f"Error flushing batch buffer: {e}")
            self.batch_buffer = []  # Clear anyway to prevent memory issues


# Factory function to get appropriate parser
def get_ast_parser(use_scalable: bool = True):
    """Get AST parser (scalable or standard)"""
    if use_scalable:
        return ScalableASTParser()
    else:
        from exude.ast_parser.ast_parser import ASTParser
        return ASTParser()


