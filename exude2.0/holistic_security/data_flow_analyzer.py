"""Data Flow Analyzer with Graph Database Integration.

Tracks data flows from sources (user input) to sinks (dangerous functions),
maps them in Neo4j, and provides context-aware severity assessment.
"""

import ast
import re
import logging
from typing import Dict, Any, List, Optional, Set, Tuple
from collections import defaultdict, deque
from pathlib import Path

logger = logging.getLogger(__name__)


class DataFlowNode:
    """Represents a node in the data flow graph."""
    
    def __init__(self, node_id: str, node_type: str, file_path: str, 
                 line_num: int, code_snippet: str, context: Dict = None):
        self.node_id = node_id
        self.node_type = node_type  # 'source', 'sink', 'propagation', 'sanitization'
        self.file_path = file_path
        self.line_num = line_num
        self.code_snippet = code_snippet
        self.context = context or {}
        self.tainted = False
        self.taint_source = None  # Original source of taint
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for Neo4j."""
        return {
            "node_id": self.node_id,
            "type": self.node_type,
            "file_path": self.file_path,
            "line_num": self.line_num,
            "code_snippet": self.code_snippet[:200],
            "tainted": self.tainted,
            "taint_source": self.taint_source,
            **self.context
        }


class DataFlowAnalyzer:
    """Analyzes data flows and maps them to Neo4j."""
    
    # Taint sources (user input)
    TAINT_SOURCES = {
        'request.args.get', 'request.form.get', 'request.json.get',
        'request.get_json', 'request.values.get', 'request.cookies.get',
        'input(', 'sys.argv', 'os.environ.get', 'os.getenv',
        'flask.request.args', 'flask.request.form', 'django.request.GET',
        'django.request.POST', 'query_params', 'body_params',
        'request.headers.get', 'request.data'
    }
    
    # Taint sinks (dangerous functions)
    TAINT_SINKS = {
        'eval', 'exec', 'compile', '__import__',
        'cursor.execute', 'cursor.executemany', 'db.execute',
        'os.system', 'os.popen', 'os.spawn', 'subprocess.call',
        'subprocess.run', 'subprocess.Popen', 'subprocess.check_call',
        'pickle.loads', 'pickle.load', 'yaml.load', 'yaml.unsafe_load',
        'requests.get', 'requests.post', 'urllib.request.urlopen',
        'urllib2.urlopen', 'httpx.get', 'httpx.post'
    }
    
    # Sanitization functions (remove taint)
    SANITIZATION_FUNCTIONS = {
        'escape', 'html.escape', 'cgi.escape',
        'quote', 'urllib.parse.quote',
        'sanitize', 'validate', 'clean'
    }
    
    def __init__(self, neo4j_client=None):
        """Initialize analyzer with business logic detection.
        
        DESIGN DECISION: Integrated business logic analyzer for comprehensive vulnerability detection.
        
        Args:
            neo4j_client: Neo4j client for graph storage
        """
        self.neo4j_client = neo4j_client
        self.data_flows = []  # List of (source, sink, path) tuples
        self.nodes = {}  # node_id -> DataFlowNode
        self.edges = []  # List of (from_id, to_id, relationship_type) tuples
        self.vulnerabilities = []
        
        # Business logic analyzer (optional, for capability expansion)
        try:
            from training.capability_expansion.business_logic_analyzer import BusinessLogicAnalyzer
            self.business_logic_analyzer = BusinessLogicAnalyzer()
            self.business_logic_available = True
        except ImportError:
            self.business_logic_analyzer = None
            self.business_logic_available = False
    
    def analyze_file(self, file_path: Path, content: str) -> List[Dict[str, Any]]:
        """Analyze a file for data flows.
        
        Args:
            file_path: Path to file
            content: File content
        
        Returns:
            List of vulnerabilities found
        """
        try:
            tree = ast.parse(content, filename=str(file_path))
        except SyntaxError as e:
            logger.warning(f"Syntax error in {file_path}: {e}")
            return []
        
        # Build data flow graph
        visitor = DataFlowVisitor(file_path, self)
        visitor.visit(tree)
        
        # Find vulnerable paths
        vulnerabilities = self._find_vulnerable_paths()
        
        # Store in Neo4j if available
        if self.neo4j_client:
            self._store_in_neo4j(file_path)
        
        return vulnerabilities
    
    def _find_vulnerable_paths(self) -> List[Dict[str, Any]]:
        """Find paths from taint sources to sinks."""
        vulnerabilities = []
        
        # Find all sources and sinks
        sources = [n for n in self.nodes.values() if n.node_type == 'source']
        sinks = [n for n in self.nodes.values() if n.node_type == 'sink']
        
        # For each source-sink pair, find path
        for source in sources:
            for sink in sinks:
                path = self._find_path(source.node_id, sink.node_id)
                if path:
                    # Check if path is sanitized
                    is_sanitized = any(
                        self.nodes[node_id].node_type == 'sanitization'
                        for node_id in path
                    )
                    
                    if not is_sanitized:
                        vulnerability = self._create_vulnerability(source, sink, path)
                        vulnerabilities.append(vulnerability)
                        self.vulnerabilities.append(vulnerability)
        
        return vulnerabilities
    
    def _find_path(self, source_id: str, sink_id: str) -> Optional[List[str]]:
        """Find path from source to sink using BFS."""
        if source_id == sink_id:
            return [source_id]
        
        # Build adjacency list
        adj = defaultdict(list)
        for from_id, to_id, _ in self.edges:
            adj[from_id].append(to_id)
        
        # BFS
        queue = deque([(source_id, [source_id])])
        visited = {source_id}
        
        while queue:
            current, path = queue.popleft()
            
            if current == sink_id:
                return path
            
            for neighbor in adj.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, path + [neighbor]))
        
        return None
    
    def _create_vulnerability(self, source: DataFlowNode, sink: DataFlowNode,
                             path: List[str]) -> Dict[str, Any]:
        """Create vulnerability report from data flow."""
        # Determine vulnerability type
        vuln_type = self._determine_vulnerability_type(sink)
        
        # Calculate severity
        severity = self._calculate_severity(source, sink, path)
        
        # Get path details
        path_details = [self.nodes[node_id].to_dict() for node_id in path]
        
        return {
            "vulnerability_type": vuln_type,
            "severity": severity,
            "source": source.to_dict(),
            "sink": sink.to_dict(),
            "data_flow_path": path_details,
            "file_path": source.file_path,
            "line_range": f"{source.line_num}-{sink.line_num}",
            "description": self._generate_description(source, sink, vuln_type),
            "recommendation": self._generate_recommendation(vuln_type, sink)
        }
    
    def _determine_vulnerability_type(self, sink: DataFlowNode) -> str:
        """Determine vulnerability type from sink."""
        code = sink.code_snippet.lower()
        
        if 'execute' in code and ('cursor' in code or 'db' in code):
            return "SQL Injection"
        elif 'eval' in code or 'exec' in code:
            return "Code Injection"
        elif 'system' in code or 'subprocess' in code:
            return "Command Injection"
        elif 'pickle' in code or 'yaml.load' in code:
            return "Unsafe Deserialization"
        elif 'requests' in code or 'urlopen' in code:
            return "SSRF (Server-Side Request Forgery)"
        else:
            return "Injection Vulnerability"
    
    def _calculate_severity(self, source: DataFlowNode, sink: DataFlowNode,
                           path: List[str]) -> str:
        """Calculate severity based on context."""
        base_severity = "HIGH"
        
        # Check if source is directly from user input
        if any(src in source.code_snippet for src in ['request.', 'input(', 'sys.argv']):
            base_severity = "CRITICAL"
        
        # Check if sink is in production code
        if 'test' not in sink.file_path.lower() and 'example' not in sink.file_path.lower():
            if base_severity == "HIGH":
                base_severity = "CRITICAL"
        
        # Check path length (shorter = more direct = more dangerous)
        if len(path) <= 3:
            if base_severity == "HIGH":
                base_severity = "CRITICAL"
        
        # Check if sanitization exists in path (even if not effective)
        has_sanitization_attempt = any(
            'sanitize' in self.nodes[node_id].code_snippet.lower() or
            'validate' in self.nodes[node_id].code_snippet.lower()
            for node_id in path
        )
        
        if has_sanitization_attempt and base_severity == "CRITICAL":
            base_severity = "HIGH"  # Some attempt at sanitization
        
        return base_severity
    
    def _generate_description(self, source: DataFlowNode, sink: DataFlowNode,
                             vuln_type: str) -> str:
        """Generate human-readable description."""
        return (
            f"{vuln_type} vulnerability detected. User input from "
            f"{source.file_path}:{source.line_num} flows without proper "
            f"sanitization to dangerous function at {sink.file_path}:{sink.line_num}. "
            f"This allows attackers to inject malicious code/data."
        )
    
    def _generate_recommendation(self, vuln_type: str, sink: DataFlowNode) -> str:
        """Generate remediation recommendation."""
        code = sink.code_snippet.lower()
        
        if vuln_type == "SQL Injection":
            return (
                "Use parameterized queries/prepared statements. "
                "Example: cursor.execute('SELECT * FROM users WHERE name = ?', (username,))"
            )
        elif vuln_type == "Code Injection":
            return (
                "Never use eval() or exec() with user input. "
                "Use safe alternatives like ast.literal_eval() for specific cases, "
                "or implement proper parsing logic."
            )
        elif vuln_type == "Command Injection":
            return (
                "Avoid os.system() and subprocess with shell=True. "
                "Use subprocess.run() with list arguments and shell=False. "
                "Validate and sanitize all command arguments."
            )
        elif vuln_type == "Unsafe Deserialization":
            return (
                "Avoid pickle.loads() with untrusted data. "
                "Use json.loads() for JSON data, or yaml.safe_load() for YAML. "
                "Implement proper input validation."
            )
        elif vuln_type == "SSRF":
            return (
                "Validate and sanitize all URLs. "
                "Use whitelist of allowed domains. "
                "Block internal IP ranges. "
                "Implement URL parsing and validation."
            )
        else:
            return (
                "Implement proper input validation and sanitization. "
                "Use parameterized APIs where available. "
                "Follow OWASP secure coding guidelines."
            )
    
    def _store_in_neo4j(self, file_path: Path):
        """Store data flow graph in Neo4j."""
        if not self.neo4j_client:
            return
        
        try:
            # Use execute_query method if available, otherwise use run
            if hasattr(self.neo4j_client, 'execute_query'):
                run_method = self.neo4j_client.execute_query
            elif hasattr(self.neo4j_client, 'run'):
                run_method = self.neo4j_client.run
            else:
                logger.warning("Neo4j client doesn't have run or execute_query method")
                return
            
            # Create nodes
            for node in self.nodes.values():
                node_dict = node.to_dict()
                query = """
                MERGE (n:DataFlowNode {node_id: $node_id})
                SET n.type = $type,
                    n.file_path = $file_path,
                    n.line_num = $line_num,
                    n.code_snippet = $code_snippet,
                    n.tainted = $tainted,
                    n.taint_source = $taint_source
                """
                run_method(query, node_dict)
            
            # Create edges (relationships)
            for from_id, to_id, rel_type in self.edges:
                query = f"""
                MATCH (from:DataFlowNode {{node_id: $from_id}})
                MATCH (to:DataFlowNode {{node_id: $to_id}})
                MERGE (from)-[r:{rel_type}]->(to)
                SET r.file_path = $file_path
                """
                run_method(query, {
                    "from_id": from_id,
                    "to_id": to_id,
                    "file_path": str(file_path)
                })
            
            # Create vulnerability nodes
            for vuln in self.vulnerabilities:
                vuln_id = f"{vuln['file_path']}:{vuln['line_range']}"
                query = """
                MERGE (v:Vulnerability {vuln_id: $vuln_id})
                SET v.type = $type,
                    v.severity = $severity,
                    v.description = $description,
                    v.recommendation = $recommendation,
                    v.file_path = $file_path
                
                WITH v
                MATCH (source:DataFlowNode {node_id: $source_id})
                MATCH (sink:DataFlowNode {node_id: $sink_id})
                MERGE (source)-[:FLOWS_TO]->(v)
                MERGE (v)-[:EXPLOITS]->(sink)
                """
                run_method(query, {
                    "vuln_id": vuln_id,
                    "type": vuln['vulnerability_type'],
                    "severity": vuln['severity'],
                    "description": vuln['description'],
                    "recommendation": vuln['recommendation'],
                    "file_path": vuln['file_path'],
                    "source_id": vuln['source']['node_id'],
                    "sink_id": vuln['sink']['node_id']
                })
            
            logger.info(f"Stored data flow graph for {file_path} in Neo4j")
        except Exception as e:
            logger.error(f"Error storing in Neo4j: {e}")


class DataFlowVisitor(ast.NodeVisitor):
    """AST visitor for data flow analysis."""
    
    def __init__(self, file_path: Path, analyzer: DataFlowAnalyzer):
        self.file_path = file_path
        self.analyzer = analyzer
        self.node_counter = 0
        self.current_function = None
        self.variable_taint = {}  # variable_name -> (node_id, tainted)
        self.function_params = {}  # function_name -> [param_names]
    
    def _create_node(self, node_type: str, ast_node: ast.AST, 
                    code_snippet: str = None) -> str:
        """Create a data flow node."""
        node_id = f"{self.file_path}:{ast_node.lineno}:{self.node_counter}"
        self.node_counter += 1
        
        if code_snippet is None:
            code_snippet = ast.unparse(ast_node) if hasattr(ast, 'unparse') else str(ast_node)
        
        data_node = DataFlowNode(
            node_id=node_id,
            node_type=node_type,
            file_path=str(self.file_path),
            line_num=ast_node.lineno,
            code_snippet=code_snippet,
            context={"function": self.current_function}
        )
        
        self.analyzer.nodes[node_id] = data_node
        return node_id
    
    def visit_FunctionDef(self, node):
        """Visit function definitions."""
        old_function = self.current_function
        self.current_function = node.name
        
        # Store function parameters
        self.function_params[node.name] = [arg.arg for arg in node.args.args]
        
        self.generic_visit(node)
        self.current_function = old_function
    
    def visit_Call(self, node):
        """Visit function calls."""
        # Check if it's a taint source
        call_name = self._get_call_name(node)
        
        if call_name in self.analyzer.TAINT_SOURCES:
            source_id = self._create_node('source', node, call_name)
            # Mark return value as tainted
            # Try to find parent assignment
            for parent in ast.walk(self._get_parent_tree()):
                if isinstance(parent, ast.Assign):
                    for target in parent.targets:
                        if isinstance(target, ast.Name):
                            self.variable_taint[target.id] = (source_id, True)
        
        # Check if it's a taint sink
        elif call_name in self.analyzer.TAINT_SINKS:
            sink_id = self._create_node('sink', node, call_name)
            
            # Check if any argument is tainted
            for arg in node.args:
                if isinstance(arg, ast.Name):
                    if arg.id in self.variable_taint:
                        source_id, _ = self.variable_taint[arg.id]
                        self.analyzer.edges.append((source_id, sink_id, 'FLOWS_TO'))
        
        # Check if it's sanitization
        elif call_name in self.analyzer.SANITIZATION_FUNCTIONS:
            sanitize_id = self._create_node('sanitization', node, call_name)
            # Remove taint from variables (simplified - would need proper parent tracking)
            pass
        
        self.generic_visit(node)
    
    def visit_Assign(self, node):
        """Visit assignments - track taint propagation."""
        # Check if right side is tainted
        if isinstance(node.value, ast.Name):
            var_name = node.value.id
            if var_name in self.variable_taint:
                source_id, tainted = self.variable_taint[var_name]
                # Propagate taint to left side
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.variable_taint[target.id] = (source_id, tainted)
        
        # Check for string concatenation (taint propagation)
        elif isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Add):
            # If either operand is tainted, result is tainted
            left_tainted = False
            right_tainted = False
            
            if isinstance(node.value.left, ast.Name):
                if node.value.left.id in self.variable_taint:
                    left_tainted = True
            
            if isinstance(node.value.right, ast.Name):
                if node.value.right.id in self.variable_taint:
                    right_tainted = True
            
            if left_tainted or right_tainted:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        # Create propagation node
                        prop_id = self._create_node('propagation', node, 'string_concat')
                        self.variable_taint[target.id] = (prop_id, True)
        
        self.generic_visit(node)
    
    def _get_call_name(self, node: ast.Call) -> str:
        """Get full name of function call."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
            else:
                return node.func.attr
        return ""
    
    def _get_parent_tree(self):
        """Get parent tree (simplified - would need proper implementation)."""
        # This is a placeholder - proper implementation would track parent nodes
        return None

