"""
Network Connection Extractor

Extracts URLs, database connections, and API endpoints from code.
Classifies them as internet vs intranet and stores in Neo4j graph database.
"""

import re
import logging
import ipaddress
from typing import List, Dict, Any, Optional, Set, Tuple
from pathlib import Path
from urllib.parse import urlparse, urlunparse
import ast
import json

logger = logging.getLogger(__name__)


class NetworkConnectionExtractor:
    """Extract and classify network connections from code"""
    
    # URL patterns
    URL_PATTERNS = [
        r'https?://[^\s\'"\)]+',  # HTTP/HTTPS URLs
        r'ftp://[^\s\'"\)]+',     # FTP URLs
        r'ws://[^\s\'"\)]+',      # WebSocket URLs
        r'wss://[^\s\'"\)]+',     # Secure WebSocket URLs
    ]
    
    # Database connection patterns
    DB_CONNECTION_PATTERNS = {
        'postgresql': [
            r'postgresql://[^\s\'"\)]+',
            r'postgres://[^\s\'"\)]+',
            r'psycopg2\.connect\([^)]+\)',
            r'pg\.connect\([^)]+\)',
        ],
        'mysql': [
            r'mysql://[^\s\'"\)]+',
            r'mysql\.connector\.connect\([^)]+\)',
            r'pymysql\.connect\([^)]+\)',
            r'MySQLdb\.connect\([^)]+\)',
        ],
        'mongodb': [
            r'mongodb://[^\s\'"\)]+',
            r'mongodb\+srv://[^\s\'"\)]+',
            r'pymongo\.MongoClient\([^)]+\)',
        ],
        'redis': [
            r'redis://[^\s\'"\)]+',
            r'redis\.StrictRedis\([^)]+\)',
            r'redis\.Redis\([^)]+\)',
        ],
        'sqlite': [
            r'sqlite://[^\s\'"\)]+',
            r'sqlite3\.connect\([^)]+\)',
        ],
        'oracle': [
            r'oracle://[^\s\'"\)]+',
            r'cx_Oracle\.connect\([^)]+\)',
        ],
        'mssql': [
            r'mssql://[^\s\'"\)]+',
            r'pyodbc\.connect\([^)]+\)',
            r'sqlalchemy\.create_engine\([^)]+\)',
        ],
    }
    
    # API endpoint patterns
    API_PATTERNS = [
        r'api\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']',
        r'requests\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']',
        r'fetch\(["\']([^"\']+)["\']',
        r'axios\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']',
        r'urllib\.(request|urlopen)\(["\']([^"\']+)["\']',
    ]
    
    # Private/internal network indicators
    PRIVATE_IP_RANGES = [
        ipaddress.IPv4Network('10.0.0.0/8'),
        ipaddress.IPv4Network('172.16.0.0/12'),
        ipaddress.IPv4Network('192.168.0.0/16'),
        ipaddress.IPv4Network('127.0.0.0/8'),  # localhost
    ]
    
    # Common intranet domain patterns
    INTRANET_DOMAINS = [
        r'\.local$',
        r'\.internal$',
        r'\.corp$',
        r'\.lan$',
        r'\.priv$',
        r'localhost',
        r'127\.0\.0\.1',
        r'192\.168\.',
        r'10\.',
        r'172\.(1[6-9]|2[0-9]|3[0-1])\.',
    ]
    
    def __init__(self):
        """Initialize network connection extractor"""
        self.connections: List[Dict[str, Any]] = []
    
    def extract_from_code(
        self,
        code: str,
        file_path: str,
        line_number: int = None
    ) -> List[Dict[str, Any]]:
        """
        Extract network connections from code
        
        Args:
            code: Source code content
            file_path: Path to source file
            line_number: Optional line number
            
        Returns:
            List of extracted connections
        """
        connections = []
        
        # Extract URLs
        urls = self._extract_urls(code, file_path, line_number)
        connections.extend(urls)
        
        # Extract database connections
        db_connections = self._extract_database_connections(code, file_path, line_number)
        connections.extend(db_connections)
        
        # Extract API endpoints
        api_endpoints = self._extract_api_endpoints(code, file_path, line_number)
        connections.extend(api_endpoints)
        
        return connections
    
    def _extract_urls(
        self,
        code: str,
        file_path: str,
        line_number: int = None
    ) -> List[Dict[str, Any]]:
        """Extract URLs from code"""
        urls = []
        
        for pattern in self.URL_PATTERNS:
            matches = re.finditer(pattern, code, re.IGNORECASE)
            for match in matches:
                url_str = match.group(0)
                
                # Clean up URL (remove trailing punctuation)
                url_str = url_str.rstrip('.,;:!?)')
                
                try:
                    parsed = urlparse(url_str)
                    if parsed.scheme and parsed.netloc:
                        connection_type = self._classify_connection(url_str)
                        
                        urls.append({
                            'type': 'URL',
                            'connection_string': url_str,
                            'scheme': parsed.scheme,
                            'host': parsed.netloc,
                            'path': parsed.path,
                            'port': parsed.port,
                            'is_internet': connection_type == 'internet',
                            'is_intranet': connection_type == 'intranet',
                            'connection_classification': connection_type,
                            'file_path': file_path,
                            'line_number': line_number,
                            'context': self._get_context(code, match.start(), match.end())
                        })
                except Exception as e:
                    logger.debug(f"Failed to parse URL {url_str}: {e}")
        
        return urls
    
    def _extract_database_connections(
        self,
        code: str,
        file_path: str,
        line_number: int = None
    ) -> List[Dict[str, Any]]:
        """Extract database connections from code"""
        db_connections = []
        
        for db_type, patterns in self.DB_CONNECTION_PATTERNS.items():
            for pattern in patterns:
                matches = re.finditer(pattern, code, re.IGNORECASE)
                for match in matches:
                    conn_str = match.group(0)
                    
                    # Try to extract connection string from function call
                    if '(' in conn_str:
                        # Extract string argument
                        arg_match = re.search(r'["\']([^"\']+)["\']', conn_str)
                        if arg_match:
                            conn_str = arg_match.group(1)
                    
                    connection_type = self._classify_connection(conn_str)
                    
                    db_connections.append({
                        'type': 'DATABASE',
                        'database_type': db_type,
                        'connection_string': conn_str,
                        'is_internet': connection_type == 'internet',
                        'is_intranet': connection_type == 'intranet',
                        'connection_classification': connection_type,
                        'file_path': file_path,
                        'line_number': line_number,
                        'context': self._get_context(code, match.start(), match.end())
                    })
        
        return db_connections
    
    def _extract_api_endpoints(
        self,
        code: str,
        file_path: str,
        line_number: int = None
    ) -> List[Dict[str, Any]]:
        """Extract API endpoints from code"""
        api_endpoints = []
        
        for pattern in self.API_PATTERNS:
            matches = re.finditer(pattern, code, re.IGNORECASE)
            for match in matches:
                endpoint = match.group(2) if len(match.groups()) >= 2 else match.group(1)
                
                if endpoint:
                    connection_type = self._classify_connection(endpoint)
                    
                    api_endpoints.append({
                        'type': 'API_ENDPOINT',
                        'endpoint': endpoint,
                        'http_method': match.group(1) if len(match.groups()) >= 1 else 'UNKNOWN',
                        'is_internet': connection_type == 'internet',
                        'is_intranet': connection_type == 'intranet',
                        'connection_classification': connection_type,
                        'file_path': file_path,
                        'line_number': line_number,
                        'context': self._get_context(code, match.start(), match.end())
                    })
        
        return api_endpoints
    
    def _classify_connection(self, connection_string: str) -> str:
        """
        Classify connection as internet or intranet
        
        Args:
            connection_string: URL, database connection, or API endpoint
            
        Returns:
            'internet', 'intranet', or 'unknown'
        """
        # Check for private IP addresses
        ip_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', connection_string)
        if ip_match:
            try:
                ip = ipaddress.IPv4Address(ip_match.group(1))
                for private_range in self.PRIVATE_IP_RANGES:
                    if ip in private_range:
                        return 'intranet'
                return 'internet'
            except ValueError:
                pass
        
        # Check for intranet domain patterns
        for pattern in self.INTRANET_DOMAINS:
            if re.search(pattern, connection_string, re.IGNORECASE):
                return 'intranet'
        
        # Check for localhost
        if 'localhost' in connection_string.lower() or '127.0.0.1' in connection_string:
            return 'intranet'
        
        # Check for public domains (has TLD)
        tld_pattern = r'\.[a-z]{2,}(?::\d+)?(/|$)'
        if re.search(tld_pattern, connection_string, re.IGNORECASE):
            # Could be internet, but check if it's a known internal domain
            parsed = urlparse(connection_string if '://' in connection_string else f'http://{connection_string}')
            host = parsed.netloc or parsed.path.split('/')[0]
            
            # If it has a public TLD and no intranet indicators, it's internet
            if host and '.' in host:
                return 'internet'
        
        # Default to unknown if we can't determine
        return 'unknown'
    
    def _get_context(self, code: str, start: int, end: int, context_lines: int = 2) -> str:
        """Get code context around a match"""
        lines = code.split('\n')
        start_line = code[:start].count('\n')
        end_line = code[:end].count('\n')
        
        context_start = max(0, start_line - context_lines)
        context_end = min(len(lines), end_line + context_lines + 1)
        
        context = '\n'.join(lines[context_start:context_end])
        return context
    
    def extract_from_file(self, file_path: Path) -> List[Dict[str, Any]]:
        """
        Extract connections from a file
        
        Args:
            file_path: Path to source file
            
        Returns:
            List of extracted connections
        """
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                code = f.read()
            
            # Get line numbers for each connection
            connections = self.extract_from_code(code, str(file_path))
            
            # Try to get more precise line numbers using AST
            try:
                tree = ast.parse(code, filename=str(file_path))
                connections = self._enhance_with_ast(connections, tree, code)
            except SyntaxError:
                # If AST parsing fails, use regex-based line numbers
                pass
            
            return connections
        
        except Exception as e:
            logger.error(f"Error extracting connections from {file_path}: {e}")
            return []
    
    def _enhance_with_ast(
        self,
        connections: List[Dict[str, Any]],
        tree: ast.AST,
        code: str
    ) -> List[Dict[str, Any]]:
        """Enhance connections with AST information"""
        lines = code.split('\n')
        
        for conn in connections:
            if conn.get('line_number') is None:
                # Try to find line number from context
                context = conn.get('context', '')
                if context:
                    # Find first line of context
                    for i, line in enumerate(lines, 1):
                        if context.split('\n')[0].strip() in line:
                            conn['line_number'] = i
                            break
        
        return connections


class NetworkConnectionGraphStore:
    """Store network connections in Neo4j graph database"""
    
    def __init__(self, neo4j_client):
        """
        Initialize graph store
        
        Args:
            neo4j_client: Neo4j client instance
        """
        self.neo4j_client = neo4j_client
    
    def store_connections(
        self,
        connections: List[Dict[str, Any]],
        codebase_id: str,
        file_node_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Store network connections in Neo4j
        
        Args:
            connections: List of connection dictionaries
            codebase_id: Codebase identifier
            file_node_id: Optional file node ID to link connections
            
        Returns:
            Summary of stored connections
        """
        stored = {
            'urls': 0,
            'databases': 0,
            'api_endpoints': 0,
            'internet_connections': 0,
            'intranet_connections': 0,
            'node_ids': []
        }
        
        for conn in connections:
            try:
                node_id = self._create_connection_node(conn, codebase_id)
                stored['node_ids'].append(node_id)
                
                # Count by type
                if conn['type'] == 'URL':
                    stored['urls'] += 1
                elif conn['type'] == 'DATABASE':
                    stored['databases'] += 1
                elif conn['type'] == 'API_ENDPOINT':
                    stored['api_endpoints'] += 1
                
                # Count by classification
                if conn.get('is_internet'):
                    stored['internet_connections'] += 1
                elif conn.get('is_intranet'):
                    stored['intranet_connections'] += 1
                
                # Link to file node if provided
                if file_node_id:
                    self._link_to_file(node_id, file_node_id, conn)
                
            except Exception as e:
                logger.error(f"Error storing connection: {e}")
        
        return stored
    
    def _create_connection_node(
        self,
        conn: Dict[str, Any],
        codebase_id: str
    ) -> str:
        """Create a connection node in Neo4j"""
        node_id = f"{codebase_id}_{conn['type']}_{hash(conn.get('connection_string', conn.get('endpoint', '')))}"
        
        # Determine node label
        if conn['type'] == 'URL':
            label = 'NetworkURL'
        elif conn['type'] == 'DATABASE':
            label = 'DatabaseConnection'
        elif conn['type'] == 'API_ENDPOINT':
            label = 'APIEndpoint'
        else:
            label = 'NetworkConnection'
        
        # Build properties
        properties = {
            'node_id': node_id,
            'type': conn['type'],
            'connection_classification': conn.get('connection_classification', 'unknown'),
            'is_internet': conn.get('is_internet', False),
            'is_intranet': conn.get('is_intranet', False),
            'file_path': conn.get('file_path', ''),
            'line_number': conn.get('line_number'),
            'codebase_id': codebase_id
        }
        
        # Add type-specific properties
        if conn['type'] == 'URL':
            properties.update({
                'url': conn.get('connection_string', ''),
                'scheme': conn.get('scheme', ''),
                'host': conn.get('host', ''),
                'path': conn.get('path', ''),
                'port': conn.get('port')
            })
        elif conn['type'] == 'DATABASE':
            properties.update({
                'database_type': conn.get('database_type', ''),
                'connection_string': conn.get('connection_string', '')
            })
        elif conn['type'] == 'API_ENDPOINT':
            properties.update({
                'endpoint': conn.get('endpoint', ''),
                'http_method': conn.get('http_method', '')
            })
        
        # Create node using Neo4j client
        query = f"""
        MERGE (n:{label} {{node_id: $node_id}})
        SET n += $properties,
            n.updated_at = datetime()
        RETURN n.node_id as node_id
        """
        
        result = self.neo4j_client.execute_query(
            query,
            {
                'node_id': node_id,
                'properties': properties
            }
        )
        
        return node_id
    
    def _link_to_file(self, connection_node_id: str, file_node_id: str, conn: Dict[str, Any]):
        """Link connection node to file node"""
        query = """
        MATCH (f:ASTNode {node_id: $file_node_id})
        MATCH (c {node_id: $connection_node_id})
        MERGE (f)-[r:CONTAINS_CONNECTION]->(c)
        SET r.line_number = $line_number,
            r.updated_at = datetime()
        RETURN r
        """
        
        self.neo4j_client.execute_query(
            query,
            {
                'file_node_id': file_node_id,
                'connection_node_id': connection_node_id,
                'line_number': conn.get('line_number')
            }
        )
    
    def query_connections(
        self,
        codebase_id: str,
        connection_type: Optional[str] = None,
        classification: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Query connections from graph database
        
        Args:
            codebase_id: Codebase identifier
            connection_type: Optional filter by type (URL, DATABASE, API_ENDPOINT)
            classification: Optional filter by classification (internet, intranet)
            
        Returns:
            List of connections
        """
        query = """
        MATCH (n)
        WHERE n.codebase_id = $codebase_id
        """
        
        conditions = []
        if connection_type:
            conditions.append(f"n.type = '{connection_type}'")
        if classification:
            conditions.append(f"n.connection_classification = '{classification}'")
        
        if conditions:
            query += " AND " + " AND ".join(conditions)
        
        query += " RETURN n"
        
        result = self.neo4j_client.execute_query(query, {'codebase_id': codebase_id})
        return [dict(record['n']) for record in result]
