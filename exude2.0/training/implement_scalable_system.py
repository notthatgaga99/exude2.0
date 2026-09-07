"""
Scalable Production System Implementation
- Incremental indexing
- File system watcher
- Smart chunking
- IDE integration ready
"""

import hashlib
import sqlite3
import time
from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from queue import Queue
from multiprocessing import Process, Queue as MPQueue
import ast
import json

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    print("Warning: watchdog not installed. File watching disabled.")


@dataclass
class FileIndex:
    """File index metadata"""
    file_path: str
    file_hash: str
    last_modified: float
    ast_data: Dict[str, Any]
    chunk_count: int
    indexed_at: float


class IndexDatabase:
    """SQLite database for file indexing metadata"""
    
    def __init__(self, db_path: Path = Path(".exude_index.db")):
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self._init_db()
    
    def _init_db(self):
        """Initialize database schema"""
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS file_index (
                file_path TEXT PRIMARY KEY,
                file_hash TEXT,
                last_modified REAL,
                ast_data TEXT,
                chunk_count INTEGER,
                indexed_at REAL
            )
        """)
        self.conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_file_hash ON file_index(file_hash)
        """)
        self.conn.commit()
    
    def get_file_hash(self, file_path: Path) -> Optional[str]:
        """Get stored file hash"""
        cursor = self.conn.execute(
            "SELECT file_hash FROM file_index WHERE file_path = ?",
            (str(file_path),)
        )
        result = cursor.fetchone()
        return result[0] if result else None
    
    def store_file_index(self, file_path: Path, file_hash: str, 
                        ast_data: Dict, chunk_count: int):
        """Store file index"""
        self.conn.execute("""
            INSERT OR REPLACE INTO file_index 
            (file_path, file_hash, last_modified, ast_data, chunk_count, indexed_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            str(file_path),
            file_hash,
            time.time(),
            json.dumps(ast_data),
            chunk_count,
            time.time()
        ))
        self.conn.commit()
    
    def get_all_indexed_files(self) -> List[str]:
        """Get all indexed file paths"""
        cursor = self.conn.execute("SELECT file_path FROM file_index")
        return [row[0] for row in cursor.fetchall()]


class SmartChunker:
    """Intelligently chunk large files by logical units"""
    
    def chunk_file(self, file_path: Path, max_chunk_size: int = 5000) -> List[Dict]:
        """Chunk file by functions and classes"""
        try:
            source_code = file_path.read_text(encoding='utf-8')
            tree = ast.parse(source_code, filename=str(file_path))
        except Exception as e:
            print(f"Error parsing {file_path}: {e}")
            return []
        
        chunks = []
        current_chunk = {
            'file_path': str(file_path),
            'content': '',
            'functions': [],
            'classes': [],
            'line_range': (1, 1),
            'imports': []
        }
        
        # Extract imports
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    current_chunk['imports'].append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ''
                for alias in node.names:
                    current_chunk['imports'].append(f"{module}.{alias.name}")
        
        # Group by logical units
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                try:
                    # Get source code for this node
                    node_lines = source_code.split('\n')
                    node_code = '\n'.join(node_lines[node.lineno-1:node.end_lineno])
                    
                    # Estimate size
                    node_size = len(node_code)
                    
                    # If adding exceeds chunk size, start new chunk
                    if len(current_chunk['content']) + node_size > max_chunk_size:
                        if current_chunk['content']:
                            chunks.append(current_chunk)
                        
                        current_chunk = {
                            'file_path': str(file_path),
                            'content': node_code,
                            'functions': [node.name] if isinstance(node, ast.FunctionDef) else [],
                            'classes': [node.name] if isinstance(node, ast.ClassDef) else [],
                            'line_range': (node.lineno, node.end_lineno),
                            'imports': current_chunk['imports'].copy()
                        }
                    else:
                        # Add to current chunk
                        if current_chunk['content']:
                            current_chunk['content'] += '\n\n' + node_code
                        else:
                            current_chunk['content'] = node_code
                        
                        if isinstance(node, ast.FunctionDef):
                            current_chunk['functions'].append(node.name)
                        elif isinstance(node, ast.ClassDef):
                            current_chunk['classes'].append(node.name)
                        
                        # Update line range
                        current_chunk['line_range'] = (
                            min(current_chunk['line_range'][0], node.lineno),
                            max(current_chunk['line_range'][1], node.end_lineno)
                        )
                except Exception as e:
                    continue
        
        # Add final chunk
        if current_chunk['content']:
            chunks.append(current_chunk)
        
        return chunks


class IncrementalIndexer:
    """Incremental codebase indexer - only processes changed files"""
    
    def __init__(self, codebase_path: Path):
        self.codebase_path = codebase_path
        self.index_db = IndexDatabase(codebase_path / ".exude_index.db")
        self.chunker = SmartChunker()
        self.stats = {
            'total_files': 0,
            'changed_files': 0,
            'processed_files': 0,
            'errors': 0
        }
    
    def _get_file_hash(self, file_path: Path) -> str:
        """Calculate file hash"""
        try:
            content = file_path.read_bytes()
            return hashlib.md5(content).hexdigest()
        except Exception:
            return ""
    
    def _get_codebase_files(self) -> List[Path]:
        """Get all Python files in codebase"""
        files = []
        for pattern in ["*.py", "*.pyi"]:
            files.extend(self.codebase_path.rglob(pattern))
        return files
    
    def _get_changed_files(self, files: List[Path], force_full: bool = False) -> List[Path]:
        """Identify files that changed since last index"""
        if force_full:
            return files
        
        changed = []
        for file_path in files:
            try:
                current_hash = self._get_file_hash(file_path)
                stored_hash = self.index_db.get_file_hash(file_path)
                
                if current_hash != stored_hash:
                    changed.append(file_path)
            except Exception:
                # If error, treat as changed
                changed.append(file_path)
        
        return changed
    
    def _parse_ast(self, file_path: Path) -> Dict[str, Any]:
        """Parse file AST"""
        try:
            source_code = file_path.read_text(encoding='utf-8')
            tree = ast.parse(source_code, filename=str(file_path))
            
            # Extract basic structure
            functions = []
            classes = []
            imports = []
            
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    functions.append({
                        'name': node.name,
                        'line': node.lineno,
                        'args': [arg.arg for arg in node.args.args]
                    })
                elif isinstance(node, ast.ClassDef):
                    classes.append({
                        'name': node.name,
                        'line': node.lineno
                    })
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ''
                    for alias in node.names:
                        imports.append(f"{module}.{alias.name}")
            
            return {
                'functions': functions,
                'classes': classes,
                'imports': imports,
                'line_count': len(source_code.split('\n'))
            }
        except Exception as e:
            print(f"Error parsing AST for {file_path}: {e}")
            return {}
    
    def _index_file(self, file_path: Path):
        """Index a single file"""
        try:
            # Parse AST
            ast_data = self._parse_ast(file_path)
            
            # Chunk file
            chunks = self.chunker.chunk_file(file_path)
            
            # Get file hash
            file_hash = self._get_file_hash(file_path)
            
            # Store in index DB
            self.index_db.store_file_index(
                file_path,
                file_hash,
                ast_data,
                len(chunks)
            )
            
            # TODO: Index chunks in vector DB
            # self._index_chunks_in_vector_db(file_path, chunks)
            
            self.stats['processed_files'] += 1
            return {'success': True, 'file': str(file_path), 'chunks': len(chunks)}
        except Exception as e:
            self.stats['errors'] += 1
            return {'success': False, 'file': str(file_path), 'error': str(e)}
    
    def index_codebase(self, force_full: bool = False, progress_callback=None):
        """Index codebase incrementally"""
        print(f"📁 Indexing codebase: {self.codebase_path}")
        
        # Get all files
        files = self._get_codebase_files()
        self.stats['total_files'] = len(files)
        
        print(f"   Found {len(files)} Python files")
        
        # Get changed files
        changed_files = self._get_changed_files(files, force_full)
        self.stats['changed_files'] = len(changed_files)
        
        if force_full:
            print(f"   Full index: Processing all {len(changed_files)} files")
        else:
            print(f"   Incremental: Processing {len(changed_files)} changed files")
        
        # Process files
        start_time = time.time()
        for i, file_path in enumerate(changed_files, 1):
            result = self._index_file(file_path)
            
            if progress_callback:
                progress_callback(i, len(changed_files), result)
            else:
                if result['success']:
                    print(f"   [{i}/{len(changed_files)}] ✅ {file_path.name} ({result.get('chunks', 0)} chunks)")
                else:
                    print(f"   [{i}/{len(changed_files)}] ❌ {file_path.name}: {result.get('error', 'Unknown')}")
        
        elapsed = time.time() - start_time
        
        print(f"\n✅ Indexing complete!")
        print(f"   Total files: {self.stats['total_files']}")
        print(f"   Processed: {self.stats['processed_files']}")
        print(f"   Errors: {self.stats['errors']}")
        print(f"   Time: {elapsed:.1f}s")
        
        return self.stats


if WATCHDOG_AVAILABLE:
    class CodebaseWatcher(FileSystemEventHandler):
        """Watch codebase for changes and update index incrementally"""
        
        def __init__(self, codebase_path: Path, indexer: IncrementalIndexer):
            self.codebase_path = codebase_path
            self.indexer = indexer
            self.observer = Observer()
            self.debounce_timers = {}
            self.lock = False
        
        def _is_code_file(self, file_path: Path) -> bool:
            """Check if file is a code file"""
            return file_path.suffix in ['.py', '.pyi']
        
        def on_modified(self, event):
            """Handle file modification"""
            if event.is_directory or self.lock:
                return
            
            file_path = Path(event.src_path)
            
            if not self._is_code_file(file_path):
                return
            
            # Debounce (wait 2 seconds for rapid changes)
            import threading
            
            if file_path in self.debounce_timers:
                self.debounce_timers[file_path].cancel()
            
            timer = threading.Timer(2.0, self._index_file, args=(file_path,))
            self.debounce_timers[file_path] = timer
            timer.start()
        
        def _index_file(self, file_path: Path):
            """Index a single changed file"""
            try:
                self.lock = True
                result = self.indexer._index_file(file_path)
                if result['success']:
                    print(f"🔄 Auto-indexed: {file_path.name}")
                else:
                    print(f"❌ Error indexing {file_path.name}: {result.get('error', 'Unknown')}")
            finally:
                self.lock = False
        
        def start_watching(self):
            """Start watching codebase"""
            self.observer.schedule(self, str(self.codebase_path), recursive=True)
            self.observer.start()
            print(f"👀 Watching codebase: {self.codebase_path}")
        
        def stop_watching(self):
            """Stop watching"""
            self.observer.stop()
            self.observer.join()


if __name__ == "__main__":
    import sys
    
    # Example usage
    if len(sys.argv) > 1:
        codebase_path = Path(sys.argv[1])
    else:
        codebase_path = Path.cwd()
    
    print("=" * 80)
    print("SCALABLE INDEXING SYSTEM")
    print("=" * 80)
    print()
    
    # Create indexer
    indexer = IncrementalIndexer(codebase_path)
    
    # Index codebase
    stats = indexer.index_codebase(force_full=True)
    
    # Start watching (if watchdog available)
    if WATCHDOG_AVAILABLE:
        watcher = CodebaseWatcher(codebase_path, indexer)
        watcher.start_watching()
        
        print("\n👀 File watcher active. Press Ctrl+C to stop.")
        try:
            import time
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            watcher.stop_watching()
            print("\n✅ Stopped watching")
    else:
        print("\n⚠️  File watching not available (install watchdog)")


