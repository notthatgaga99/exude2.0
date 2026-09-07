"""
Multi-Language AST Parser - Practical Implementation Example

This example demonstrates how to implement multi-language AST parsing
for large codebases with parallel processing and incremental analysis.
"""

import os
import logging
import json
from pathlib import Path
from typing import Dict, List, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict
import time

logger = logging.getLogger(__name__)


class LanguageDetector:
    """Detect programming language from file extension and content."""
    
    LANGUAGE_EXTENSIONS = {
        'python': ['.py'],
        'javascript': ['.js', '.jsx'],
        'typescript': ['.ts', '.tsx'],
        'java': ['.java'],
        'go': ['.go'],
        'rust': ['.rs'],
        'php': ['.php'],
        'c': ['.c', '.h'],
        'cpp': ['.cpp', '.cc', '.cxx', '.hpp'],
    }
    
    @classmethod
    def detect_language(cls, file_path: str) -> Optional[str]:
        """Detect language from file extension."""
        ext = Path(file_path).suffix.lower()
        
        for lang, extensions in cls.LANGUAGE_EXTENSIONS.items():
            if ext in extensions:
                return lang
        
        return None
    
    @classmethod
    def is_supported(cls, file_path: str) -> bool:
        """Check if file is supported."""
        return cls.detect_language(file_path) is not None


class PythonASTParser:
    """Python AST parser using built-in ast module."""
    
    def parse(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Parse Python file into AST representation."""
        try:
            import ast
            
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            tree = ast.parse(source_code, filename=file_path)
            
            # Extract structure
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
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    if isinstance(node, ast.Import):
                        imports.extend([alias.name for alias in node.names])
                    else:
                        imports.append(node.module or '')
            
            return {
                'file_path': file_path,
                'language': 'python',
                'functions': functions,
                'classes': classes,
                'imports': list(set(imports)),
                'line_count': len(source_code.splitlines())
            }
        
        except Exception as e:
            logger.error(f"Error parsing {file_path}: {e}")
            return None


class JavaScriptASTParser:
    """JavaScript AST parser using esprima (if available)."""
    
    def __init__(self):
        self.esprima_available = False
        try:
            import esprima
            self.esprima = esprima
            self.esprima_available = True
        except ImportError:
            logger.warning("esprima not available. Install with: pip install esprima")
    
    def parse(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Parse JavaScript file into AST representation."""
        if not self.esprima_available:
            return self._fallback_parse(file_path)
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            tree = self.esprima.parseScript(source_code, {'loc': True})
            
            # Extract structure
            functions = []
            classes = []
            imports = []
            
            def extract_node(node):
                if node.type == 'FunctionDeclaration':
                    functions.append({
                        'name': node.id.name if node.id else 'anonymous',
                        'line': node.loc.start.line,
                        'params': [p.name for p in node.params]
                    })
                elif node.type == 'ClassDeclaration':
                    classes.append({
                        'name': node.id.name if node.id else 'anonymous',
                        'line': node.loc.start.line
                    })
                elif node.type == 'ImportDeclaration':
                    imports.append(node.source.value)
            
            def traverse(node):
                extract_node(node)
                for key, value in node.items():
                    if isinstance(value, dict):
                        traverse(value)
                    elif isinstance(value, list):
                        for item in value:
                            if isinstance(item, dict):
                                traverse(item)
            
            traverse(tree)
            
            return {
                'file_path': file_path,
                'language': 'javascript',
                'functions': functions,
                'classes': classes,
                'imports': imports,
                'line_count': len(source_code.splitlines())
            }
        
        except Exception as e:
            logger.error(f"Error parsing {file_path}: {e}")
            return self._fallback_parse(file_path)
    
    def _fallback_parse(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Fallback parsing using regex (basic)."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            # Basic regex-based extraction
            import re
            
            functions = []
            for match in re.finditer(r'function\s+(\w+)\s*\(', source_code):
                functions.append({
                    'name': match.group(1),
                    'line': source_code[:match.start()].count('\n') + 1
                })
            
            classes = []
            for match in re.finditer(r'class\s+(\w+)', source_code):
                classes.append({
                    'name': match.group(1),
                    'line': source_code[:match.start()].count('\n') + 1
                })
            
            imports = []
            for match in re.finditer(r"import\s+.*?from\s+['\"](.*?)['\"]", source_code):
                imports.append(match.group(1))
            
            return {
                'file_path': file_path,
                'language': 'javascript',
                'functions': functions,
                'classes': classes,
                'imports': imports,
                'line_count': len(source_code.splitlines()),
                'note': 'Fallback parsing (install esprima for better results)'
            }
        
        except Exception as e:
            logger.error(f"Fallback parse error for {file_path}: {e}")
            return None


class MultiLanguageASTParser:
    """Multi-language AST parser with unified representation."""
    
    def __init__(self):
        self.parsers = {
            'python': PythonASTParser(),
            'javascript': JavaScriptASTParser(),
            'typescript': None,  # Would need typescript-parser
            'java': None,  # Would need javalang
            'go': None,  # Would need go/parser
            'rust': None,  # Would need syn
        }
        self.language_detector = LanguageDetector()
    
    def parse_file(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Parse a single file based on language detection."""
        language = self.language_detector.detect_language(file_path)
        
        if not language:
            logger.debug(f"Unsupported language: {file_path}")
            return None
        
        parser = self.parsers.get(language)
        if not parser:
            logger.warning(f"No parser available for {language}: {file_path}")
            return None
        
        return parser.parse(file_path)
    
    def parse_directory_parallel(
        self,
        directory: str,
        max_workers: int = 8,
        batch_size: int = 100
    ) -> Dict[str, Any]:
        """Parse directory in parallel batches."""
        logger.info(f"Discovering files in {directory}...")
        files = self._discover_files(directory)
        logger.info(f"Found {len(files)} files")
        
        # Group by language for optimal processing
        files_by_lang = self._group_by_language(files)
        logger.info(f"Files by language: {dict((k, len(v)) for k, v in files_by_lang.items())}")
        
        results = defaultdict(list)
        total_parsed = 0
        total_errors = 0
        
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            for language, file_list in files_by_lang.items():
                logger.info(f"Processing {len(file_list)} {language} files...")
                
                # Process in batches
                for batch_idx, batch in enumerate(self._chunk_list(file_list, batch_size)):
                    logger.info(f"Processing batch {batch_idx + 1} ({len(batch)} files)...")
                    
                    futures = {
                        executor.submit(self.parse_file, f): f
                        for f in batch
                    }
                    
                    batch_results = []
                    for future in as_completed(futures):
                        file_path = futures[future]
                        try:
                            result = future.result()
                            if result:
                                batch_results.append(result)
                                total_parsed += 1
                            else:
                                total_errors += 1
                        except Exception as e:
                            logger.error(f"Error processing {file_path}: {e}")
                            total_errors += 1
                    
                    results[language].extend(batch_results)
        
        elapsed_time = time.time() - start_time
        
        return {
            'status': 'success',
            'total_files': len(files),
            'parsed_files': total_parsed,
            'error_files': total_errors,
            'languages': dict((k, len(v)) for k, v in results.items()),
            'results': dict(results),
            'processing_time': elapsed_time,
            'files_per_second': len(files) / elapsed_time if elapsed_time > 0 else 0
        }
    
    def _discover_files(self, directory: str) -> List[str]:
        """Discover all supported files in directory."""
        files = []
        directory_path = Path(directory)
        
        if not directory_path.exists():
            logger.error(f"Directory does not exist: {directory}")
            return files
        
        for file_path in directory_path.rglob('*'):
            if file_path.is_file() and self.language_detector.is_supported(str(file_path)):
                files.append(str(file_path))
        
        return files
    
    def _group_by_language(self, files: List[str]) -> Dict[str, List[str]]:
        """Group files by detected language."""
        grouped = defaultdict(list)
        
        for file_path in files:
            language = self.language_detector.detect_language(file_path)
            if language:
                grouped[language].append(file_path)
        
        return dict(grouped)
    
    @staticmethod
    def _chunk_list(lst: List, chunk_size: int) -> List[List]:
        """Split list into chunks."""
        for i in range(0, len(lst), chunk_size):
            yield lst[i:i + chunk_size]


class IncrementalAnalyzer:
    """Incremental codebase analyzer using git (if available)."""
    
    def __init__(self, codebase_path: str):
        self.codebase_path = codebase_path
        self.git_available = False
        
        try:
            import git
            self.git_repo = git.Repo(codebase_path)
            self.git_available = True
        except ImportError:
            logger.warning("GitPython not available. Install with: pip install GitPython")
        except Exception:
            logger.warning(f"Not a git repository: {codebase_path}")
    
    def get_changed_files(self) -> Dict[str, List[str]]:
        """Get changed files since last analysis."""
        if not self.git_available:
            return {'changed': [], 'new': [], 'deleted': []}
        
        try:
            # Get changed files
            changed = [
                item.a_path for item in self.git_repo.index.diff(None)
                if LanguageDetector.is_supported(item.a_path)
            ]
            
            # Get new files
            new = [
                item for item in self.git_repo.untracked_files
                if LanguageDetector.is_supported(item)
            ]
            
            # Get deleted files (would need more complex logic)
            deleted = []
            
            return {
                'changed': changed,
                'new': new,
                'deleted': deleted
            }
        
        except Exception as e:
            logger.error(f"Error getting changed files: {e}")
            return {'changed': [], 'new': [], 'deleted': []}


def main():
    """Example usage."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Multi-language AST parser')
    parser.add_argument('path', help='Path to codebase directory')
    parser.add_argument('--workers', type=int, default=8, help='Number of worker threads')
    parser.add_argument('--batch-size', type=int, default=100, help='Batch size for processing')
    parser.add_argument('--incremental', action='store_true', help='Only analyze changed files')
    parser.add_argument('--output', help='Output JSON file path')
    
    args = parser.parse_args()
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    parser_instance = MultiLanguageASTParser()
    
    if args.incremental:
        logger.info("Running incremental analysis...")
        incremental = IncrementalAnalyzer(args.path)
        changed_files = incremental.get_changed_files()
        
        total_changed = len(changed_files['changed']) + len(changed_files['new'])
        logger.info(f"Found {total_changed} changed/new files")
        
        if total_changed == 0:
            logger.info("No changes detected. Exiting.")
            return
        
        # Analyze only changed files
        all_files = changed_files['changed'] + changed_files['new']
        results = {}
        
        for file_path in all_files:
            result = parser_instance.parse_file(file_path)
            if result:
                lang = result['language']
                if lang not in results:
                    results[lang] = []
                results[lang].append(result)
        
        output = {
            'status': 'success',
            'mode': 'incremental',
            'changed_files': len(changed_files['changed']),
            'new_files': len(changed_files['new']),
            'results': results
        }
    else:
        logger.info("Running full analysis...")
        output = parser_instance.parse_directory_parallel(
            args.path,
            max_workers=args.workers,
            batch_size=args.batch_size
        )
    
    # Print summary
    print("\n" + "="*60)
    print("Analysis Summary")
    print("="*60)
    print(f"Total files: {output.get('total_files', 'N/A')}")
    print(f"Parsed files: {output.get('parsed_files', 'N/A')}")
    print(f"Error files: {output.get('error_files', 'N/A')}")
    
    if 'languages' in output:
        print("\nFiles by language:")
        for lang, count in output['languages'].items():
            print(f"  {lang}: {count}")
    
    if 'processing_time' in output:
        print(f"\nProcessing time: {output['processing_time']:.2f} seconds")
        print(f"Files per second: {output['files_per_second']:.2f}")
    
    print("="*60 + "\n")
    
    # Save output
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(output, f, indent=2)
        logger.info(f"Results saved to {args.output}")
    else:
        print("\nDetailed results (first 100 files):")
        for lang, files in output.get('results', {}).items():
            print(f"\n{lang.upper()} ({len(files)} files):")
            for file_info in files[:10]:  # Show first 10
                print(f"  {file_info['file_path']}")
                print(f"    Functions: {len(file_info.get('functions', []))}")
                print(f"    Classes: {len(file_info.get('classes', []))}")
                print(f"    Lines: {file_info.get('line_count', 0)}")


if __name__ == "__main__":
    main()
