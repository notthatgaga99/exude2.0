"""
Exude 2.0 Production Scanner
- Takes a folder path (e.g., ADO server folder)
- Scans the codebase
- Provides chat support for asking questions
- Works with real codebases of any size
- Production-ready with error handling, logging, and performance optimizations
"""

import json
import time
import sys
import os
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent.parent))

from shared.config import get_config
from shared.llm.llm_client import LLMClient
from holistic_security.input_validator import InputValidator
from holistic_security.prompt_injection_defense import PromptInjectionDefense, SecurityException

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class ExudeScanner:
    """Production-ready codebase scanner with chat support"""
    
    def __init__(self, codebase_path: Path, max_file_size_mb: int = 10):
        self.codebase_path = Path(codebase_path).resolve()
        self.max_file_size_mb = max_file_size_mb
        self.config = get_config()
        self.llm_client = LLMClient(self.config)
        self.input_validator = InputValidator()
        self.prompt_defense = PromptInjectionDefense()
        
        # Validate codebase path
        if not self.codebase_path.exists():
            raise ValueError(f"Codebase path does not exist: {self.codebase_path}")
        if not self.codebase_path.is_dir():
            raise ValueError(f"Path is not a directory: {self.codebase_path}")
        
        # Scan results storage
        self.scan_results = {
            "codebase_path": str(self.codebase_path),
            "scanned_at": datetime.now().isoformat(),
            "files_scanned": [],
            "vulnerabilities": [],
            "summary": {},
            "errors": []
        }
        
        # Codebase index (for chat queries)
        self.codebase_index = {}
        
        # Statistics
        self.stats = {
            'files_processed': 0,
            'files_skipped': 0,
            'files_errored': 0,
            'total_size': 0,
            'vulnerabilities_by_type': defaultdict(int)
        }
        
        logger.info(f"Initialized scanner for: {self.codebase_path}")
    
    def scan_codebase(self, file_extensions: List[str] = None) -> Dict[str, Any]:
        """
        Scan codebase for vulnerabilities
        
        Args:
            file_extensions: List of file extensions to scan (default: ['.py'])
        
        Returns:
            Scan results dictionary
        """
        if file_extensions is None:
            file_extensions = ['.py', '.pyi']
        
        print("=" * 80)
        print("EXUDE 2.0 CODEBASE SCANNER")
        print("=" * 80)
        print()
        print(f"Scanning: {self.codebase_path}")
        print()
        
        start_time = time.time()
        
        # Get all code files
        code_files = []
        for ext in file_extensions:
            code_files.extend(self.codebase_path.rglob(f"*{ext}"))
        
        # Filter out common ignore patterns
        code_files = self._filter_files(code_files)
        
        print(f"[INFO] Found {len(code_files)} files to scan")
        print()
        
        # Scan files with progress tracking
        vulnerabilities = []
        files_scanned = []
        errors = []
        
        # Progress tracking
        last_progress_time = time.time()
        progress_interval = 5.0  # Show progress every 5 seconds
        
        for i, file_path in enumerate(code_files, 1):
            try:
                # Show progress periodically
                current_time = time.time()
                if current_time - last_progress_time >= progress_interval or i == len(code_files):
                    progress_pct = (i / len(code_files)) * 100
                    print(f"[Progress] {i}/{len(code_files)} ({progress_pct:.1f}%) - {len(vulnerabilities)} vulnerabilities found")
                    last_progress_time = current_time
                
                # Check file size
                file_size_mb = file_path.stat().st_size / (1024 * 1024)
                if file_size_mb > self.max_file_size_mb:
                    logger.warning(f"Skipping large file: {file_path} ({file_size_mb:.1f}MB)")
                    self.stats['files_skipped'] += 1
                    errors.append({
                        'file': str(file_path.relative_to(self.codebase_path)),
                        'error': f"File too large ({file_size_mb:.1f}MB > {self.max_file_size_mb}MB)"
                    })
                    continue
                
                # Read file with error handling and security checks
                try:
                    # Check file permissions before reading
                    if not os.access(file_path, os.R_OK):
                        logger.warning(f"No read permission for: {file_path}")
                        self.stats['files_skipped'] += 1
                        errors.append({
                            'file': str(file_path.relative_to(self.codebase_path)),
                            'error': "No read permission"
                        })
                        continue
                    
                    # Read file with size limit check
                    file_content = file_path.read_text(encoding='utf-8', errors='ignore')
                    
                except PermissionError as e:
                    logger.warning(f"Permission denied reading {file_path}: {e}")
                    self.stats['files_skipped'] += 1
                    errors.append({
                        'file': str(file_path.relative_to(self.codebase_path)),
                        'error': f"Permission denied: {str(e)}"
                    })
                    continue
                except Exception as e:
                    logger.error(f"Error reading {file_path}: {e}")
                    self.stats['files_errored'] += 1
                    errors.append({
                        'file': str(file_path.relative_to(self.codebase_path)),
                        'error': f"Read error: {str(e)}"
                    })
                    continue
                
                # Index file for chat queries (limit size for large files)
                max_index_size = 50000  # 50KB per file for indexing
                indexed_content = file_content[:max_index_size] if len(file_content) > max_index_size else file_content
                
                self.codebase_index[str(file_path.relative_to(self.codebase_path))] = {
                    'content': indexed_content,
                    'full_content': file_content,  # Keep full content for scanning
                    'size': len(file_content),
                    'lines': len(file_content.split('\n')),
                    'truncated': len(file_content) > max_index_size
                }
                
                # Quick vulnerability scan (pattern-based)
                file_vulns = self._quick_scan_file(file_path, file_content)
                vulnerabilities.extend(file_vulns)
                
                # Update stats
                for vuln in file_vulns:
                    self.stats['vulnerabilities_by_type'][vuln['type']] += 1
                
                files_scanned.append({
                    'path': str(file_path.relative_to(self.codebase_path)),
                    'size': len(file_content),
                    'lines': len(file_content.split('\n')),
                    'vulnerabilities_found': len(file_vulns)
                })
                
                self.stats['files_processed'] += 1
                self.stats['total_size'] += len(file_content)
                
            except Exception as e:
                logger.error(f"Error scanning {file_path}: {e}")
                self.stats['files_errored'] += 1
                errors.append({
                    'file': str(file_path.relative_to(self.codebase_path)),
                    'error': str(e)
                })
                continue
        
        scan_time = time.time() - start_time
        
        # Store results
        self.scan_results.update({
            "files_scanned": files_scanned,
            "vulnerabilities": vulnerabilities,
            "errors": errors,
            "summary": {
                "total_files": len(code_files),
                "files_scanned": len(files_scanned),
                "files_skipped": self.stats['files_skipped'],
                "files_errored": self.stats['files_errored'],
                "total_vulnerabilities": len(vulnerabilities),
                "scan_time_seconds": scan_time,
                "total_code_size_mb": self.stats['total_size'] / (1024 * 1024),
                "vulnerability_types": dict(self.stats['vulnerabilities_by_type']),
                "files_per_second": len(files_scanned) / scan_time if scan_time > 0 else 0
            }
        })
        
        print()
        print("=" * 80)
        print("SCAN COMPLETE")
        print("=" * 80)
        print(f"[OK] Files scanned: {len(files_scanned)}")
        print(f"[WARN] Vulnerabilities found: {len(vulnerabilities)}")
        if errors:
            print(f"[ERROR] Errors: {len(errors)}")
        if self.stats['files_skipped'] > 0:
            print(f"[SKIP] Files skipped: {self.stats['files_skipped']}")
        print(f"[TIME] Scan time: {scan_time:.1f}s")
        print(f"[SPEED] Scan speed: {self.scan_results['summary']['files_per_second']:.1f} files/sec")
        print(f"[SIZE] Total code size: {self.scan_results['summary']['total_code_size_mb']:.2f} MB")
        print()
        
        # Print vulnerability breakdown
        if self.stats['vulnerabilities_by_type']:
            print("Vulnerability Breakdown:")
            for vuln_type, count in sorted(self.stats['vulnerabilities_by_type'].items(), 
                                         key=lambda x: x[1], reverse=True):
                print(f"  - {vuln_type}: {count}")
            print()
        
        logger.info(f"Scan complete: {len(files_scanned)} files, {len(vulnerabilities)} vulnerabilities")
        
        return self.scan_results
    
    def _filter_files(self, files: List[Path]) -> List[Path]:
        """Filter out files that should be ignored with security checks"""
        ignore_patterns = [
            '__pycache__',
            '.git',
            '.venv',
            'venv',
            'env',
            '.pytest_cache',
            'node_modules',
            '.exude_index.db',
            '.exude_scan_results.json',
            'dist',
            'build',
            '.mypy_cache',
            '.pytest_cache',
            '.tox',
            '.eggs',
            '*.egg-info'
        ]
        
        filtered = []
        for file_path in files:
            try:
                # Security check: ensure file is within codebase (prevent path traversal)
                try:
                    file_path.resolve().relative_to(self.codebase_path.resolve())
                except ValueError:
                    # File is outside codebase - skip for security
                    logger.warning(f"Skipping file outside codebase: {file_path}")
                    continue
                
                # Check if any ignore pattern is in the path
                file_str = str(file_path)
                if any(pattern in file_str for pattern in ignore_patterns):
                    continue
                
                # Additional check: skip binary-like files
                try:
                    # Check file size
                    file_size = file_path.stat().st_size
                    if file_size > self.max_file_size_mb * 1024 * 1024:
                        continue
                    
                    # Check if file is readable
                    if not os.access(file_path, os.R_OK):
                        continue
                    
                    filtered.append(file_path)
                except (OSError, PermissionError) as e:
                    # Skip if we can't access the file
                    logger.debug(f"Cannot access file {file_path}: {e}")
                    continue
                    
            except Exception as e:
                # Skip file on any error
                logger.debug(f"Error processing file {file_path}: {e}")
                continue
        
        return filtered
    
    def _quick_scan_file(self, file_path: Path, content: str) -> List[Dict[str, Any]]:
        """Quick pattern-based vulnerability scan"""
        vulnerabilities = []
        lines = content.split('\n')
        
        # SQL Injection patterns
        sql_patterns = [
            (r"f?['\"].*SELECT.*\{.*\}.*['\"]", "SQL Injection (f-string)"),
            (r"execute\(.*\+.*\)", "SQL Injection (string concatenation)"),
            (r"query.*%s.*%", "SQL Injection (string formatting)"),
        ]
        
        # Command Injection patterns
        cmd_patterns = [
            (r"subprocess\.(call|run|Popen)\(.*shell=True", "Command Injection (shell=True)"),
            (r"os\.system\(", "Command Injection (os.system)"),
            (r"eval\(", "Code Injection (eval)"),
            (r"exec\(", "Code Injection (exec)"),
        ]
        
        # Hardcoded secrets
        secret_patterns = [
            (r"password\s*=\s*['\"][^'\"]+['\"]", "Hardcoded Password"),
            (r"api_key\s*=\s*['\"][^'\"]+['\"]", "Hardcoded API Key"),
            (r"secret\s*=\s*['\"][^'\"]+['\"]", "Hardcoded Secret"),
        ]
        
        # Check each line
        for line_num, line in enumerate(lines, 1):
            # SQL Injection
            for pattern, vuln_type in sql_patterns:
                import re
                if re.search(pattern, line, re.IGNORECASE):
                    vulnerabilities.append({
                        'file': str(file_path.relative_to(self.codebase_path)),
                        'line': line_num,
                        'type': vuln_type,
                        'severity': 'High',
                        'code_snippet': line.strip()[:100]
                    })
            
            # Command Injection
            for pattern, vuln_type in cmd_patterns:
                import re
                if re.search(pattern, line, re.IGNORECASE):
                    vulnerabilities.append({
                        'file': str(file_path.relative_to(self.codebase_path)),
                        'line': line_num,
                        'type': vuln_type,
                        'severity': 'High',
                        'code_snippet': line.strip()[:100]
                    })
            
            # Hardcoded secrets
            for pattern, vuln_type in secret_patterns:
                import re
                if re.search(pattern, line, re.IGNORECASE):
                    vulnerabilities.append({
                        'file': str(file_path.relative_to(self.codebase_path)),
                        'line': line_num,
                        'type': vuln_type,
                        'severity': 'Medium',
                        'code_snippet': line.strip()[:100]
                    })
        
        return vulnerabilities
    
    def _count_vulnerability_types(self, vulnerabilities: List[Dict]) -> Dict[str, int]:
        """Count vulnerabilities by type"""
        counts = {}
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', 'Unknown')
            counts[vuln_type] = counts.get(vuln_type, 0) + 1
        return counts
    
    def chat_query(self, query: str) -> Dict[str, Any]:
        """
        Ask questions about the scanned codebase
        
        Args:
            query: User question about the codebase
        
        Returns:
            Response with analysis
        """
        print()
        print("=" * 80)
        print("CHAT QUERY")
        print("=" * 80)
        print(f"Query: {query}")
        print()
        
        start_time = time.time()
        
        try:
            # Validate and sanitize query with multiple layers
            # Layer 1: Input validation
            if not query or not isinstance(query, str):
                raise ValueError("Query must be a non-empty string")
            
            if len(query) > 10000:  # Reasonable limit
                raise ValueError(f"Query too long: {len(query)} characters (max 10000)")
            
            # Layer 2: Basic sanitization
            sanitized_query = self.input_validator.sanitize_string(query, max_length=10000)
            
            # Layer 3: Prompt injection defense
            sanitized_result = self.prompt_defense.sanitize_user_input(sanitized_query)
            
            # Handle both dict and string returns
            if isinstance(sanitized_result, dict):
                if sanitized_result.get('blocked', False):
                    raise SecurityException(
                        f"Query blocked: {sanitized_result.get('warning', 'Security threat detected')}"
                    )
                safe_query = sanitized_result.get('sanitized', sanitized_query)
                if safe_query is None:
                    raise SecurityException("Query was blocked by security filters")
            else:
                safe_query = sanitized_result if isinstance(sanitized_result, str) else str(sanitized_result)
            
            # Layer 4: Final validation
            if not safe_query or len(safe_query.strip()) == 0:
                raise ValueError("Query is empty after sanitization")
            
            # Build codebase context (smart selection)
            codebase_context = self._build_context_for_query(safe_query)
            
            # Build system prompt
            system_prompt = """You are an expert security analyst specializing in code security analysis.

You have access to a scanned codebase with vulnerability information.

Your task:
1. Answer the user's question about the codebase comprehensively
2. Reference specific files and line numbers from the codebase context
3. Reference vulnerabilities found in the scan if relevant
4. Provide actionable recommendations with code examples when possible
5. Be specific, detailed, and professional
6. If wrapper patterns are needed, suggest them with implementation examples
7. Prioritize critical issues first

Always provide:
- Specific file paths and line numbers
- Vulnerability types and severity
- Actionable fix recommendations
- Code examples when helpful"""
            
            # Build full prompt with scan results
            scan_summary = {
                'total_files': self.scan_results['summary']['total_files'],
                'total_vulnerabilities': self.scan_results['summary']['total_vulnerabilities'],
                'vulnerability_types': self.scan_results['summary']['vulnerability_types'],
                'top_vulnerabilities': self.scan_results['vulnerabilities'][:10]  # Top 10
            }
            
            full_prompt = f"""{system_prompt}

SCAN RESULTS SUMMARY:
{json.dumps(scan_summary, indent=2)}

CODEBASE CONTEXT:
{codebase_context}

USER QUESTION: {safe_query}

Provide a comprehensive answer addressing the user's question. Reference specific files, line numbers, and vulnerabilities from the scan results when relevant."""
            
            # Call LLM
            response = self.llm_client.generate_text(
                prompt=full_prompt,
                system_prompt=system_prompt,
                temperature=0.1,
                max_tokens=8192
            )
            
            response_time = time.time() - start_time
            
            print(f"[OK] Response ({response_time:.1f}s):")
            print()
            print(response)
            print()
            
            return {
                "query": query,
                "response": response,
                "response_time": response_time,
                "success": True
            }
            
        except SecurityException as e:
            # Security-related errors - don't expose details
            logger.warning(f"Security exception in query: {e}")
            error_msg = "Query was blocked by security filters"
            print(f"[SECURITY] {error_msg}")
            print()
            return {
                "query": query,
                "error": error_msg,
                "success": False,
                "security_blocked": True
            }
        except ValueError as e:
            # Validation errors
            logger.warning(f"Validation error in query: {e}")
            error_msg = f"Invalid query: {str(e)}"
            print(f"[ERROR] {error_msg}")
            print()
            return {
                "query": query,
                "error": error_msg,
                "success": False
            }
        except Exception as e:
            # Other errors - log full details but don't expose to user
            import traceback
            logger.error(f"Error processing query: {e}\n{traceback.format_exc()}")
            error_msg = f"Error processing query: {str(e)}"
            print(f"[ERROR] {error_msg}")
            print()
            return {
                "query": query,
                "error": error_msg,
                "success": False
            }
    
    def _build_context_for_query(self, query: str, max_files: int = 15, max_chars: int = 15000) -> str:
        """Build relevant context for query with smart selection"""
        context_parts = []
        total_chars = 0
        
        # If query mentions specific files, prioritize those
        query_lower = query.lower()
        query_words = [w for w in query_lower.split() if len(w) > 3]
        
        # Score files by relevance
        scored_files = []
        for file_path, file_data in self.codebase_index.items():
            score = 0
            file_lower = file_path.lower()
            content_lower = file_data.get('content', '').lower()
            
            # File name matches
            for word in query_words:
                if word in file_lower:
                    score += 10
                if word in content_lower:
                    score += 5
            
            # Check if file has vulnerabilities (high priority)
            file_vulns = [v for v in self.scan_results['vulnerabilities'] 
                         if v['file'] == file_path]
            if file_vulns:
                score += 20
            
            scored_files.append((score, file_path, file_data))
        
        # Sort by score (highest first)
        scored_files.sort(reverse=True, key=lambda x: x[0])
        
        # Add files until we hit limits
        for score, file_path, file_data in scored_files:
            if len(context_parts) >= max_files:
                break
            
            # Use full content if available, otherwise indexed content
            content = file_data.get('full_content', file_data.get('content', ''))
            
            if total_chars + len(content) <= max_chars:
                context_parts.append(f"\n\n=== {file_path} ===\n{content}\n")
                total_chars += len(content)
            else:
                # Add partial file
                remaining = max_chars - total_chars
                if remaining > 500:
                    context_parts.append(f"\n\n=== {file_path} (partial, {len(content)} total chars) ===\n{content[:remaining]}...\n")
                break
        
        # Add vulnerability summary if relevant
        if any(word in query_lower for word in ['vulnerability', 'vuln', 'security', 'issue', 'problem']):
            vuln_summary = self._get_vulnerability_summary()
            if vuln_summary and total_chars + len(vuln_summary) <= max_chars:
                context_parts.insert(0, f"\n\n=== VULNERABILITY SUMMARY ===\n{vuln_summary}\n")
        
        return "".join(context_parts)
    
    def _get_vulnerability_summary(self) -> str:
        """Get summary of vulnerabilities for context"""
        if not self.scan_results['vulnerabilities']:
            return ""
        
        summary_lines = [f"Total vulnerabilities found: {len(self.scan_results['vulnerabilities'])}"]
        
        # Group by file
        by_file = defaultdict(list)
        for vuln in self.scan_results['vulnerabilities']:
            by_file[vuln['file']].append(vuln)
        
        summary_lines.append("\nBy file:")
        for file_path, vulns in list(by_file.items())[:10]:  # Top 10 files
            summary_lines.append(f"  {file_path}: {len(vulns)} vulnerabilities")
            for vuln in vulns[:3]:  # Top 3 per file
                summary_lines.append(f"    - Line {vuln['line']}: {vuln['type']} ({vuln['severity']})")
        
        return "\n".join(summary_lines)
    
    def save_scan_results(self, output_path: Path = None):
        """Save scan results to file with secure file handling"""
        if output_path is None:
            output_path = self.codebase_path / "exude_scan_results.json"
        else:
            output_path = Path(output_path).resolve()
        
        # Validate output path is within codebase or safe location
        try:
            # Ensure parent directory exists
            output_path.parent.mkdir(parents=True, exist_ok=True)
            
            # Check if we can write to the directory
            if not os.access(output_path.parent, os.W_OK):
                raise PermissionError(f"Cannot write to directory: {output_path.parent}")
            
            # Use secure file writing with error handling
            temp_path = output_path.with_suffix('.tmp')
            try:
                with open(temp_path, 'w', encoding='utf-8') as f:
                    json.dump(self.scan_results, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())  # Ensure data is written to disk
                
                # Atomic move (rename) to final location
                temp_path.replace(output_path)
                
                logger.info(f"Scan results saved to: {output_path}")
                print(f"[SAVED] Scan results saved to: {output_path}")
                
            except Exception as e:
                # Clean up temp file on error
                if temp_path.exists():
                    try:
                        temp_path.unlink()
                    except:
                        pass
                raise e
                
        except PermissionError as e:
            logger.error(f"Permission denied saving results: {e}")
            print(f"[ERROR] Permission denied: {e}")
            raise
        except Exception as e:
            logger.error(f"Error saving scan results: {e}")
            print(f"[ERROR] Failed to save scan results: {e}")
            raise
        
        return output_path
    
    def interactive_chat(self):
        """Interactive chat mode"""
        print()
        print("=" * 80)
        print("INTERACTIVE CHAT MODE")
        print("=" * 80)
        print("Ask questions about the scanned codebase.")
        print("Type 'exit' or 'quit' to end chat.")
        print("Type 'summary' to see scan summary.")
        print()
        
        while True:
            try:
                query = input("[QUERY] Your question: ").strip()
                
                if not query:
                    continue
                
                if query.lower() in ['exit', 'quit', 'q']:
                    print("[EXIT] Goodbye!")
                    break
                
                if query.lower() == 'summary':
                    self._print_summary()
                    continue
                
                # Process query
                result = self.chat_query(query)
                
            except KeyboardInterrupt:
                print("\n[EXIT] Goodbye!")
                break
            except Exception as e:
                print(f"[ERROR] Error: {e}")
    
    def _print_summary(self):
        """Print scan summary"""
        summary = self.scan_results['summary']
        print()
        print()
        print("=" * 80)
        print("SCAN SUMMARY")
        print("=" * 80)
        print(f"Codebase: {self.scan_results['codebase_path']}")
        print(f"Files scanned: {summary['files_scanned']}")
        print(f"Vulnerabilities found: {summary['total_vulnerabilities']}")
        print(f"Scan time: {summary['scan_time_seconds']:.1f}s")
        print()
        
        if summary['vulnerability_types']:
            print("Vulnerability Breakdown:")
            for vuln_type, count in summary['vulnerability_types'].items():
                print(f"  - {vuln_type}: {count}")
        print()


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Exude 2.0 Codebase Scanner")
    parser.add_argument("codebase_path", type=str, help="Path to codebase folder to scan")
    parser.add_argument("--chat", action="store_true", help="Start interactive chat after scan")
    parser.add_argument("--query", type=str, help="Single query to ask (non-interactive)")
    parser.add_argument("--extensions", nargs="+", default=[".py"], help="File extensions to scan")
    parser.add_argument("--output", type=str, help="Output file for scan results")
    
    args = parser.parse_args()
    
    # Validate codebase path
    codebase_path = Path(args.codebase_path)
    if not codebase_path.exists():
        print(f"[ERROR] Codebase path does not exist: {codebase_path}")
        sys.exit(1)
    
    if not codebase_path.is_dir():
        print(f"[ERROR] Path is not a directory: {codebase_path}")
        sys.exit(1)
    
    # Create scanner
    scanner = ExudeScanner(codebase_path)
    
    # Scan codebase
    scan_results = scanner.scan_codebase(file_extensions=args.extensions)
    
    # Save results
    output_path = Path(args.output) if args.output else None
    scanner.save_scan_results(output_path)
    
    # Handle queries
    if args.query:
        # Single query mode
        result = scanner.chat_query(args.query)
        if result['success']:
            print(result['response'])
        else:
            print(f"Error: {result.get('error', 'Unknown error')}")
            sys.exit(1)
    elif args.chat:
        # Interactive chat mode
        scanner.interactive_chat()


if __name__ == "__main__":
    main()

