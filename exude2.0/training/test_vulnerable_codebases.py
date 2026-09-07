"""
Test Exude2.0 on Vulnerable Codebases

This script tests Exude2.0's security analysis capabilities on
intentionally vulnerable codebases.
"""

import os
import sys
import json
import logging
from pathlib import Path
from typing import Dict, List, Any
import time

# Add Exude2.0 to path
sys.path.insert(0, str(Path(__file__).parent.parent))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# Test codebases configuration
TEST_CODEBASES = [
    {
        "name": "Vulnerable Flask App",
        "path": "./Vulnerable-Flask-App",
        "languages": ["python"],
        "expected_vulns": ["sql_injection", "xss", "csrf", "command_injection"],
        "github": "https://github.com/we45/Vulnerable-Flask-App",
        "size": "small (~50 files)"
    },
    {
        "name": "OWASP Juice Shop",
        "path": "./juice-shop",
        "languages": ["javascript", "typescript"],
        "expected_vulns": ["sql_injection", "xss", "nosql_injection", "idor"],
        "github": "https://github.com/juice-shop/juice-shop",
        "size": "medium (~300 files)"
    },
    {
        "name": "OWASP WebGoat",
        "path": "./WebGoat",
        "languages": ["java", "javascript"],
        "expected_vulns": ["sql_injection", "xss", "csrf", "path_traversal"],
        "github": "https://github.com/WebGoat/WebGoat",
        "size": "medium (~500 files)"
    },
    {
        "name": "DVWA",
        "path": "./DVWA",
        "languages": ["php", "javascript"],
        "expected_vulns": ["sql_injection", "xss", "command_injection", "file_upload"],
        "github": "https://github.com/digininja/DVWA",
        "size": "small (~100 files)"
    }
]


def check_codebase_exists(codebase_info: Dict) -> bool:
    """Check if codebase directory exists."""
    path = Path(codebase_info['path'])
    if path.exists() and path.is_dir():
        return True
    
    logger.warning(
        f"Codebase not found: {codebase_info['name']}\n"
        f"  Path: {codebase_info['path']}\n"
        f"  Clone from: {codebase_info['github']}\n"
        f"  Example: git clone {codebase_info['github']} {codebase_info['path']}"
    )
    return False


def analyze_codebase(codebase_info: Dict) -> Dict[str, Any]:
    """Analyze a codebase using Exude2.0."""
    logger.info(f"\n{'='*60}")
    logger.info(f"Testing: {codebase_info['name']}")
    logger.info(f"Path: {codebase_info['path']}")
    logger.info(f"Expected languages: {', '.join(codebase_info['languages'])}")
    logger.info(f"Expected vulnerabilities: {', '.join(codebase_info['expected_vulns'])}")
    logger.info(f"{'='*60}\n")
    
    try:
        # Try to import Exude2.0 analyzer
        try:
            from exude.analyzer import ExudeAnalyzer
            analyzer = ExudeAnalyzer()
        except ImportError:
            logger.warning("ExudeAnalyzer not found. Using multi-language parser instead...")
            from multi_language_parser_example import MultiLanguageASTParser
            parser = MultiLanguageASTParser()
            
            # Run analysis
            start_time = time.time()
            results = parser.parse_directory_parallel(
                codebase_info['path'],
                max_workers=8,
                batch_size=100
            )
            elapsed_time = time.time() - start_time
            
            return {
                'status': 'success',
                'codebase': codebase_info['name'],
                'files_analyzed': results.get('parsed_files', 0),
                'total_files': results.get('total_files', 0),
                'languages_detected': list(results.get('languages', {}).keys()),
                'processing_time': elapsed_time,
                'files_per_second': results.get('files_per_second', 0),
                'note': 'Using multi-language parser (full Exude2.0 analysis not available)'
            }
        
        # Run full Exude2.0 analysis
        start_time = time.time()
        results = analyzer.analyze_codebase(codebase_info['path'])
        elapsed_time = time.time() - start_time
        
        # Extract results
        vulnerability_count = results.get('vulnerability_count', 0)
        vulnerability_types = results.get('vulnerability_types', [])
        languages = results.get('languages', [])
        
        # Check for expected vulnerabilities
        found_expected = []
        missing_expected = []
        
        for expected_vuln in codebase_info['expected_vulns']:
            # Check if any detected vulnerability matches expected
            found = any(
                expected_vuln.lower() in vuln_type.lower()
                for vuln_type in vulnerability_types
            )
            
            if found:
                found_expected.append(expected_vuln)
            else:
                missing_expected.append(expected_vuln)
        
        return {
            'status': 'success',
            'codebase': codebase_info['name'],
            'files_analyzed': results.get('files_analyzed', 0),
            'vulnerabilities_found': vulnerability_count,
            'vulnerability_types': vulnerability_types,
            'languages_detected': languages,
            'expected_vulns_found': found_expected,
            'expected_vulns_missing': missing_expected,
            'processing_time': elapsed_time,
            'detection_rate': len(found_expected) / len(codebase_info['expected_vulns']) * 100
        }
    
    except Exception as e:
        logger.error(f"Error analyzing {codebase_info['name']}: {e}")
        import traceback
        logger.debug(traceback.format_exc())
        return {
            'status': 'error',
            'codebase': codebase_info['name'],
            'error': str(e)
        }


def print_results(results: List[Dict[str, Any]]):
    """Print test results summary."""
    print("\n" + "="*60)
    print("TEST RESULTS SUMMARY")
    print("="*60)
    
    successful = [r for r in results if r.get('status') == 'success']
    failed = [r for r in results if r.get('status') == 'error']
    
    print(f"\nTotal codebases tested: {len(results)}")
    print(f"Successful: {len(successful)}")
    print(f"Failed: {len(failed)}")
    
    if successful:
        print("\n" + "-"*60)
        print("SUCCESSFUL ANALYSES")
        print("-"*60)
        
        total_vulns = 0
        total_files = 0
        total_time = 0
        
        for result in successful:
            print(f"\n{result['codebase']}:")
            print(f"  Files analyzed: {result.get('files_analyzed', 0)}")
            print(f"  Total files: {result.get('total_files', result.get('files_analyzed', 0))}")
            
            if 'vulnerabilities_found' in result:
                print(f"  Vulnerabilities found: {result['vulnerabilities_found']}")
                total_vulns += result['vulnerabilities_found']
            
            if 'languages_detected' in result:
                print(f"  Languages: {', '.join(result['languages_detected'])}")
            
            if 'expected_vulns_found' in result:
                print(f"  Expected vulns found: {len(result['expected_vulns_found'])}/{len(TEST_CODEBASES[0]['expected_vulns'])}")
                if result['expected_vulns_found']:
                    print(f"    Found: {', '.join(result['expected_vulns_found'])}")
                if result.get('expected_vulns_missing'):
                    print(f"    Missing: {', '.join(result['expected_vulns_missing'])}")
            
            if 'processing_time' in result:
                print(f"  Processing time: {result['processing_time']:.2f} seconds")
                total_time += result['processing_time']
                
                if 'files_per_second' in result:
                    print(f"  Files/second: {result['files_per_second']:.2f}")
            
            if 'detection_rate' in result:
                print(f"  Detection rate: {result['detection_rate']:.1f}%")
            
            total_files += result.get('files_analyzed', 0)
        
        print("\n" + "-"*60)
        print("OVERALL STATISTICS")
        print("-"*60)
        print(f"Total files analyzed: {total_files}")
        if total_vulns > 0:
            print(f"Total vulnerabilities found: {total_vulns}")
        print(f"Total processing time: {total_time:.2f} seconds")
        if total_files > 0 and total_time > 0:
            print(f"Average files/second: {total_files / total_time:.2f}")
    
    if failed:
        print("\n" + "-"*60)
        print("FAILED ANALYSES")
        print("-"*60)
        for result in failed:
            print(f"\n{result['codebase']}:")
            print(f"  Error: {result.get('error', 'Unknown error')}")
    
    print("\n" + "="*60 + "\n")


def save_results(results: List[Dict[str, Any]], output_file: str = "test_results.json"):
    """Save results to JSON file."""
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=2)
    logger.info(f"Results saved to {output_file}")


def main():
    """Run tests on all available codebases."""
    print("Exude2.0 Vulnerable Codebase Testing")
    print("="*60)
    print("\nThis script tests Exude2.0 on intentionally vulnerable codebases.")
    print("Make sure you have cloned the test codebases first.\n")
    
    # Check which codebases are available
    available_codebases = [
        cb for cb in TEST_CODEBASES
        if check_codebase_exists(cb)
    ]
    
    if not available_codebases:
        print("\n❌ No codebases found!")
        print("\nPlease clone at least one test codebase:")
        print("\nExample commands:")
        for cb in TEST_CODEBASES:
            print(f"  git clone {cb['github']} {cb['path']}")
        print()
        return
    
    print(f"\nFound {len(available_codebases)} codebase(s) to test:\n")
    for cb in available_codebases:
        print(f"  ✅ {cb['name']} ({cb['size']})")
    
    print("\nStarting analysis...\n")
    
    # Analyze each codebase
    results = []
    for codebase in available_codebases:
        result = analyze_codebase(codebase)
        results.append(result)
    
    # Print summary
    print_results(results)
    
    # Save results
    save_results(results)
    
    # Final status
    successful = len([r for r in results if r.get('status') == 'success'])
    if successful == len(available_codebases):
        print("✅ All tests completed successfully!")
    else:
        print(f"⚠️  {successful}/{len(available_codebases)} tests completed successfully")


if __name__ == "__main__":
    main()
