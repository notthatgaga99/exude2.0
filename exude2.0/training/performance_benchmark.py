"""
Performance Benchmark for Codebase Processing

Measures time from upload to query-ready state.
"""

import sys
import time
from pathlib import Path
from typing import Dict, Any, List
import tempfile
import zipfile
import shutil

sys.path.insert(0, str(Path(__file__).parent.parent))

from exude.processor.optimized_codebase_processor import OptimizedCodebaseProcessor
from exude.rag.anti_hallucination_rag import AntiHallucinationRAG
from exude.rag.rag_system import RAGSystem


class PerformanceBenchmark:
    """Benchmark codebase processing performance."""
    
    def __init__(self):
        self.processor = OptimizedCodebaseProcessor(max_workers=4)
        self.rag_system = RAGSystem()
        self.anti_hallucination_rag = AntiHallucinationRAG(self.rag_system)
    
    def benchmark_upload_to_query(
        self,
        codebase_path: Path,
        test_queries: List[str] = None
    ) -> Dict[str, Any]:
        """Benchmark complete workflow: upload → query-ready.
        
        Args:
            codebase_path: Path to codebase
            test_queries: Optional test queries to run
            
        Returns:
            Benchmark results with timing
        """
        if test_queries is None:
            test_queries = [
                "What SQL injection vulnerabilities are in this codebase?",
                "Are there any hardcoded secrets?",
                "What authentication vulnerabilities exist?"
            ]
        
        results = {
            "codebase_path": str(codebase_path),
            "timing": {},
            "processing": {},
            "query_performance": []
        }
        
        # Step 1: Processing (Upload → Indexed)
        print("\n" + "="*80)
        print("BENCHMARK: Upload to Query-Ready")
        print("="*80)
        
        print("\n[Step 1] Processing codebase...")
        process_start = time.time()
        
        processing_result = self.processor.process_codebase(codebase_path)
        codebase_id = processing_result["codebase_id"]
        
        process_time = time.time() - process_start
        results["timing"]["processing_seconds"] = process_time
        results["processing"] = processing_result
        
        print(f"  Time: {process_time:.2f} seconds")
        print(f"  Files processed: {processing_result['files_processed']}")
        print(f"  Files indexed: {processing_result['files_indexed']}")
        print(f"  Files/second: {processing_result['timing']['files_per_second']:.2f}")
        
        # Step 2: Query Performance
        print("\n[Step 2] Testing query performance...")
        
        for query in test_queries:
            query_start = time.time()
            
            response = self.anti_hallucination_rag.query_codebase(
                query=query,
                codebase_id=codebase_id,
                top_k=5
            )
            
            query_time = time.time() - query_start
            
            query_result = {
                "query": query,
                "time_seconds": query_time,
                "confidence": response.get("confidence", 0),
                "citations": len(response.get("citations", [])),
                "verified": response.get("verification", {}).get("all_claims_grounded", False)
            }
            
            results["query_performance"].append(query_result)
            
            print(f"\n  Query: {query[:60]}...")
            print(f"    Time: {query_time:.2f} seconds")
            print(f"    Confidence: {response.get('confidence', 0):.1%}")
            print(f"    Citations: {len(response.get('citations', []))}")
            print(f"    Verified: {response.get('verification', {}).get('all_claims_grounded', False)}")
        
        # Summary
        avg_query_time = sum(q["time_seconds"] for q in results["query_performance"]) / len(results["query_performance"])
        total_time = process_time + avg_query_time
        
        results["timing"]["avg_query_seconds"] = avg_query_time
        results["timing"]["total_workflow_seconds"] = total_time
        
        print("\n" + "="*80)
        print("BENCHMARK SUMMARY")
        print("="*80)
        print(f"\nProcessing Time: {process_time:.2f} seconds")
        print(f"Average Query Time: {avg_query_time:.2f} seconds")
        print(f"Total Workflow Time: {total_time:.2f} seconds")
        print(f"\nTime to Query-Ready: {process_time:.2f} seconds")
        print(f"Time to First Answer: {total_time:.2f} seconds")
        
        return results
    
    def benchmark_different_sizes(self, test_codebases: Dict[str, Path]):
        """Benchmark different codebase sizes."""
        print("\n" + "="*80)
        print("BENCHMARK: Different Codebase Sizes")
        print("="*80)
        
        results = {}
        
        for name, path in test_codebases.items():
            print(f"\n{'='*80}")
            print(f"Testing: {name}")
            print(f"{'='*80}")
            
            result = self.benchmark_upload_to_query(path)
            results[name] = result
        
        # Comparison
        print("\n" + "="*80)
        print("SIZE COMPARISON")
        print("="*80)
        
        for name, result in results.items():
            timing = result["timing"]
            processing = result["processing"]
            
            print(f"\n{name}:")
            print(f"  Files: {processing['files_processed']}")
            print(f"  Processing: {timing['processing_seconds']:.2f}s")
            print(f"  Avg Query: {timing['avg_query_seconds']:.2f}s")
            print(f"  Files/sec: {processing['timing']['files_per_second']:.2f}")
        
        return results


def main():
    """Run performance benchmarks."""
    benchmark = PerformanceBenchmark()
    
    # Test with a sample codebase
    test_codebase = Path(__file__).parent.parent.parent / "test_codebases" / "comprehensive_vulnerabilities"
    
    if test_codebase.exists():
        results = benchmark.benchmark_upload_to_query(test_codebase)
        
        print("\n" + "="*80)
        print("PERFORMANCE METRICS")
        print("="*80)
        print(f"\n✅ Time to Query-Ready: {results['timing']['processing_seconds']:.2f} seconds")
        print(f"✅ Time to First Answer: {results['timing']['total_workflow_seconds']:.2f} seconds")
        print(f"✅ Average Query Time: {results['timing']['avg_query_seconds']:.2f} seconds")
        print(f"✅ Processing Speed: {results['processing']['timing']['files_per_second']:.2f} files/second")
        
        # Anti-hallucination metrics
        avg_confidence = sum(q["confidence"] for q in results["query_performance"]) / len(results["query_performance"])
        verified_count = sum(1 for q in results["query_performance"] if q["verified"])
        
        print(f"\n🛡️ Anti-Hallucination Metrics:")
        print(f"  Average Confidence: {avg_confidence:.1%}")
        print(f"  Verified Responses: {verified_count}/{len(results['query_performance'])}")
        print(f"  Average Citations: {sum(q['citations'] for q in results['query_performance']) / len(results['query_performance']):.1f}")
    else:
        print(f"Test codebase not found: {test_codebase}")
        print("Creating sample test...")
        
        # Create a minimal test
        with tempfile.TemporaryDirectory() as temp_dir:
            test_file = Path(temp_dir) / "test.py"
            test_file.write_text("""
def login(username, password):
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    return db.execute(query)
""")
            
            results = benchmark.benchmark_upload_to_query(Path(temp_dir))
            print(f"\n✅ Time to Query-Ready: {results['timing']['processing_seconds']:.2f} seconds")


if __name__ == "__main__":
    main()
