"""Complete Log Discovery Workflow.

Step-by-step process:
1. List all tables
2. Prioritize tables
3. Sample each prioritized table
4. Export results
5. Analyze holistically
"""

import logging
import json
from pathlib import Path
from typing import Dict, Any, List
from datetime import datetime, timedelta

from holistic_security.log_analytics_discovery import LogAnalyticsDiscovery, LogTablePriority
from holistic_security.kql_query_executor import KQLQueryExecutor

logger = logging.getLogger(__name__)


class LogDiscoveryWorkflow:
    """Complete workflow for log discovery and analysis."""
    
    def __init__(self, workspace_id: str = None):
        self.discovery = LogAnalyticsDiscovery()
        self.executor = KQLQueryExecutor(workspace_id=workspace_id)
        self.workspace_id = workspace_id
    
    def step1_list_all_tables(self) -> List[str]:
        """Step 1: List all available tables."""
        logger.info("Step 1: Listing all available tables...")
        
        query = self.discovery.get_list_all_tables_query()
        results = self.executor.execute_query(query)
        
        tables = []
        for table in results["tables"]:
            if table["rows"]:
                for row in table["rows"]:
                    # Extract table names from results
                    for key, value in row.items():
                        if value and isinstance(value, str):
                            tables.append(value)
        
        # Remove duplicates and sort
        tables = sorted(list(set(tables)))
        
        logger.info(f"Found {len(tables)} tables")
        return tables
    
    def step2_prioritize_tables(self, table_names: List[str]) -> List[Dict[str, Any]]:
        """Step 2: Prioritize tables based on security value."""
        logger.info("Step 2: Prioritizing tables...")
        
        prioritized = self.discovery.prioritize_tables(table_names)
        
        # Convert to dictionaries for easier handling
        prioritized_dicts = []
        for info in prioritized:
            prioritized_dicts.append({
                "name": info.name,
                "priority": info.priority.value,
                "security_value": info.security_value,
                "category": info.category,
                "description": info.description,
                "use_cases": info.use_cases,
                "sample_query": info.sample_query
            })
        
        # Generate report
        report = self.discovery.generate_discovery_report(prioritized)
        
        # Save report
        report_path = Path("log_discovery_report.txt")
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(report)
        
        logger.info(f"Prioritization complete. Report saved to {report_path}")
        logger.info(f"  CRITICAL: {sum(1 for p in prioritized_dicts if p['priority'] == 'CRITICAL')}")
        logger.info(f"  HIGH: {sum(1 for p in prioritized_dicts if p['priority'] == 'HIGH')}")
        logger.info(f"  MEDIUM: {sum(1 for p in prioritized_dicts if p['priority'] == 'MEDIUM')}")
        logger.info(f"  LOW: {sum(1 for p in prioritized_dicts if p['priority'] == 'LOW')}")
        
        return prioritized_dicts
    
    def step3_sample_tables(self, 
                           prioritized_tables: List[Dict[str, Any]],
                           max_tables: int = 20,
                           rows_per_table: int = 100) -> Dict[str, Any]:
        """Step 3: Sample prioritized tables."""
        logger.info(f"Step 3: Sampling top {max_tables} tables...")
        
        # Filter to top priority tables
        critical_high = [
            t for t in prioritized_tables
            if t["priority"] in ["CRITICAL", "HIGH"]
        ][:max_tables]
        
        samples = {}
        
        for table_info in critical_high:
            table_name = table_info["name"]
            logger.info(f"  Sampling {table_name}...")
            
            try:
                # Get sample query
                query = self.discovery.get_table_sample_query(table_name, rows_per_table)
                
                # Execute query
                results = self.executor.execute_query(query, timespan=timedelta(days=7))
                
                # Store results
                samples[table_name] = {
                    "info": table_info,
                    "results": results,
                    "row_count": sum(len(t["rows"]) for t in results["tables"]),
                    "sampled_at": datetime.now().isoformat()
                }
                
                logger.info(f"    ✓ Sampled {samples[table_name]['row_count']} rows")
            
            except Exception as e:
                logger.error(f"    ✗ Failed to sample {table_name}: {e}")
                samples[table_name] = {
                    "info": table_info,
                    "error": str(e),
                    "sampled_at": datetime.now().isoformat()
                }
        
        return samples
    
    def step4_export_samples(self, samples: Dict[str, Any], output_dir: str = "log_samples"):
        """Step 4: Export samples to files."""
        logger.info(f"Step 4: Exporting samples to {output_dir}...")
        
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        
        exported = {}
        
        for table_name, sample_data in samples.items():
            if "error" in sample_data:
                continue
            
            # Export JSON
            json_file = output_path / f"{table_name}.json"
            with open(json_file, 'w', encoding='utf-8') as f:
                json.dump(sample_data, f, indent=2, default=str)
            
            # Export CSV if results exist
            if "results" in sample_data:
                csv_dir = output_path / "csv"
                csv_dir.mkdir(exist_ok=True)
                self.executor.export_to_csv(
                    sample_data["results"],
                    str(csv_dir / f"{table_name}.csv")
                )
            
            exported[table_name] = {
                "json_file": str(json_file),
                "row_count": sample_data.get("row_count", 0)
            }
            
            logger.info(f"  ✓ Exported {table_name}: {exported[table_name]['row_count']} rows")
        
        # Create summary
        summary = {
            "exported_at": datetime.now().isoformat(),
            "total_tables": len(exported),
            "total_rows": sum(e["row_count"] for e in exported.values()),
            "tables": exported
        }
        
        summary_file = output_path / "export_summary.json"
        with open(summary_file, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2)
        
        logger.info(f"Export complete. Summary saved to {summary_file}")
        return exported
    
    def step5_analyze_holistically(self, samples: Dict[str, Any]) -> Dict[str, Any]:
        """Step 5: Holistic analysis of all samples."""
        logger.info("Step 5: Performing holistic analysis...")
        
        analysis = {
            "analysis_date": datetime.now().isoformat(),
            "tables_analyzed": len(samples),
            "findings": {
                "authentication_issues": [],
                "network_attacks": [],
                "security_alerts": [],
                "access_violations": [],
                "data_access_patterns": []
            },
            "recommendations": []
        }
        
        # Analyze each table
        for table_name, sample_data in samples.items():
            if "error" in sample_data:
                continue
            
            table_info = sample_data.get("info", {})
            priority = table_info.get("priority", "UNKNOWN")
            category = table_info.get("category", "Unknown")
            
            # Categorize findings
            if "Authentication" in category or "Signin" in table_name:
                analysis["findings"]["authentication_issues"].append({
                    "table": table_name,
                    "priority": priority,
                    "row_count": sample_data.get("row_count", 0)
                })
            
            if "Network" in category or "Firewall" in table_name or "WAF" in table_name:
                analysis["findings"]["network_attacks"].append({
                    "table": table_name,
                    "priority": priority,
                    "row_count": sample_data.get("row_count", 0)
                })
            
            if "Security" in category or "Alert" in table_name:
                analysis["findings"]["security_alerts"].append({
                    "table": table_name,
                    "priority": priority,
                    "row_count": sample_data.get("row_count", 0)
                })
        
        # Generate recommendations
        critical_count = sum(
            1 for f in analysis["findings"]["network_attacks"]
            if f["priority"] == "CRITICAL"
        )
        
        if critical_count > 0:
            analysis["recommendations"].append(
                f"Immediate attention required: {critical_count} critical network security tables found"
            )
        
        # Save analysis
        analysis_file = Path("log_holistic_analysis.json")
        with open(analysis_file, 'w', encoding='utf-8') as f:
            json.dump(analysis, f, indent=2)
        
        logger.info(f"Holistic analysis complete. Results saved to {analysis_file}")
        return analysis
    
    def run_complete_workflow(self, 
                             max_tables_to_sample: int = 20,
                             rows_per_table: int = 100) -> Dict[str, Any]:
        """Run the complete discovery workflow."""
        logger.info("=" * 80)
        logger.info("Starting Complete Log Discovery Workflow")
        logger.info("=" * 80)
        
        workflow_results = {
            "started_at": datetime.now().isoformat(),
            "steps": {}
        }
        
        try:
            # Step 1: List all tables
            tables = self.step1_list_all_tables()
            workflow_results["steps"]["list_tables"] = {
                "status": "success",
                "tables_found": len(tables),
                "tables": tables
            }
            
            # Step 2: Prioritize
            prioritized = self.step2_prioritize_tables(tables)
            workflow_results["steps"]["prioritize"] = {
                "status": "success",
                "prioritized_count": len(prioritized),
                "prioritized": prioritized
            }
            
            # Step 3: Sample
            samples = self.step3_sample_tables(prioritized, max_tables_to_sample, rows_per_table)
            workflow_results["steps"]["sample"] = {
                "status": "success",
                "samples_count": len(samples),
                "samples": {k: {"row_count": v.get("row_count", 0)} for k, v in samples.items()}
            }
            
            # Step 4: Export
            exported = self.step4_export_samples(samples)
            workflow_results["steps"]["export"] = {
                "status": "success",
                "exported_count": len(exported),
                "exported": exported
            }
            
            # Step 5: Analyze
            analysis = self.step5_analyze_holistically(samples)
            workflow_results["steps"]["analyze"] = {
                "status": "success",
                "analysis": analysis
            }
            
            workflow_results["status"] = "success"
            workflow_results["completed_at"] = datetime.now().isoformat()
        
        except Exception as e:
            logger.error(f"Workflow failed: {e}")
            workflow_results["status"] = "error"
            workflow_results["error"] = str(e)
        
        # Save workflow results
        results_file = Path("log_discovery_workflow_results.json")
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump(workflow_results, f, indent=2, default=str)
        
        logger.info(f"\nWorkflow complete! Results saved to {results_file}")
        return workflow_results


if __name__ == "__main__":
    import sys
    
    # Example usage
    workspace_id = sys.argv[1] if len(sys.argv) > 1 else None
    
    workflow = LogDiscoveryWorkflow(workspace_id=workspace_id)
    
    print("\n" + "=" * 80)
    print("Log Discovery Workflow - Quick Start")
    print("=" * 80)
    print("\nThis workflow will:")
    print("  1. List all available tables")
    print("  2. Prioritize based on security value")
    print("  3. Sample top priority tables")
    print("  4. Export to CSV/JSON")
    print("  5. Perform holistic analysis")
    print("\nTo run:")
    print("  python log_discovery_workflow.py <workspace_id>")
    print("\nOr use the workflow programmatically:")
    print("  workflow = LogDiscoveryWorkflow(workspace_id='your-workspace-id')")
    print("  results = workflow.run_complete_workflow()")
    print()



