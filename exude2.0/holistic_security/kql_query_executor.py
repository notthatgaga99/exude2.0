"""KQL Query Executor for Azure Log Analytics.

Executes KQL queries and exports results.
"""

import logging
import csv
import json
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from pathlib import Path

try:
    from azure.identity import DefaultAzureCredential
    from azure.monitor.query import LogsQueryClient
    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False
    logger = logging.getLogger(__name__)
    logger.warning("Azure libraries not available. Install: pip install azure-identity azure-monitor-query")

logger = logging.getLogger(__name__)


class KQLQueryExecutor:
    """Executes KQL queries against Azure Log Analytics."""
    
    def __init__(self, workspace_id: Optional[str] = None, credential=None):
        """
        Initialize KQL query executor.
        
        Args:
            workspace_id: Azure Log Analytics workspace ID
            credential: Azure credential (defaults to DefaultAzureCredential)
        """
        self.workspace_id = workspace_id
        self.credential = credential or (DefaultAzureCredential() if AZURE_AVAILABLE else None)
        self.client = None
        
        if AZURE_AVAILABLE and self.credential:
            try:
                self.client = LogsQueryClient(self.credential)
            except Exception as e:
                logger.warning(f"Could not initialize LogsQueryClient: {e}")
    
    def execute_query(self, query: str, timespan: Optional[timedelta] = None) -> Dict[str, Any]:
        """
        Execute a KQL query.
        
        Args:
            query: KQL query string
            timespan: Optional time range (defaults to last 7 days)
            
        Returns:
            Query results as dictionary
        
        Note: Workspace ID can be:
        - Full resource ID: /subscriptions/xxx/resourcegroups/xxx/providers/microsoft.operationalinsights/workspaces/xxx
        - Workspace GUID: 529ec792-bc63-4a27-86e0-ef607a24afbc
        """
        if not self.client or not self.workspace_id:
            logger.warning("Azure Log Analytics client not available. Returning mock results.")
            return self._mock_query_results(query)
        
        if timespan is None:
            timespan = timedelta(days=7)
        
        try:
            response = self.client.query_workspace(
                workspace_id=self.workspace_id,
                query=query,
                timespan=timespan
            )
            
            # Convert to dictionary
            results = {
                "tables": [],
                "statistics": response.statistics if hasattr(response, 'statistics') else None,
                "visualization": response.visualization if hasattr(response, 'visualization') else None
            }
            
            for table in response.tables:
                table_data = {
                    "name": table.name,
                    "columns": [col.name for col in table.columns],
                    "rows": []
                }
                
                for row in table.rows:
                    row_dict = {}
                    for i, col in enumerate(table.columns):
                        row_dict[col.name] = row[i]
                    table_data["rows"].append(row_dict)
                
                results["tables"].append(table_data)
            
            return results
        
        except Exception as e:
            logger.error(f"Query execution failed: {e}")
            raise
    
    def _mock_query_results(self, query: str) -> Dict[str, Any]:
        """Return mock results when Azure is not available."""
        logger.info("Using mock results (Azure not available)")
        
        # Try to extract table name from query
        table_name = "Unknown"
        if "from" in query.lower():
            parts = query.lower().split("from")
            if len(parts) > 1:
                table_name = parts[1].split()[0].strip()
        
        return {
            "tables": [{
                "name": "PrimaryResult",
                "columns": ["TimeGenerated", "Column1", "Column2"],
                "rows": [
                    {"TimeGenerated": datetime.now().isoformat(), "Column1": "mock1", "Column2": "mock2"}
                ]
            }],
            "statistics": None,
            "visualization": None,
            "note": f"Mock results for table: {table_name}"
        }
    
    def export_to_csv(self, results: Dict[str, Any], output_path: str):
        """Export query results to CSV."""
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        for table in results["tables"]:
            if not table["rows"]:
                logger.warning(f"Table {table['name']} has no rows, skipping CSV export")
                continue
            
            # Create CSV filename
            csv_file = output_file.parent / f"{output_file.stem}_{table['name']}.csv"
            
            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=table["columns"])
                writer.writeheader()
                writer.writerows(table["rows"])
            
            logger.info(f"Exported {len(table['rows'])} rows to {csv_file}")
    
    def export_to_json(self, results: Dict[str, Any], output_path: str):
        """Export query results to JSON."""
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, default=str)
        
        total_rows = sum(len(table["rows"]) for table in results["tables"])
        logger.info(f"Exported {total_rows} total rows to {output_file}")
    
    def list_all_tables(self) -> List[str]:
        """List all available tables in the workspace."""
        query = """
        union *
        | getschema
        | distinct TableName
        | order by TableName asc
        """
        
        results = self.execute_query(query)
        
        tables = []
        for table in results["tables"]:
            if table["rows"]:
                for row in table["rows"]:
                    # Get table name from any column that contains it
                    for col_name, col_value in row.items():
                        if "table" in col_name.lower() and col_value:
                            tables.append(str(col_value))
                        elif col_value and isinstance(col_value, str) and col_value[0].isupper():
                            tables.append(col_value)
        
        # Fallback: try to get from column values
        if not tables and results["tables"]:
            for row in results["tables"][0]["rows"]:
                for value in row.values():
                    if value and isinstance(value, str):
                        tables.append(value)
        
        return list(set(tables))  # Remove duplicates


if __name__ == "__main__":
    # Example usage
    executor = KQLQueryExecutor()
    
    print("=" * 80)
    print("KQL Query Executor Test")
    print("=" * 80)
    
    # Test query
    test_query = """
    union *
    | getschema
    | distinct TableName
    | order by TableName asc
    """
    
    print("\n1. Executing test query...")
    results = executor.execute_query(test_query)
    
    print(f"\n2. Results:")
    print(f"   Tables found: {len(results['tables'])}")
    for table in results["tables"]:
        print(f"   - {table['name']}: {len(table['rows'])} rows")
    
    print("\n3. Exporting to JSON...")
    executor.export_to_json(results, "test_output.json")
    
    print("\n✅ Test complete!")

