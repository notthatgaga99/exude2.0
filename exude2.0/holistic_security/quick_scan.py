"""Quick Scan - Fast Environment Analysis.

Quick script to scan environment and get immediate results.
"""

import sys
import os
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from holistic_security.scan_environment_logs import EnvironmentLogScanner

def main():
    """Quick scan entry point."""
    print("\n" + "=" * 80)
    print("QUICK ENVIRONMENT SECURITY SCAN")
    print("=" * 80)
    print("\nThis will:")
    print("  1. Discover all log tables")
    print("  2. Prioritize by security value")
    print("  3. Sample top 15 tables (200 rows each)")
    print("  4. Analyze for security issues")
    print("  5. Generate report")
    print("\n" + "=" * 80)
    
    # Get workspace ID
    if len(sys.argv) > 1:
        workspace_id = sys.argv[1]
    else:
        workspace_id = os.getenv("LOG_ANALYTICS_WORKSPACE_ID")
        if not workspace_id:
            print("\n❌ Error: Workspace ID required")
            print("\nUsage:")
            print("  python quick_scan.py <workspace_id>")
            print("\nOr set environment variable:")
            print("  export LOG_ANALYTICS_WORKSPACE_ID='your-workspace-id'")
            print("\nWorkspace ID format:")
            print("  /subscriptions/xxx/resourcegroups/xxx/providers/microsoft.operationalinsights/workspaces/xxx")
            sys.exit(1)
    
    print(f"\nWorkspace ID: {workspace_id[:50]}...")
    print("\nStarting scan...\n")
    
    try:
        # Initialize scanner
        scanner = EnvironmentLogScanner(workspace_id)
        
        # Run scan
        results = scanner.scan_and_analyze(
            max_tables=15,      # Top 15 tables
            rows_per_table=200  # 200 rows per table
        )
        
        # Print summary
        print("\n" + "=" * 80)
        print("SCAN COMPLETE!")
        print("=" * 80)
        print(f"\n✓ Tables Scanned: {results['tables_scanned']}")
        print(f"✓ Report: {results['report_file']}")
        print(f"✓ Results: {results['results_file']}")
        print(f"✓ Samples: environment_log_samples/")
        
        # Print key findings
        findings = results['findings']
        print("\nKEY FINDINGS:")
        print("-" * 80)
        print(f"  Failed Logins: {len(findings.get('failed_logins', []))}")
        print(f"  Security Alerts: {len(findings.get('security_alerts', []))}")
        print(f"  WAF Blocks: {len(findings.get('waf_blocks', []))}")
        print(f"  Network Attacks: {len(findings.get('network_attacks', []))}")
        print(f"  Threat Intel Hits: {len(findings.get('threat_intelligence', []))}")
        print(f"  Access Violations: {len(findings.get('access_violations', []))}")
        
        print("\n📄 Check the report file for detailed findings!")
        print("=" * 80)
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        print("\nTroubleshooting:")
        print("  1. Check workspace ID is correct")
        print("  2. Ensure you have Log Analytics Reader permissions")
        print("  3. Verify Azure authentication (DefaultAzureCredential)")
        print("  4. Check network connectivity")
        sys.exit(1)


if __name__ == "__main__":
    main()



