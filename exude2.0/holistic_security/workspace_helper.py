"""Helper to get workspace resource ID from GUID."""

import sys
import subprocess
import json
from typing import Optional

try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.loganalytics import LogAnalyticsManagementClient
    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False


def get_subscription_id() -> Optional[str]:
    """Get current Azure subscription ID."""
    try:
        result = subprocess.run(
            ["az", "account", "show", "--query", "id", "-o", "tsv"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    return None


def find_workspace_by_guid(workspace_guid: str) -> Optional[dict]:
    """Find workspace resource ID by GUID."""
    if not AZURE_AVAILABLE:
        print("Azure libraries not installed. Install: pip install azure-mgmt-loganalytics")
        return None
    
    subscription_id = get_subscription_id()
    if not subscription_id:
        print("Could not get subscription ID. Make sure 'az login' is done.")
        return None
    
    try:
        credential = DefaultAzureCredential()
        client = LogAnalyticsManagementClient(credential, subscription_id)
        
        # List all workspaces
        workspaces = client.workspaces.list()
        
        for ws in workspaces:
            if ws.customer_id == workspace_guid or str(ws.id).endswith(workspace_guid):
                return {
                    "name": ws.name,
                    "resource_id": ws.id,
                    "workspace_id": ws.customer_id,
                    "location": ws.location,
                    "resource_group": ws.id.split("/")[4] if "/" in ws.id else "Unknown"
                }
        
        print(f"Workspace with GUID {workspace_guid} not found in accessible subscriptions.")
        return None
    
    except Exception as e:
        print(f"Error finding workspace: {e}")
        return None


def list_all_workspaces() -> list:
    """List all accessible workspaces."""
    if not AZURE_AVAILABLE:
        return []
    
    subscription_id = get_subscription_id()
    if not subscription_id:
        return []
    
    try:
        credential = DefaultAzureCredential()
        client = LogAnalyticsManagementClient(credential, subscription_id)
        
        workspaces = []
        for ws in client.workspaces.list():
            workspaces.append({
                "name": ws.name,
                "resource_id": ws.id,
                "workspace_id": ws.customer_id,
                "location": ws.location,
                "resource_group": ws.id.split("/")[4] if "/" in ws.id else "Unknown"
            })
        
        return workspaces
    
    except Exception as e:
        print(f"Error listing workspaces: {e}")
        return []


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python workspace_helper.py <workspace-guid>")
        print("\nExample:")
        print("  python workspace_helper.py 529ec792-bc63-4a27-86e0-ef607a24afbc")
        print("\nOr list all workspaces:")
        print("  python workspace_helper.py list")
        sys.exit(1)
    
    if sys.argv[1] == "list":
        print("\nListing all accessible workspaces...")
        workspaces = list_all_workspaces()
        
        if not workspaces:
            print("No workspaces found or access denied.")
            sys.exit(1)
        
        print(f"\nFound {len(workspaces)} workspace(s):\n")
        for ws in workspaces:
            print(f"Name: {ws['name']}")
            print(f"  Resource ID: {ws['resource_id']}")
            print(f"  Workspace ID (GUID): {ws['workspace_id']}")
            print(f"  Resource Group: {ws['resource_group']}")
            print(f"  Location: {ws['location']}")
            print()
    else:
        workspace_guid = sys.argv[1]
        print(f"\nFinding workspace with GUID: {workspace_guid}...")
        
        workspace = find_workspace_by_guid(workspace_guid)
        
        if workspace:
            print("\n✅ Found workspace:")
            print(f"  Name: {workspace['name']}")
            print(f"  Resource ID: {workspace['resource_id']}")
            print(f"  Workspace ID: {workspace['workspace_id']}")
            print(f"  Resource Group: {workspace['resource_group']}")
            print(f"  Location: {workspace['location']}")
            print(f"\nUse this Resource ID for scanning:")
            print(f"  python holistic_security/quick_scan.py '{workspace['resource_id']}'")
        else:
            print("\n❌ Workspace not found.")
            print("\nTry listing all workspaces:")
            print("  python workspace_helper.py list")



