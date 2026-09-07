"""Test Azure Log Analytics Workspace Access.

Tests if we can access the workspace and provides helpful error messages.
"""

import sys
import logging
from typing import Optional, Tuple

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

try:
    from azure.identity import DefaultAzureCredential, AzureCliCredential, ManagedIdentityCredential
    from azure.monitor.query import LogsQueryClient
    from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False
    logger.error("Azure libraries not installed. Run: pip install azure-identity azure-monitor-query")


def test_authentication() -> Tuple[bool, Optional[str]]:
    """Test Azure authentication."""
    if not AZURE_AVAILABLE:
        return False, "Azure libraries not installed"
    
    try:
        # Try DefaultAzureCredential (tries multiple methods)
        credential = DefaultAzureCredential()
        
        # Try to get a token (this will fail if not authenticated)
        token = credential.get_token("https://api.loganalytics.io/.default")
        
        logger.info("✓ Authentication successful")
        return True, None
    
    except ClientAuthenticationError as e:
        error_msg = f"Authentication failed: {e.message}"
        logger.error(f"✗ {error_msg}")
        return False, error_msg
    
    except Exception as e:
        error_msg = f"Authentication error: {str(e)}"
        logger.error(f"✗ {error_msg}")
        return False, error_msg


def test_workspace_access(workspace_id: str) -> Tuple[bool, Optional[str], Optional[dict]]:
    """Test access to a specific workspace."""
    if not AZURE_AVAILABLE:
        return False, "Azure libraries not installed", None
    
    # Test authentication first
    auth_ok, auth_error = test_authentication()
    if not auth_ok:
        return False, auth_error, None
    
    try:
        credential = DefaultAzureCredential()
        client = LogsQueryClient(credential)
        
        # Try a simple query to test access
        # Workspace ID can be:
        # 1. Full resource ID: /subscriptions/xxx/resourcegroups/xxx/providers/microsoft.operationalinsights/workspaces/xxx
        # 2. Workspace GUID: 529ec792-bc63-4a27-86e0-ef607a24afbc
        
        # First, try with the provided ID as-is
        test_query = "union * | getschema | distinct TableName | take 1"
        
        try:
            from datetime import timedelta
            response = client.query_workspace(
                workspace_id=workspace_id,
                query=test_query,
                timespan=timedelta(days=1)
            )
            
            # If we get here, access works!
            logger.info(f"✓ Successfully accessed workspace: {workspace_id}")
            
            # Try to get workspace info
            workspace_info = {
                "workspace_id": workspace_id,
                "access_status": "success",
                "tables_accessible": True
            }
            
            return True, None, workspace_info
        
        except HttpResponseError as e:
            if e.status_code == 403:
                error_msg = "Access denied (403). You need 'Log Analytics Reader' role."
                logger.error(f"✗ {error_msg}")
                return False, error_msg, None
            elif e.status_code == 404:
                # Try to construct full resource ID
                logger.warning("Workspace not found with GUID. Trying to find full resource ID...")
                error_msg = f"Workspace not found (404). GUID: {workspace_id}"
                logger.error(f"✗ {error_msg}")
                return False, error_msg, None
            else:
                error_msg = f"HTTP error {e.status_code}: {e.message}"
                logger.error(f"✗ {error_msg}")
                return False, error_msg, None
        
        except Exception as e:
            error_msg = f"Error accessing workspace: {str(e)}"
            logger.error(f"✗ {error_msg}")
            return False, error_msg, None
    
    except Exception as e:
        error_msg = f"Unexpected error: {str(e)}"
        logger.error(f"✗ {error_msg}")
        return False, error_msg, None


def get_workspace_resource_id(workspace_guid: str) -> Optional[str]:
    """Try to get full resource ID from workspace GUID."""
    if not AZURE_AVAILABLE:
        return None
    
    try:
        from azure.mgmt.loganalytics import LogAnalyticsManagementClient
        from azure.identity import DefaultAzureCredential
        
        credential = DefaultAzureCredential()
        
        # We need subscription ID - try to get it from Azure CLI
        try:
            import subprocess
            result = subprocess.run(
                ["az", "account", "show", "--query", "id", "-o", "tsv"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                subscription_id = result.stdout.strip()
                logger.info(f"Found subscription ID: {subscription_id}")
                
                # Now try to find the workspace
                client = LogAnalyticsManagementClient(credential, subscription_id)
                
                # List all workspaces and find the one with matching GUID
                workspaces = client.workspaces.list()
                for ws in workspaces:
                    if ws.customer_id == workspace_guid or str(ws.id).endswith(workspace_guid):
                        logger.info(f"Found workspace: {ws.id}")
                        return ws.id
        
        except Exception as e:
            logger.warning(f"Could not auto-discover resource ID: {e}")
        
        return None
    
    except Exception as e:
        logger.warning(f"Could not get resource ID: {e}")
        return None


def list_available_workspaces() -> list:
    """List all accessible workspaces."""
    if not AZURE_AVAILABLE:
        return []
    
    try:
        from azure.mgmt.loganalytics import LogAnalyticsManagementClient
        from azure.identity import DefaultAzureCredential
        import subprocess
        
        # Get subscription ID
        result = subprocess.run(
            ["az", "account", "show", "--query", "id", "-o", "tsv"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode != 0:
            logger.warning("Could not get subscription ID. Make sure Azure CLI is installed and logged in.")
            return []
        
        subscription_id = result.stdout.strip()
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
        logger.warning(f"Could not list workspaces: {e}")
        return []


def main():
    """Main test function."""
    print("\n" + "=" * 80)
    print("AZURE LOG ANALYTICS WORKSPACE ACCESS TEST")
    print("=" * 80)
    
    if not AZURE_AVAILABLE:
        print("\n❌ Azure libraries not installed!")
        print("\nInstall with:")
        print("  pip install azure-identity azure-monitor-query azure-mgmt-loganalytics")
        sys.exit(1)
    
    # Get workspace ID from command line or use provided one
    if len(sys.argv) > 1:
        workspace_id = sys.argv[1]
    else:
        workspace_id = "529ec792-bc63-4a27-86e0-ef607a24afbc"  # User's workspace ID
    
    print(f"\nTesting access to workspace: {workspace_id}")
    print("-" * 80)
    
    # Test 1: Authentication
    print("\n[TEST 1] Testing authentication...")
    auth_ok, auth_error = test_authentication()
    
    if not auth_ok:
        print("\n❌ Authentication failed!")
        print("\nTroubleshooting:")
        print("  1. Make sure you're logged in:")
        print("     az login")
        print("\n  2. Or set environment variables:")
        print("     export AZURE_CLIENT_ID=...")
        print("     export AZURE_CLIENT_SECRET=...")
        print("     export AZURE_TENANT_ID=...")
        print("\n  3. Or use Managed Identity (if running in Azure)")
        sys.exit(1)
    
    # Test 2: Workspace access
    print("\n[TEST 2] Testing workspace access...")
    access_ok, access_error, workspace_info = test_workspace_access(workspace_id)
    
    if not access_ok:
        print("\n❌ Workspace access failed!")
        print(f"\nError: {access_error}")
        
        # Try to help
        if "404" in access_error or "not found" in access_error.lower():
            print("\nTrying to find full resource ID...")
            resource_id = get_workspace_resource_id(workspace_id)
            if resource_id:
                print(f"\n✓ Found resource ID: {resource_id}")
                print("\nTry using this instead:")
                print(f"  python quick_scan.py '{resource_id}'")
            else:
                print("\nCould not auto-discover. Listing available workspaces...")
                workspaces = list_available_workspaces()
                if workspaces:
                    print(f"\nFound {len(workspaces)} accessible workspaces:")
                    for ws in workspaces[:5]:
                        print(f"  - {ws['name']} (ID: {ws['workspace_id']})")
                        print(f"    Resource ID: {ws['resource_id']}")
        
        if "403" in access_error or "denied" in access_error.lower():
            print("\nYou need 'Log Analytics Reader' role.")
            print("Ask your Azure admin to grant you this role on the workspace.")
        
        sys.exit(1)
    
    # Success!
    print("\n" + "=" * 80)
    print("✅ SUCCESS! Workspace is accessible")
    print("=" * 80)
    print(f"\nWorkspace ID: {workspace_id}")
    print(f"Status: {workspace_info['access_status']}")
    print(f"Tables accessible: {workspace_info['tables_accessible']}")
    
    print("\n✅ You can now run the scan:")
    print(f"  python holistic_security/quick_scan.py '{workspace_id}'")
    print("\n" + "=" * 80)


if __name__ == "__main__":
    main()



