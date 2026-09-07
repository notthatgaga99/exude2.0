"""Legacy API Endpoints - Complex routing with nuanced security issues.

DESIGN: Legacy REST API with complex business logic, dependency restrictions, and subtle vulnerabilities.
"""

import json
import base64
import time
from typing import Dict, Any
from decimal import Decimal

# Import from parent modules (would be relative in real system)
try:
    from core.auth import LegacyAuth, LegacyAPI, LegacyTokenHandler
    from core.business_logic import LegacyPaymentProcessor, LegacyAccount, LegacyWorkflow
except ImportError:
    # For testing - create stubs
    class LegacyAuth:
        def authenticate(self, *args, **kwargs):
            return {"error": "Not implemented"}
    
    class LegacyAPI:
        pass
    
    class LegacyTokenHandler:
        pass
    
    class LegacyPaymentProcessor:
        def __init__(self):
            self.accounts = {}
            self.pending_payments = {}
    
    class LegacyAccount:
        def __init__(self, account_id, balance):
            self.account_id = account_id
            self.balance = balance
    
    class LegacyWorkflow:
        def create_workflow(self, *args, **kwargs):
            return "WF-123"

class LegacyEndpoints:
    """Legacy API endpoints with complex request handling."""
    
    def __init__(self):
        self.auth = LegacyAuth()
        self.api = LegacyAPI()
        self.payment_processor = LegacyPaymentProcessor()
        self.workflow = LegacyWorkflow()
        self.token_handler = LegacyTokenHandler("legacy-secret")
    
    def handle_request(self, method: str, path: str, headers: Dict, body: Dict) -> Dict[str, Any]:
        """Route requests - complex routing logic.
        
        VULNERABILITY 40: Insecure direct object reference (Line 25)
        VULNERABILITY 41: Mass assignment (Line 30)
        VULNERABILITY 42: Insecure deserialization (Line 35)
        """
        # Parse path
        parts = path.split("/")
        endpoint = "/".join(parts[:3]) if len(parts) >= 3 else path
        
        # VULNERABILITY 40: No authorization check
        # All endpoints accessible without proper auth
        
        if endpoint == "/api/v1/auth/login":
            return self._handle_login(body, headers)
        elif endpoint == "/api/v1/auth/token":
            return self._handle_token_validation(body, headers)
        elif endpoint.startswith("/api/v1/account/"):
            # VULNERABILITY 40: IDOR - account ID in URL
            account_id = parts[3] if len(parts) > 3 else None
            return self._handle_account(method, account_id, body, headers)
        elif endpoint.startswith("/api/v1/payment/"):
            payment_id = parts[3] if len(parts) > 3 else None
            return self._handle_payment(method, payment_id, body, headers)
        elif endpoint.startswith("/api/v1/workflow/"):
            workflow_id = parts[3] if len(parts) > 3 else None
            return self._handle_workflow(method, workflow_id, body, headers)
        elif endpoint == "/api/v1/admin/users":
            return self._handle_admin_users(body, headers)
        else:
            return {"error": "Unknown endpoint"}
    
    def _handle_login(self, body: Dict, headers: Dict) -> Dict[str, Any]:
        """Handle login - complex authentication flow."""
        username = body.get("username", "")
        password = body.get("password", "")
        
        # VULNERABILITY 43: No rate limiting
        # Can brute force passwords
        
        result = self.auth.authenticate(username, password, headers.get("User-Agent"))
        return result
    
    def _handle_token_validation(self, body: Dict, headers: Dict) -> Dict[str, Any]:
        """Handle token validation."""
        token = body.get("token", headers.get("Authorization", "").replace("Bearer ", ""))
        
        # VULNERABILITY 15: Insecure deserialization
        result = self.token_handler.validate_token(token)
        return result
    
    def _handle_account(self, method: str, account_id: str, body: Dict, headers: Dict) -> Dict[str, Any]:
        """Handle account operations.
        
        VULNERABILITY 40: IDOR (Line 70)
        VULNERABILITY 41: Mass assignment (Line 75)
        """
        # VULNERABILITY 40: No authorization - can access any account
        # account_id from URL, no check if user owns it
        
        if method == "GET":
            # VULNERABILITY 40: Return account data without ownership check
            account = self.payment_processor.accounts.get(account_id, {})
            return {"account": account}
        
        elif method == "PUT":
            # VULNERABILITY 41: Mass assignment - accept all fields
            # Client can modify any account property
            account_data = body  # No filtering
            # Would update account with all provided fields
            return {"success": True, "account": account_data}
        
        elif method == "POST":
            # Create account
            # VULNERABILITY 41: Mass assignment
            account = LegacyAccount(
                account_id or body.get("account_id", f"ACC-{int(time.time())}"),
                Decimal(str(body.get("initial_balance", 0)))
            )
            self.payment_processor.accounts[account.account_id] = account
            return {"success": True, "account_id": account.account_id}
        
        return {"error": "Method not allowed"}
    
    def _handle_payment(self, method: str, payment_id: str, body: Dict, headers: Dict) -> Dict[str, Any]:
        """Handle payment operations."""
        if method == "POST":
            # Create payment
            # VULNERABILITY 27: Price manipulation
            result = self.payment_processor.create_payment(
                body.get("from_account"),
                body.get("to_account"),
                Decimal(str(body.get("amount", 0))),
                body  # All payment data passed
            )
            return result
        
        elif method == "GET":
            # Get payment status
            # VULNERABILITY 40: IDOR - no authorization
            payment = self.payment_processor.pending_payments.get(payment_id) or \
                     {"id": payment_id, "status": "processed"}
            return {"payment": payment}
        
        elif method == "POST" and body.get("action") == "refund":
            # Refund payment
            # VULNERABILITY 32: Refund manipulation
            refund_amount = Decimal(str(body.get("refund_amount", 0)))
            result = self.payment_processor.refund_payment(payment_id, refund_amount)
            return result
        
        return {"error": "Method not allowed"}
    
    def _handle_workflow(self, method: str, workflow_id: str, body: Dict, headers: Dict) -> Dict[str, Any]:
        """Handle workflow operations."""
        if method == "POST" and not workflow_id:
            # Create workflow
            # VULNERABILITY 35: Client-controlled workflow type
            workflow_id = self.workflow.create_workflow(
                body.get("workflow_type", "default"),
                body  # All data passed
            )
            return {"workflow_id": workflow_id}
        
        elif method == "POST" and workflow_id:
            # Advance workflow
            # VULNERABILITY 37: Step skipping
            result = self.workflow.advance_workflow(workflow_id, body)
            return result
        
        return {"error": "Method not allowed"}
    
    def _handle_admin_users(self, body: Dict, headers: Dict) -> Dict[str, Any]:
        """Handle admin user operations.
        
        VULNERABILITY 44: Missing authorization (Line 140)
        VULNERABILITY 45: Privilege escalation (Line 145)
        """
        # VULNERABILITY 44: No admin check
        # Any authenticated user can access
        
        action = body.get("action", "list")
        
        if action == "list":
            # VULNERABILITY 44: List all users without admin check
            return {"users": ["user1", "user2", "user3"]}
        
        elif action == "update":
            # VULNERABILITY 45: Can update any user's role
            user_id = body.get("user_id")
            new_role = body.get("role")  # Client-controlled
            # Would update user role without authorization
            return {"success": True, "user_id": user_id, "role": new_role}
        
        return {"error": "Unknown action"}


# Legacy system entry point
def legacy_api_handler(request_data: Dict[str, Any]) -> Dict[str, Any]:
    """Main API handler - legacy system entry point."""
    method = request_data.get("method", "GET")
    path = request_data.get("path", "/")
    headers = request_data.get("headers", {})
    body = request_data.get("body", {})
    
    endpoints = LegacyEndpoints()
    return endpoints.handle_request(method, path, headers, body)

