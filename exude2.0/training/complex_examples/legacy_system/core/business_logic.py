"""Legacy Business Logic Module - Complex financial transactions with nuanced vulnerabilities.

DESIGN: Legacy financial system with complex business rules, race conditions, and subtle logic flaws.
"""

import threading
import time
from typing import Dict, Any, List
from decimal import Decimal

# Legacy system: no modern libraries, must use basic Python
class LegacyAccount:
    """Legacy account with complex business logic."""
    
    def __init__(self, account_id: str, initial_balance: Decimal):
        self.account_id = account_id
        self.balance = initial_balance  # VULNERABILITY 19: No locking (Line 12)
        self.transactions = []  # Transaction history
        self.lock = threading.Lock()  # Added but not always used
    
    def deposit(self, amount: Decimal, transaction_id: str = None) -> Dict[str, Any]:
        """Deposit funds - complex business logic with race conditions.
        
        VULNERABILITY 19: Race condition (Line 20)
        VULNERABILITY 20: Negative amount accepted (Line 25)
        VULNERABILITY 21: No transaction validation (Line 30)
        """
        # VULNERABILITY 19: Race condition - balance check and update not atomic
        if amount < 0:
            # VULNERABILITY 20: Negative deposits allowed (withdrawal via deposit)
            # Legacy system allows this for "refunds"
            pass
        
        # VULNERABILITY 19: Not using lock - race condition
        old_balance = self.balance
        self.balance += amount  # Not atomic
        
        # VULNERABILITY 21: Transaction ID not validated for duplicates
        transaction = {
            "id": transaction_id or f"TXN-{int(time.time())}",
            "type": "deposit",
            "amount": float(amount),
            "balance_after": float(self.balance),
            "timestamp": time.time()
        }
        self.transactions.append(transaction)
        
        return {"success": True, "new_balance": float(self.balance), "transaction": transaction}
    
    def withdraw(self, amount: Decimal, transaction_id: str = None) -> Dict[str, Any]:
        """Withdraw funds - complex authorization logic.
        
        VULNERABILITY 22: Double spending (Line 50)
        VULNERABILITY 23: Negative balance allowed (Line 55)
        VULNERABILITY 24: Business logic bypass (Line 60)
        """
        # VULNERABILITY 19: Race condition - check and update not atomic
        if amount < 0:
            # VULNERABILITY 24: Negative withdrawal = deposit (bypass)
            return self.deposit(-amount, transaction_id)
        
        # VULNERABILITY 22: No duplicate transaction check
        # Same transaction_id can be used multiple times
        
        # VULNERABILITY 23: Negative balance allowed (legacy overdraft)
        # Business rule: allow up to -1000
        if self.balance - amount < -1000:
            return {"success": False, "error": "Insufficient funds"}
        
        # VULNERABILITY 19: Not atomic
        old_balance = self.balance
        self.balance -= amount
        
        transaction = {
            "id": transaction_id or f"TXN-{int(time.time())}",
            "type": "withdrawal",
            "amount": float(amount),
            "balance_after": float(self.balance),
            "timestamp": time.time()
        }
        self.transactions.append(transaction)
        
        return {"success": True, "new_balance": float(self.balance), "transaction": transaction}
    
    def transfer(self, to_account: 'LegacyAccount', amount: Decimal, transaction_id: str = None) -> Dict[str, Any]:
        """Transfer funds - complex two-phase logic.
        
        VULNERABILITY 25: Partial completion (Line 85)
        VULNERABILITY 26: Transaction ordering (Line 90)
        """
        # VULNERABILITY 25: Not atomic - can fail after debit, before credit
        # Withdraw from this account
        withdraw_result = self.withdraw(amount, transaction_id)
        if not withdraw_result.get("success"):
            return withdraw_result
        
        # VULNERABILITY 25: If this fails, money is lost
        deposit_result = to_account.deposit(amount, transaction_id)
        if not deposit_result.get("success"):
            # VULNERABILITY 25: Money already withdrawn, but deposit failed
            # No rollback mechanism
            return {"success": False, "error": "Transfer failed after debit"}
        
        # VULNERABILITY 26: Transaction ordering not enforced
        # Can create inconsistent state
        
        return {"success": True, "from_balance": float(self.balance), "to_balance": float(to_account.balance)}


class LegacyPaymentProcessor:
    """Legacy payment processor with complex business rules."""
    
    def __init__(self):
        self.accounts = {}  # account_id -> LegacyAccount
        self.pending_payments = {}  # payment_id -> payment_data
        self.processed_payments = set()  # Track processed payments
    
    def create_payment(self, from_account_id: str, to_account_id: str, amount: Decimal, 
                      payment_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create payment - complex validation logic.
        
        VULNERABILITY 27: Price manipulation (Line 125)
        VULNERABILITY 28: Client-controlled currency (Line 130)
        VULNERABILITY 29: Business logic bypass (Line 135)
        """
        # VULNERABILITY 27: Amount from client, not validated against actual price
        client_amount = payment_data.get("amount", amount)
        # Legacy system trusts client amount
        actual_amount = client_amount  # No server-side price lookup
        
        # VULNERABILITY 28: Currency from client
        currency = payment_data.get("currency", "USD")
        # No validation - can use "USD" for 1:1 conversion even if should be different
        
        # VULNERABILITY 29: Can bypass business rules via payment_data
        if payment_data.get("bypass_validation") == "legacy_admin_key_123":
            # Legacy backdoor for "admin" operations
            actual_amount = payment_data.get("override_amount", actual_amount)
        
        payment_id = f"PAY-{int(time.time())}"
        self.pending_payments[payment_id] = {
            "from": from_account_id,
            "to": to_account_id,
            "amount": float(actual_amount),
            "currency": currency,
            "data": payment_data,
            "created": time.time()
        }
        
        return {"payment_id": payment_id, "amount": float(actual_amount)}
    
    def process_payment(self, payment_id: str) -> Dict[str, Any]:
        """Process payment - complex state machine.
        
        VULNERABILITY 30: Replay attack (Line 155)
        VULNERABILITY 31: State manipulation (Line 160)
        """
        if payment_id in self.processed_payments:
            # VULNERABILITY 30: Check exists but can be bypassed via race condition
            return {"error": "Payment already processed"}
        
        if payment_id not in self.pending_payments:
            return {"error": "Payment not found"}
        
        payment = self.pending_payments[payment_id]
        
        # VULNERABILITY 31: State can be modified between check and process
        # Client can modify pending_payments if they have access
        
        from_account = self.accounts.get(payment["from"])
        to_account = self.accounts.get(payment["to"])
        
        if not from_account or not to_account:
            return {"error": "Account not found"}
        
        # Process transfer
        result = from_account.transfer(to_account, Decimal(str(payment["amount"])), payment_id)
        
        if result.get("success"):
            # VULNERABILITY 30: Race condition - multiple threads can process same payment
            self.processed_payments.add(payment_id)
            del self.pending_payments[payment_id]
        
        return result
    
    def refund_payment(self, payment_id: str, refund_amount: Decimal = None) -> Dict[str, Any]:
        """Refund payment - complex business logic.
        
        VULNERABILITY 32: Refund more than paid (Line 185)
        VULNERABILITY 33: Multiple refunds (Line 190)
        VULNERABILITY 34: Negative refunds (Line 195)
        """
        if payment_id not in self.processed_payments:
            return {"error": "Payment not found or not processed"}
        
        # VULNERABILITY 32: Refund amount from client, not validated
        if refund_amount is None:
            # Get original amount (but client can provide different)
            original_payment = self.processed_payments.get(payment_id, {})
            refund_amount = Decimal(str(original_payment.get("amount", 0)))
        else:
            # VULNERABILITY 32: Client can request refund > original payment
            # No validation against original amount
        
        # VULNERABILITY 33: No check if already refunded
        # Can refund multiple times
        
        # VULNERABILITY 34: Negative refund = charge
        # Legacy system allows this
        
        # Find accounts (simplified)
        # In real system, would look up from payment record
        return {"success": True, "refund_amount": float(refund_amount), "message": "Refund processed"}


class LegacyWorkflow:
    """Legacy workflow system with complex state management."""
    
    def __init__(self):
        self.workflows = {}  # workflow_id -> workflow_state
        self.steps = {}  # step_id -> step_data
    
    def create_workflow(self, workflow_type: str, initial_data: Dict[str, Any]) -> str:
        """Create workflow - complex initialization.
        
        VULNERABILITY 35: Client-controlled workflow type (Line 220)
        VULNERABILITY 36: Workflow bypass (Line 225)
        """
        workflow_id = f"WF-{int(time.time())}"
        
        # VULNERABILITY 35: Workflow type from client
        # Can create unauthorized workflow types
        workflow_config = self._get_workflow_config(workflow_type)
        
        # VULNERABILITY 36: Can skip steps via initial_data
        if initial_data.get("skip_steps"):
            # Legacy bypass mechanism
            workflow_config["steps"] = []  # Skip all steps
        
        self.workflows[workflow_id] = {
            "type": workflow_type,
            "state": "initialized",
            "data": initial_data,
            "config": workflow_config,
            "current_step": 0
        }
        
        return workflow_id
    
    def advance_workflow(self, workflow_id: str, step_data: Dict[str, Any]) -> Dict[str, Any]:
        """Advance workflow - complex state transitions.
        
        VULNERABILITY 37: Step skipping (Line 250)
        VULNERABILITY 38: State manipulation (Line 255)
        VULNERABILITY 39: Time-based bypass (Line 260)
        """
        if workflow_id not in self.workflows:
            return {"error": "Workflow not found"}
        
        workflow = self.workflows[workflow_id]
        
        # VULNERABILITY 37: Can skip steps via step_data
        target_step = step_data.get("target_step", workflow["current_step"] + 1)
        if target_step > workflow["current_step"]:
            # Can jump ahead
            workflow["current_step"] = target_step
        
        # VULNERABILITY 38: State can be modified directly
        if "state" in step_data:
            workflow["state"] = step_data["state"]  # Client-controlled
        
        # VULNERABILITY 39: Time-based validation can be bypassed
        # Legacy system checks if enough time passed, but client controls time
        if step_data.get("force_advance"):
            # Bypass time checks
            workflow["current_step"] = len(workflow["config"]["steps"])
        
        return {"success": True, "current_step": workflow["current_step"], "state": workflow["state"]}
    
    def _get_workflow_config(self, workflow_type: str) -> Dict[str, Any]:
        """Get workflow configuration."""
        # Simplified - would load from config
        return {
            "steps": ["validate", "approve", "execute"],
            "required_time_between_steps": 3600  # 1 hour
        }

