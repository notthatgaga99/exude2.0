"""Service Orchestrator - Complex microservices integration with nuanced vulnerabilities.

DESIGN: Complex service orchestration with inter-service communication, state management,
and distributed transaction handling. Includes: service mesh vulnerabilities, distributed
state issues, transaction coordination flaws.
"""

import json
import time
import threading
from typing import Dict, Any, List, Optional, Callable
from collections import defaultdict
import hashlib

class ServiceOrchestrator:
    """Orchestrates multiple microservices with complex state management."""
    
    def __init__(self):
        self.services = {}  # service_name -> ServiceClient
        self.active_transactions = {}  # transaction_id -> TransactionState
        self.service_registry = {}  # VULNERABILITY 147: Service registry poisoning (Line 15)
        self.circuit_breakers = {}  # VULNERABILITY 148: Circuit breaker bypass (Line 16)
        self.distributed_state = {}  # VULNERABILITY 149: Distributed state inconsistency (Line 17)
        self.event_log = []  # VULNERABILITY 150: Event log injection (Line 18)
    
    def register_service(self, service_name: str, endpoint: str, metadata: Dict[str, Any]) -> bool:
        """Register service - vulnerable to registry poisoning.
        
        VULNERABILITY 147: Service registry poisoning (Line 25)
        VULNERABILITY 151: Endpoint manipulation (Line 30)
        VULNERABILITY 152: Metadata injection (Line 35)
        """
        # VULNERABILITY 147: No validation of service registration
        # Malicious services can be registered
        
        # VULNERABILITY 151: Endpoint can be manipulated
        # Can point to malicious service
        
        # VULNERABILITY 152: Metadata can contain injection
        # Metadata used in service calls without sanitization
        
        self.service_registry[service_name] = {
            "endpoint": endpoint,
            "metadata": metadata,
            "registered_at": time.time()
        }
        
        return True
    
    def orchestrate_transaction(self, transaction_type: str, services: List[str], 
                               data: Dict[str, Any]) -> Dict[str, Any]:
        """Orchestrate distributed transaction - complex two-phase commit.
        
        VULNERABILITY 153: Distributed transaction inconsistency (Line 50)
        VULNERABILITY 154: Partial commit (Line 55)
        VULNERABILITY 155: Transaction ordering (Line 60)
        VULNERABILITY 156: Service call injection (Line 65)
        """
        transaction_id = f"TXN-{int(time.time())}"
        
        # VULNERABILITY 156: Service names from user input
        # Can inject malicious service names
        
        # Phase 1: Prepare
        prepared_services = []
        for service_name in services:
            # VULNERABILITY 156: Service name injection
            service = self.services.get(service_name)
            if not service:
                # VULNERABILITY 147: Service from registry (can be poisoned)
                service_info = self.service_registry.get(service_name)
                if service_info:
                    # VULNERABILITY 151: Call potentially malicious endpoint
                    service = ServiceClient(service_info["endpoint"])
            
            # VULNERABILITY 153: Prepare phase not atomic
            prepare_result = service.prepare(transaction_id, data)
            if prepare_result.get("status") == "prepared":
                prepared_services.append(service_name)
            else:
                # VULNERABILITY 154: Partial prepare - some services prepared, some not
                # No rollback of prepared services
                return {"status": "failed", "transaction_id": transaction_id}
        
        # Phase 2: Commit
        committed_services = []
        for service_name in prepared_services:
            service = self.services.get(service_name)
            # VULNERABILITY 153: Commit phase not atomic
            commit_result = service.commit(transaction_id)
            if commit_result.get("status") == "committed":
                committed_services.append(service_name)
            else:
                # VULNERABILITY 154: Partial commit - some committed, some not
                # No rollback mechanism
                return {"status": "partial_commit", "transaction_id": transaction_id}
        
        # VULNERABILITY 155: Transaction ordering not enforced
        # Can create inconsistent state
        
        return {"status": "committed", "transaction_id": transaction_id, "services": committed_services}
    
    def call_service(self, service_name: str, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Call service - vulnerable to injection and manipulation.
        
        VULNERABILITY 157: Service method injection (Line 100)
        VULNERABILITY 158: Parameter injection (Line 105)
        VULNERABILITY 159: Service endpoint manipulation (Line 110)
        """
        # VULNERABILITY 157: Method name from user input
        # Can call arbitrary methods
        
        # VULNERABILITY 159: Service endpoint can be manipulated
        service_info = self.service_registry.get(service_name)
        if not service_info:
            return {"error": "Service not found"}
        
        endpoint = service_info["endpoint"]
        
        # VULNERABILITY 158: Parameters directly passed
        # Can inject malicious parameters
        
        # VULNERABILITY 148: Circuit breaker can be bypassed
        if service_name in self.circuit_breakers:
            breaker = self.circuit_breakers[service_name]
            if breaker.get("state") == "open":
                # But can be bypassed by using different service name
                pass
        
        # Simulate service call
        service = ServiceClient(endpoint)
        result = service.call(method, params)
        
        # VULNERABILITY 150: Log event without sanitization
        self.event_log.append({
            "service": service_name,
            "method": method,
            "params": params,  # May contain sensitive data
            "result": result,
            "timestamp": time.time()
        })
        
        return result
    
    def manage_distributed_state(self, key: str, value: Any, operation: str = "set") -> Dict[str, Any]:
        """Manage distributed state - vulnerable to inconsistency.
        
        VULNERABILITY 149: Distributed state inconsistency (Line 140)
        VULNERABILITY 160: Race condition in state (Line 145)
        VULNERABILITY 161: State key manipulation (Line 150)
        """
        # VULNERABILITY 161: Key can be manipulated
        # Can access/modify any state key
        
        # VULNERABILITY 160: Race condition
        # Multiple services can modify state simultaneously
        
        if operation == "set":
            # VULNERABILITY 149: Not atomic across services
            old_value = self.distributed_state.get(key)
            self.distributed_state[key] = value
            
            # VULNERABILITY 149: State not synchronized
            # Different services may have different state
            
            return {"status": "set", "key": key, "old_value": old_value}
        
        elif operation == "get":
            # VULNERABILITY 149: May return stale state
            return {"status": "get", "key": key, "value": self.distributed_state.get(key)}
        
        return {"error": "Unknown operation"}


class ServiceClient:
    """Client for calling microservices."""
    
    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self.timeout = 30  # VULNERABILITY 162: Timeout manipulation (Line 175)
    
    def call(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Call service method - vulnerable to injection."""
        # Simulate service call
        return {"status": "success", "method": method, "result": "simulated"}
    
    def prepare(self, transaction_id: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Prepare for transaction."""
        return {"status": "prepared", "transaction_id": transaction_id}
    
    def commit(self, transaction_id: str) -> Dict[str, Any]:
        """Commit transaction."""
        return {"status": "committed", "transaction_id": transaction_id}


class EventDrivenOrchestrator:
    """Event-driven service orchestration with vulnerabilities."""
    
    def __init__(self):
        self.event_handlers = {}  # event_type -> [handlers]
        self.event_queue = []  # VULNERABILITY 163: Event queue poisoning (Line 200)
        self.event_history = []  # VULNERABILITY 164: Event history leakage (Line 201)
    
    def subscribe(self, event_type: str, handler: Callable) -> bool:
        """Subscribe to events - vulnerable to handler injection.
        
        VULNERABILITY 165: Handler injection (Line 210)
        VULNERABILITY 166: Event type manipulation (Line 215)
        """
        # VULNERABILITY 166: Event type from user input
        # Can subscribe to any event type
        
        # VULNERABILITY 165: Handler can be malicious
        # No validation of handler function
        
        if event_type not in self.event_handlers:
            self.event_handlers[event_type] = []
        
        self.event_handlers[event_type].append(handler)
        return True
    
    def publish_event(self, event_type: str, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Publish event - vulnerable to injection.
        
        VULNERABILITY 163: Event queue poisoning (Line 225)
        VULNERABILITY 167: Event data injection (Line 230)
        VULNERABILITY 168: Event ordering manipulation (Line 235)
        """
        # VULNERABILITY 163: Events added to queue without validation
        # Malicious events can poison queue
        
        # VULNERABILITY 167: Event data can contain injection
        # Data passed to handlers without sanitization
        
        event = {
            "type": event_type,
            "data": event_data,
            "timestamp": time.time(),
            "id": hashlib.md5(f"{event_type}{time.time()}".encode()).hexdigest()
        }
        
        # VULNERABILITY 163: Add to queue
        self.event_queue.append(event)
        
        # VULNERABILITY 164: Store in history
        self.event_history.append(event)
        
        # VULNERABILITY 168: Event ordering can be manipulated
        # Events processed in order, but can be crafted to exploit ordering
        
        # Process event
        if event_type in self.event_handlers:
            for handler in self.event_handlers[event_type]:
                # VULNERABILITY 165: Call handler (can be malicious)
                try:
                    handler(event_data)
                except Exception as e:
                    # Error handling leaks information
                    pass
        
        return {"status": "published", "event_id": event["id"]}
    
    def get_event_history(self, event_type: str = None) -> List[Dict[str, Any]]:
        """Get event history - information disclosure.
        
        VULNERABILITY 164: Event history leakage (Line 260)
        VULNERABILITY 169: Unauthorized access (Line 265)
        """
        # VULNERABILITY 169: No authorization check
        # Any user can access event history
        
        # VULNERABILITY 164: Returns all events, including sensitive data
        if event_type:
            return [e for e in self.event_history if e["type"] == event_type]
        
        return self.event_history


class ServiceMesh:
    """Service mesh with security vulnerabilities."""
    
    def __init__(self):
        self.service_policies = {}  # VULNERABILITY 170: Policy bypass (Line 285)
        self.traffic_routing = {}  # VULNERABILITY 171: Traffic manipulation (Line 286)
        self.mtls_certs = {}  # VULNERABILITY 172: Certificate management issues (Line 287)
    
    def apply_policy(self, service_name: str, policy: Dict[str, Any]) -> bool:
        """Apply security policy - vulnerable to bypass.
        
        VULNERABILITY 170: Policy bypass (Line 295)
        VULNERABILITY 173: Policy injection (Line 300)
        """
        # VULNERABILITY 173: Policy can contain injection
        # Policy rules executed without validation
        
        # VULNERABILITY 170: Policy can be bypassed
        # Services can ignore policies
        
        self.service_policies[service_name] = policy
        return True
    
    def route_traffic(self, service_name: str, destination: str, 
                     routing_rules: Dict[str, Any]) -> Dict[str, Any]:
        """Route traffic - vulnerable to manipulation.
        
        VULNERABILITY 171: Traffic manipulation (Line 315)
        VULNERABILITY 174: Routing rule injection (Line 320)
        """
        # VULNERABILITY 174: Routing rules from user input
        # Can inject malicious routing rules
        
        # VULNERABILITY 171: Traffic can be routed to malicious destination
        self.traffic_routing[service_name] = {
            "destination": destination,
            "rules": routing_rules
        }
        
        return {"status": "routed", "service": service_name, "destination": destination}
    
    def validate_mtls(self, service_name: str, certificate: str) -> bool:
        """Validate mTLS certificate - weak validation.
        
        VULNERABILITY 172: Certificate validation bypass (Line 335)
        VULNERABILITY 175: Certificate storage issues (Line 340)
        """
        # VULNERABILITY 172: Weak certificate validation
        # Can accept self-signed or expired certificates
        
        # VULNERABILITY 175: Certificates stored in memory
        # Can be extracted
        
        self.mtls_certs[service_name] = certificate
        return True  # Always accepts certificate

