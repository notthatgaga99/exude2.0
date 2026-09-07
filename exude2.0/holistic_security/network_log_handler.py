"""Unified Network Log Handler - Handles all network log types."""

import logging
from typing import Dict, Any, List, Optional
from abc import ABC, abstractmethod
from datetime import datetime

logger = logging.getLogger(__name__)


class LogParser(ABC):
    """Base class for log parsers."""
    
    @abstractmethod
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse log data into standardized format."""
        pass
    
    @abstractmethod
    def get_log_type(self) -> str:
        """Get log type identifier."""
        pass


class AZFWNetworkRuleParser(LogParser):
    """Parse Azure Firewall Network Rule logs."""
    
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse AZFWNetworkRule log."""
        return {
            "log_type": "azfw_network_rule",
            "timestamp": log_data.get("TimeGenerated"),
            "source_ip": log_data.get("SourceIP"),
            "destination_ip": log_data.get("DestinationIP"),
            "source_port": log_data.get("SourcePort"),
            "destination_port": log_data.get("DestinationPort"),
            "protocol": log_data.get("Protocol"),
            "action": log_data.get("Action"),  # Allow, Deny
            "rule_name": log_data.get("RuleName"),
            "policy": log_data.get("Policy"),
            "resource_group": log_data.get("ResourceGroup"),
            "raw": log_data
        }
    
    def get_log_type(self) -> str:
        return "azfw_network_rule"


class AZFWApplicationRuleParser(LogParser):
    """Parse Azure Firewall Application Rule logs."""
    
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse AZFWApplicationRule log."""
        return {
            "log_type": "azfw_application_rule",
            "timestamp": log_data.get("TimeGenerated"),
            "source_ip": log_data.get("SourceIP"),
            "destination_fqdn": log_data.get("DestinationFQDN"),
            "destination_ip": log_data.get("DestinationIP"),
            "action": log_data.get("Action"),
            "rule_name": log_data.get("RuleName"),
            "policy": log_data.get("Policy"),
            "target_url": log_data.get("TargetUrl"),
            "user_agent": log_data.get("UserAgent"),
            "raw": log_data
        }
    
    def get_log_type(self) -> str:
        return "azfw_application_rule"


class AZFWThreatIntelParser(LogParser):
    """Parse Azure Firewall Threat Intelligence logs."""
    
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse AZFWThreatIntel log."""
        return {
            "log_type": "azfw_threat_intel",
            "timestamp": log_data.get("TimeGenerated"),
            "source_ip": log_data.get("SourceIP"),
            "destination_ip": log_data.get("DestinationIP"),
            "threat_type": log_data.get("ThreatType"),
            "threat_category": log_data.get("ThreatCategory"),
            "severity": log_data.get("Severity"),
            "action": log_data.get("Action"),
            "rule_name": log_data.get("RuleName"),
            "raw": log_data
        }
    
    def get_log_type(self) -> str:
        return "azfw_threat_intel"


class ApplicationGatewayAccessParser(LogParser):
    """Parse Application Gateway Access logs."""
    
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse ApplicationGatewayAccessLog."""
        return {
            "log_type": "application_gateway_access",
            "timestamp": log_data.get("TimeGenerated"),
            "source_ip": log_data.get("SourceIP"),
            "request_method": log_data.get("RequestMethod"),
            "request_uri": log_data.get("RequestUri"),
            "status_code": log_data.get("StatusCode"),
            "response_size": log_data.get("ResponseSize"),
            "user_agent": log_data.get("UserAgent"),
            "raw": log_data
        }
    
    def get_log_type(self) -> str:
        return "application_gateway_access"


class ApplicationGatewayFirewallParser(LogParser):
    """Parse Application Gateway WAF logs."""
    
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse ApplicationGatewayFirewallLog."""
        return {
            "log_type": "application_gateway_firewall",
            "timestamp": log_data.get("TimeGenerated"),
            "source_ip": log_data.get("SourceIP"),
            "request_method": log_data.get("RequestMethod"),
            "request_uri": log_data.get("RequestUri"),
            "rule_id": log_data.get("RuleId"),
            "rule_name": log_data.get("RuleName"),
            "action": log_data.get("Action"),  # Block, Allow
            "severity": log_data.get("Severity"),
            "raw": log_data
        }
    
    def get_log_type(self) -> str:
        return "application_gateway_firewall"


class GenericFirewallParser(LogParser):
    """Parse generic firewall logs."""
    
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse generic firewall log."""
        # Try to map common field names
        return {
            "log_type": "generic_firewall",
            "timestamp": log_data.get("timestamp") or log_data.get("TimeGenerated") or log_data.get("time"),
            "source_ip": log_data.get("source_ip") or log_data.get("SourceIP") or log_data.get("src_ip"),
            "destination_ip": log_data.get("destination_ip") or log_data.get("DestinationIP") or log_data.get("dst_ip"),
            "source_port": log_data.get("source_port") or log_data.get("SourcePort") or log_data.get("src_port"),
            "destination_port": log_data.get("destination_port") or log_data.get("DestinationPort") or log_data.get("dst_port"),
            "protocol": log_data.get("protocol") or log_data.get("Protocol"),
            "action": log_data.get("action") or log_data.get("Action"),
            "rule_name": log_data.get("rule_name") or log_data.get("RuleName"),
            "raw": log_data
        }
    
    def get_log_type(self) -> str:
        return "generic_firewall"


class AzureFrontDoorAccessLogParser(LogParser):
    """Parse Azure Front Door Access Logs."""
    
    def parse(self, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse Azure Front Door access log."""
        # Handle both field name formats
        time_generated = log_data.get("TimeGenerated [UTC]") or log_data.get("TimeGenerated")
        source_ip = log_data.get("SourceIP") or log_data.get("clientIp_s")
        request_uri = log_data.get("requestUri_s")
        http_status = log_data.get("httpStatusCode_d")
        
        # Determine if WAF blocked
        waf_action = log_data.get("action_s")
        is_waf_blocked = (
            waf_action == "Block" or 
            http_status == 403 or
            (waf_action and waf_action.lower() in ["block", "deny"])
        )
        
        return {
            "log_type": "azure_frontdoor_access",
            "timestamp": time_generated,
            "source_ip": source_ip,
            "request_uri": request_uri,
            "http_method": log_data.get("httpMethod_s"),
            "http_status": http_status,
            "routing_rule": log_data.get("routingRuleName_s"),
            "backend_hostname": log_data.get("backendHostname_s"),
            "backend_pool": log_data.get("backendPoolName_s"),
            "backend_setting": log_data.get("backendSettingName_s"),
            "time_taken": log_data.get("timeTaken_s"),
            "request_bytes": log_data.get("requestBytes_s"),
            "response_bytes": log_data.get("responseBytes_s"),
            "ssl_protocol": log_data.get("sslProtocol_s"),
            "user_agent": log_data.get("userAgent_s"),
            "cache_status": log_data.get("cacheStatus_s"),
            "pop_location": log_data.get("pop_s"),
            "http_status_details": log_data.get("httpStatusDetails_s"),
            # WAF fields (if present)
            "waf_policy_id": log_data.get("WAFPolicyID_s"),
            "waf_action": waf_action,
            "waf_rule_id": log_data.get("ruleId_s"),
            "waf_rule_set": log_data.get("ruleSetType_s"),
            "waf_rule_set_version": log_data.get("ruleSetVersion_s"),
            "waf_message": log_data.get("details_msg_s") or log_data.get("details_message_s"),
            "waf_matches": log_data.get("details_matches_s"),
            "waf_evaluation_time": log_data.get("WAFEvaluationTime_s"),
            "waf_mode": log_data.get("WAFMode_s"),
            "is_waf_blocked": is_waf_blocked,
            "is_waf_enabled": bool(log_data.get("WAFPolicyID_s")),
            "raw": log_data
        }
    
    def get_log_type(self) -> str:
        return "azure_frontdoor_access"


class NetworkLogHandler:
    """Unified interface for all network log types."""
    
    def __init__(self):
        """Initialize network log handler."""
        self.parsers = {
            "azfw_network_rule": AZFWNetworkRuleParser(),
            "azfw_application_rule": AZFWApplicationRuleParser(),
            "azfw_threat_intel": AZFWThreatIntelParser(),
            "application_gateway_access": ApplicationGatewayAccessParser(),
            "application_gateway_firewall": ApplicationGatewayFirewallParser(),
            "azure_frontdoor_access": AzureFrontDoorAccessLogParser(),
            "generic_firewall": GenericFirewallParser()
        }
        
        logger.info(f"Network log handler initialized with {len(self.parsers)} parsers")
    
    def register_parser(self, log_type: str, parser: LogParser):
        """Register a custom parser.
        
        Args:
            log_type: Log type identifier
            parser: Parser instance
        """
        self.parsers[log_type] = parser
        logger.info(f"Registered parser for log type: {log_type}")
    
    def parse_log(self, log_type: str, log_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse log based on type with validation.
        
        Args:
            log_type: Type of log
            log_data: Raw log data
        
        Returns:
            Parsed log in standardized format
        
        Raises:
            ValueError: If log type is unknown and no generic parser available
            KeyError: If required fields are missing (for strict parsing)
        """
        # Validate input
        if not isinstance(log_data, dict):
            raise ValueError(f"log_data must be a dictionary, got {type(log_data)}")
        
        if not log_data:
            logger.warning("Empty log data provided")
            return {"log_type": log_type, "raw": log_data, "error": "empty_data"}
        
        parser = self.parsers.get(log_type)
        if not parser:
            # Try generic parser
            parser = self.parsers.get("generic_firewall")
            if not parser:
                raise ValueError(f"Unknown log type: {log_type} and no generic parser")
            logger.warning(f"Using generic parser for log type: {log_type}")
        
        try:
            parsed = parser.parse(log_data)
            # Add metadata
            parsed["_metadata"] = {
                "parsed_at": datetime.now().isoformat(),
                "parser_type": parser.get_log_type(),
                "original_keys": list(log_data.keys())
            }
            return parsed
        except KeyError as e:
            logger.warning(f"Missing field in log: {e}. Using defaults.")
            # Try to parse with defaults
            try:
                parsed = parser.parse(log_data)
                parsed["_metadata"] = {
                    "parsed_at": datetime.now().isoformat(),
                    "parser_type": parser.get_log_type(),
                    "missing_fields": [str(e)],
                    "used_defaults": True
                }
                return parsed
            except Exception as e2:
                logger.error(f"Error parsing log even with defaults: {e2}")
                return {
                    "log_type": log_type,
                    "raw": log_data,
                    "error": str(e2),
                    "_metadata": {
                        "parsed_at": datetime.now().isoformat(),
                        "parser_type": parser.get_log_type(),
                        "parse_failed": True
                    }
                }
        except Exception as e:
            logger.error(f"Error parsing log: {e}")
            # Return error log instead of raising
            return {
                "log_type": log_type,
                "raw": log_data,
                "error": str(e),
                "_metadata": {
                    "parsed_at": datetime.now().isoformat(),
                    "parse_failed": True
                }
            }
    
    def parse_logs(self, log_type: str, logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Parse multiple logs.
        
        Args:
            log_type: Type of logs
            logs: List of raw log data
        
        Returns:
            List of parsed logs
        """
        parsed_logs = []
        for log in logs:
            try:
                parsed = self.parse_log(log_type, log)
                parsed_logs.append(parsed)
            except Exception as e:
                logger.warning(f"Skipping log due to error: {e}")
                continue
        
        return parsed_logs
    
    def detect_log_type(self, log_data: Dict[str, Any]) -> Optional[str]:
        """Auto-detect log type from data.
        
        Args:
            log_data: Raw log data
        
        Returns:
            Detected log type or None
        """
        # Check for Azure-specific fields
        if "TimeGenerated" in log_data or "TimeGenerated [UTC]" in log_data:
            # Check for Front Door logs first (Category field)
            if log_data.get("Category") == "FrontdoorAccessLog":
                return "azure_frontdoor_access"
            elif "requestUri_s" in log_data or "routingRuleName_s" in log_data:
                return "azure_frontdoor_access"
            elif "SourceIP" in log_data and "DestinationIP" in log_data:
                if "ThreatType" in log_data or "ThreatCategory" in log_data:
                    return "azfw_threat_intel"
                elif "DestinationFQDN" in log_data:
                    return "azfw_application_rule"
                else:
                    return "azfw_network_rule"
            elif "RequestUri" in log_data or "requestUri_s" in log_data:
                if "RuleId" in log_data or "ruleId_s" in log_data or "RuleName" in log_data:
                    return "application_gateway_firewall"
                else:
                    return "application_gateway_access"
        
        # Check for generic fields
        if "source_ip" in log_data or "SourceIP" in log_data:
            return "generic_firewall"
        
        return None
    
    def get_supported_types(self) -> List[str]:
        """Get list of supported log types."""
        return list(self.parsers.keys())

