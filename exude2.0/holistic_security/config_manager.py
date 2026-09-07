"""Configuration Management - No Hardcoded Values."""

import logging
import os
import json
from typing import Dict, Any, Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class ConfigManager:
    """Configuration management - externalized, validated."""
    
    def __init__(self, config_file: str = None, environment: str = None):
        """Initialize configuration manager.
        
        Args:
            config_file: Path to config file
            environment: Environment name (dev, staging, prod)
        """
        self.environment = environment or os.getenv("ENVIRONMENT", "development")
        self.config_file = config_file or f"config/{self.environment}.json"
        self.config = {}
        self.load_config()
    
    def load_config(self):
        """Load configuration from file and environment."""
        # Load from file if exists
        if Path(self.config_file).exists():
            try:
                with open(self.config_file, 'r') as f:
                    self.config = json.load(f)
                logger.info(f"Loaded config from {self.config_file}")
            except Exception as e:
                logger.error(f"Failed to load config file: {e}")
        
        # Override with environment variables
        self._load_from_environment()
        
        # Validate configuration
        self.validate_config()
    
    def _load_from_environment(self):
        """Load configuration from environment variables."""
        # Common environment variables
        env_mappings = {
            "LLM_MODEL": "llm.model",
            "LLM_BASE_URL": "llm.base_url",
            "NEO4J_URI": "neo4j.uri",
            "NEO4J_USER": "neo4j.user",
            "NEO4J_PASSWORD": "neo4j.password",
            "MILVUS_HOST": "milvus.host",
            "MILVUS_PORT": "milvus.port",
            "AZURE_WORKSPACE_ID": "azure.workspace_id",
            "CACHE_TTL_HOURS": "cache.ttl_hours",
            "LOG_LEVEL": "logging.level"
        }
        
        for env_var, config_path in env_mappings.items():
            value = os.getenv(env_var)
            if value:
                self._set_nested_config(config_path, value)
    
    def _set_nested_config(self, path: str, value: Any):
        """Set nested configuration value."""
        keys = path.split('.')
        current = self.config
        
        for key in keys[:-1]:
            if key not in current:
                current[key] = {}
            current = current[key]
        
        current[keys[-1]] = value
    
    def get_config(self, key: str, default: Any = None) -> Any:
        """Get configuration value.
        
        Args:
            key: Configuration key (supports dot notation, e.g., "llm.model")
            default: Default value if not found
        
        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        current = self.config
        
        for k in keys:
            if isinstance(current, dict) and k in current:
                current = current[k]
            else:
                return default
        
        return current
    
    def validate_config(self):
        """Validate configuration."""
        required_keys = [
            "llm.model",
            "llm.base_url",
            "neo4j.uri"
        ]
        
        missing = []
        for key in required_keys:
            if self.get_config(key) is None:
                missing.append(key)
        
        if missing:
            logger.warning(f"Missing required config keys: {missing}")
            # Don't fail, but warn
    
    def get_llm_config(self) -> Dict[str, Any]:
        """Get LLM configuration."""
        return {
            "model": self.get_config("llm.model", "llama3.1:8b"),
            "base_url": self.get_config("llm.base_url", "http://localhost:11434"),
            "api_type": self.get_config("llm.api_type", "open_ai"),
            "api_key": self.get_config("llm.api_key", "ollama"),
            "temperature": self.get_config("llm.temperature", 0.0),
            "max_tokens": self.get_config("llm.max_tokens", 2048),
            "timeout": self.get_config("llm.timeout", 300)
        }
    
    def get_neo4j_config(self) -> Dict[str, Any]:
        """Get Neo4j configuration."""
        return {
            "uri": self.get_config("neo4j.uri"),
            "user": self.get_config("neo4j.user", "neo4j"),
            "password": self.get_config("neo4j.password")
        }
    
    def get_milvus_config(self) -> Dict[str, Any]:
        """Get Milvus configuration."""
        return {
            "host": self.get_config("milvus.host", "localhost"),
            "port": self.get_config("milvus.port", 19530)
        }
    
    def get_azure_config(self) -> Dict[str, Any]:
        """Get Azure configuration."""
        return {
            "workspace_id": self.get_config("azure.workspace_id"),
            "subscription_id": self.get_config("azure.subscription_id")
        }
    
    def get_cache_config(self) -> Dict[str, Any]:
        """Get cache configuration."""
        return {
            "ttl_hours": self.get_config("cache.ttl_hours", 6),
            "l1_ttl_minutes": self.get_config("cache.l1_ttl_minutes", 5),
            "redis_enabled": self.get_config("cache.redis_enabled", False),
            "redis_host": self.get_config("cache.redis_host", "localhost"),
            "redis_port": self.get_config("cache.redis_port", 6379)
        }



