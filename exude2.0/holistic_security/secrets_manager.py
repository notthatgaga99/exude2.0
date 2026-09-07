"""Secrets Management for Security System."""

import logging
from typing import Dict, Any, Optional
import os

logger = logging.getLogger(__name__)


class SecretsManager:
    """Secrets management - no hardcoded secrets."""
    
    def __init__(self, backend: str = "environment"):
        """Initialize secrets manager.
        
        Args:
            backend: Backend type ('environment', 'azure_keyvault', 'aws_secretsmanager')
        """
        self.backend = backend
        self.cache = {}  # Cache for secrets
    
    def get_secret(self, secret_name: str, default: Any = None) -> Optional[str]:
        """Get secret securely.
        
        Args:
            secret_name: Name of secret
            default: Default value if not found
        
        Returns:
            Secret value or default
        """
        # Check cache first
        if secret_name in self.cache:
            return self.cache[secret_name]
        
        # Get from backend
        secret_value = self._get_from_backend(secret_name)
        
        if secret_value:
            # Cache it
            self.cache[secret_name] = secret_value
            return secret_value
        
        if default is not None:
            return default
        
        raise ValueError(f"Secret not found: {secret_name}")
    
    def _get_from_backend(self, secret_name: str) -> Optional[str]:
        """Get secret from backend."""
        if self.backend == "environment":
            return os.getenv(secret_name)
        
        elif self.backend == "azure_keyvault":
            try:
                from azure.keyvault.secrets import SecretClient
                from azure.identity import DefaultAzureCredential
                
                # Initialize client (would be done once)
                if not hasattr(self, '_keyvault_client'):
                    vault_url = os.getenv("AZURE_KEY_VAULT_URL")
                    credential = DefaultAzureCredential()
                    self._keyvault_client = SecretClient(
                        vault_url=vault_url,
                        credential=credential
                    )
                
                secret = self._keyvault_client.get_secret(secret_name)
                return secret.value
                
            except ImportError:
                logger.error("Azure Key Vault library not installed")
                return None
            except Exception as e:
                logger.error(f"Failed to get secret from Key Vault: {e}")
                return None
        
        elif self.backend == "aws_secretsmanager":
            try:
                import boto3
                
                client = boto3.client('secretsmanager')
                response = client.get_secret_value(SecretId=secret_name)
                return response['SecretString']
                
            except ImportError:
                logger.error("boto3 not installed")
                return None
            except Exception as e:
                logger.error(f"Failed to get secret from Secrets Manager: {e}")
                return None
        
        return None
    
    def store_secret(self, secret_name: str, value: str):
        """Store secret securely.
        
        Args:
            secret_name: Name of secret
            value: Secret value
        """
        if self.backend == "environment":
            os.environ[secret_name] = value
            self.cache[secret_name] = value
        
        elif self.backend == "azure_keyvault":
            try:
                if not hasattr(self, '_keyvault_client'):
                    vault_url = os.getenv("AZURE_KEY_VAULT_URL")
                    credential = DefaultAzureCredential()
                    self._keyvault_client = SecretClient(
                        vault_url=vault_url,
                        credential=credential
                    )
                
                self._keyvault_client.set_secret(secret_name, value)
                self.cache[secret_name] = value
                
            except Exception as e:
                logger.error(f"Failed to store secret in Key Vault: {e}")
                raise
        
        elif self.backend == "aws_secretsmanager":
            try:
                import boto3
                
                client = boto3.client('secretsmanager')
                client.create_secret(
                    Name=secret_name,
                    SecretString=value
                )
                self.cache[secret_name] = value
                
            except Exception as e:
                logger.error(f"Failed to store secret in Secrets Manager: {e}")
                raise
    
    def rotate_secret(self, secret_name: str, new_value: str):
        """Rotate secret.
        
        Args:
            secret_name: Name of secret
            new_value: New secret value
        """
        # Store new value
        self.store_secret(secret_name, new_value)
        
        # Clear cache
        if secret_name in self.cache:
            del self.cache[secret_name]
        
        logger.info(f"Secret rotated: {secret_name}")
    
    def list_secrets(self) -> List[str]:
        """List all secret names (metadata only, not values).
        
        Returns:
            List of secret names
        """
        if self.backend == "environment":
            # Return environment variables that look like secrets
            return [k for k in os.environ.keys() 
                   if k.startswith("SECRET_") or k.startswith("API_KEY_")]
        
        elif self.backend == "azure_keyvault":
            try:
                if not hasattr(self, '_keyvault_client'):
                    vault_url = os.getenv("AZURE_KEY_VAULT_URL")
                    credential = DefaultAzureCredential()
                    self._keyvault_client = SecretClient(
                        vault_url=vault_url,
                        credential=credential
                    )
                
                secrets = self._keyvault_client.list_properties_of_secrets()
                return [secret.name for secret in secrets]
                
            except Exception as e:
                logger.error(f"Failed to list secrets: {e}")
                return []
        
        elif self.backend == "aws_secretsmanager":
            try:
                import boto3
                
                client = boto3.client('secretsmanager')
                response = client.list_secrets()
                return [secret['Name'] for secret in response.get('SecretList', [])]
                
            except Exception as e:
                logger.error(f"Failed to list secrets: {e}")
                return []
        
        return []



