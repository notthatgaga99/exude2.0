"""
Azure DevOps Repository Handler

Handles cloning and accessing Azure DevOps repositories for security scanning.
Supports both public and private repositories (with authentication).
"""

import os
import re
import logging
import tempfile
import subprocess
from pathlib import Path
from typing import Dict, Any, Optional, Tuple
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger(__name__)


class ADORepositoryHandler:
    """Handler for Azure DevOps repository access and cloning"""
    
    # ADO URL patterns
    ADO_URL_PATTERNS = [
        r'https://dev\.azure\.com/([^/]+)/([^/]+)/_git/([^/]+)',
        r'https://([^/]+)\.visualstudio\.com/([^/]+)/_git/([^/]+)',
        r'https://([^/]+)\.dev\.azure\.com/([^/]+)/([^/]+)/_git/([^/]+)',
    ]
    
    def __init__(self, pat_token: Optional[str] = None):
        """
        Initialize ADO repository handler
        
        Args:
            pat_token: Personal Access Token for private repositories
                      If None, will try to use environment variable AZURE_DEVOPS_PAT
        """
        self.pat_token = pat_token or os.getenv('AZURE_DEVOPS_PAT')
        self.temp_dirs = []  # Track temp dirs for cleanup
    
    def parse_ado_url(self, url: str) -> Optional[Dict[str, str]]:
        """
        Parse Azure DevOps repository URL
        
        Args:
            url: ADO repository URL
            
        Returns:
            Dictionary with organization, project, and repo name, or None if invalid
        """
        url = url.strip()
        
        # Try each pattern
        for pattern in self.ADO_URL_PATTERNS:
            match = re.match(pattern, url)
            if match:
                groups = match.groups()
                
                # Pattern 1: dev.azure.com/{org}/{project}/_git/{repo}
                if len(groups) == 3:
                    return {
                        'organization': groups[0],
                        'project': groups[1],
                        'repository': groups[2],
                        'url': url
                    }
                
                # Pattern 2: {org}.visualstudio.com/{project}/_git/{repo}
                elif len(groups) == 3 and 'visualstudio.com' in url:
                    return {
                        'organization': groups[0],
                        'project': groups[1],
                        'repository': groups[2],
                        'url': url
                    }
                
                # Pattern 3: {org}.dev.azure.com/{project}/{repo}/_git/{repo_name}
                elif len(groups) == 4:
                    return {
                        'organization': groups[0],
                        'project': groups[1],
                        'repository': groups[3],  # Last group is repo name
                        'url': url
                    }
        
        logger.warning(f"Could not parse ADO URL: {url}")
        return None
    
    def build_clone_url(self, repo_info: Dict[str, str], use_pat: bool = True) -> str:
        """
        Build git clone URL with authentication if needed
        
        Args:
            repo_info: Parsed repository information
            use_pat: Whether to include PAT token in URL
            
        Returns:
            Git clone URL
        """
        org = repo_info['organization']
        project = repo_info['project']
        repo = repo_info['repository']
        
        # Build base URL
        if 'visualstudio.com' in repo_info.get('url', ''):
            base_url = f"https://{org}.visualstudio.com"
        else:
            base_url = f"https://dev.azure.com"
        
        # Build clone URL
        clone_url = f"{base_url}/{org}/{project}/_git/{repo}"
        
        # Add PAT token if available and requested
        if use_pat and self.pat_token:
            # Insert PAT into URL: https://{pat}@dev.azure.com/...
            parsed = urlparse(clone_url)
            authenticated_url = f"{parsed.scheme}://{self.pat_token}@{parsed.netloc}{parsed.path}"
            return authenticated_url
        
        return clone_url
    
    def clone_repository(
        self,
        url: str,
        branch: Optional[str] = None,
        depth: int = 1
    ) -> Optional[Path]:
        """
        Clone Azure DevOps repository to temporary directory
        
        Args:
            url: ADO repository URL
            branch: Optional branch to clone (default: default branch)
            depth: Git clone depth (1 = shallow clone, saves time/space)
            
        Returns:
            Path to cloned repository, or None if failed
        """
        try:
            # Parse URL
            repo_info = self.parse_ado_url(url)
            if not repo_info:
                logger.error(f"Invalid ADO URL: {url}")
                return None
            
            logger.info(f"Cloning repository: {repo_info['repository']} from {repo_info['organization']}/{repo_info['project']}")
            
            # Build clone URL
            clone_url = self.build_clone_url(repo_info, use_pat=True)
            
            # Create temporary directory
            temp_dir = tempfile.mkdtemp(prefix="exude_ado_")
            self.temp_dirs.append(temp_dir)
            repo_path = Path(temp_dir) / repo_info['repository']
            
            # Build git clone command
            clone_cmd = ['git', 'clone', '--depth', str(depth)]
            
            if branch:
                clone_cmd.extend(['--branch', branch])
            
            clone_cmd.extend([clone_url, str(repo_path)])
            
            # Execute git clone
            logger.info(f"Executing: {' '.join(clone_cmd[:3])} ... [URL] [PATH]")
            result = subprocess.run(
                clone_cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )
            
            if result.returncode != 0:
                logger.error(f"Git clone failed: {result.stderr}")
                
                # Try without PAT (for public repos)
                if self.pat_token:
                    logger.info("Retrying without PAT token (public repository)...")
                    clone_url = self.build_clone_url(repo_info, use_pat=False)
                    clone_cmd = ['git', 'clone', '--depth', str(depth)]
                    if branch:
                        clone_cmd.extend(['--branch', branch])
                    clone_cmd.extend([clone_url, str(repo_path)])
                    
                    result = subprocess.run(
                        clone_cmd,
                        capture_output=True,
                        text=True,
                        timeout=300
                    )
                    
                    if result.returncode != 0:
                        logger.error(f"Git clone failed (public): {result.stderr}")
                        return None
            
            logger.info(f"Repository cloned successfully to: {repo_path}")
            return repo_path
            
        except subprocess.TimeoutExpired:
            logger.error("Git clone timed out after 5 minutes")
            return None
        except Exception as e:
            logger.error(f"Error cloning repository: {e}")
            return None
    
    def get_repository_info(self, url: str) -> Optional[Dict[str, Any]]:
        """
        Get repository information without cloning
        
        Args:
            url: ADO repository URL
            
        Returns:
            Repository information dictionary
        """
        repo_info = self.parse_ado_url(url)
        if not repo_info:
            return None
        
        return {
            'organization': repo_info['organization'],
            'project': repo_info['project'],
            'repository': repo_info['repository'],
            'url': url,
            'type': 'azure_devops'
        }
    
    def cleanup(self):
        """Clean up temporary directories"""
        for temp_dir in self.temp_dirs:
            try:
                import shutil
                shutil.rmtree(temp_dir, ignore_errors=True)
                logger.info(f"Cleaned up temporary directory: {temp_dir}")
            except Exception as e:
                logger.warning(f"Failed to clean up {temp_dir}: {e}")
        self.temp_dirs.clear()
    
    def __enter__(self):
        """Context manager entry"""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - cleanup"""
        self.cleanup()


def validate_ado_url(url: str) -> bool:
    """
    Validate if URL is an Azure DevOps repository URL
    
    Args:
        url: URL to validate
        
    Returns:
        True if valid ADO URL, False otherwise
    """
    handler = ADORepositoryHandler()
    return handler.parse_ado_url(url) is not None
