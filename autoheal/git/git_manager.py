"""Git Manager — branch creation, patch application, and GitHub PR creation."""

from __future__ import annotations

import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Optional

from github import Github, GithubException
from github.Repository import Repository

from autoheal.llm.prompt_templates import build_pr_description
from autoheal.scanners.base_scanner import Vulnerability

logger = logging.getLogger(__name__)


class GitManager:
    """
    Handles all Git and GitHub operations for the AutoHeal pipeline.

    Workflow:
        1. get_file_content()    — fetch current file from GitHub
        2. apply_fix()           — patch the file content
        3. create_branch()       — create autoheal/fix-<id> branch
        4. push_fix()            — commit patched file to branch
        5. create_pull_request() — open PR for human review
    """

    def __init__(self, token: str, owner: str, repo: str):
        self.owner = owner
        self.repo_name = repo
        self._gh = Github(token)
        self._repo: Optional[Repository] = None

    def _get_repo(self) -> Repository:
        if self._repo is None:
            self._repo = self._gh.get_repo(f"{self.owner}/{self.repo_name}")
        return self._repo

    def branch_name(self, vuln_id: str) -> str:
        safe_id = re.sub(r"[^a-zA-Z0-9\-]", "-", vuln_id.lower())
        return f"autoheal/fix-{safe_id}"

    async def get_file_content(self, file_path: str, branch: str = "main") -> str:
        """Fetch current file content from the GitHub repository."""
        try:
            repo = self._get_repo()
            contents = repo.get_contents(file_path, ref=branch)
            if isinstance(contents, list):
                raise ValueError(f"{file_path} is a directory, not a file")
            raw = contents.decoded_content
            return raw.decode("utf-8", errors="replace")
        except GithubException as e:
            if e.status == 404:
                logger.warning(f"File {file_path} not found in {branch}, returning empty")
                return ""
            raise

    def apply_fix(
        self,
        original_content: str,
        vulnerable_snippet: str,
        fixed_code: str,
        line_start: int,
        line_end: int,
    ) -> str:
        """
        Apply the AI-generated fix to the original file content.

        Strategy:
        1. Try exact snippet replacement first
        2. Fall back to line-range replacement
        """
        if vulnerable_snippet and vulnerable_snippet.strip() in original_content:
            patched = original_content.replace(
                vulnerable_snippet.strip(),
                fixed_code.strip(),
                1,  # Replace only the first occurrence
            )
            logger.debug("Applied fix via exact snippet match")
            return patched

        # Line-range fallback
        lines = original_content.splitlines(keepends=True)
        if 1 <= line_start <= len(lines):
            end = min(line_end, len(lines))
            fixed_lines = fixed_code.strip().splitlines(keepends=True)
            patched_lines = lines[: line_start - 1] + fixed_lines + lines[end:]
            logger.debug(f"Applied fix via line range [{line_start}:{end}]")
            return "".join(patched_lines)

        logger.warning("Could not apply fix — returning original content")
        return original_content

    async def create_branch(
        self, branch_name: str, base_branch: str = "main"
    ) -> bool:
        """Create a new branch from base_branch. Returns True if created."""
        try:
            repo = self._get_repo()
            base_ref = repo.get_branch(base_branch)
            repo.create_git_ref(
                ref=f"refs/heads/{branch_name}",
                sha=base_ref.commit.sha,
            )
            logger.info(f"Created branch: {branch_name}")
            return True
        except GithubException as e:
            if e.status == 422:  # Branch already exists
                logger.info(f"Branch already exists: {branch_name}")
                return True
            logger.error(f"Failed to create branch {branch_name}: {e}")
            raise

    async def push_fix(
        self,
        branch_name: str,
        file_path: str,
        patched_content: str,
        commit_message: str,
    ) -> str:
        """Commit the patched file to the branch. Returns commit SHA."""
        try:
            repo = self._get_repo()
            try:
                existing = repo.get_contents(file_path, ref=branch_name)
                sha = existing.sha if not isinstance(existing, list) else existing[0].sha
            except GithubException:
                sha = None

            if sha:
                result = repo.update_file(
                    path=file_path,
                    message=commit_message,
                    content=patched_content,
                    sha=sha,
                    branch=branch_name,
                )
            else:
                result = repo.create_file(
                    path=file_path,
                    message=commit_message,
                    content=patched_content,
                    branch=branch_name,
                )

            commit_sha = result["commit"].sha
            logger.info(f"Pushed fix to {branch_name} → commit {commit_sha[:7]}")
            return commit_sha
        except GithubException as e:
            logger.error(f"Push fix failed: {e}")
            raise

    async def create_pull_request(
        self,
        vuln: Vulnerability,
        branch_name: str,
        base_branch: str = "main",
    ) -> str:
        """Create a GitHub PR for the fix. Returns the PR URL."""
        try:
            repo = self._get_repo()
            title = f"🔐 AutoHeal: Fix {vuln.vuln_type.value} in {Path(vuln.file_path).name}"
            body = build_pr_description(vuln, "")

            pr = repo.create_pull(
                title=title,
                body=body,
                head=branch_name,
                base=base_branch,
                draft=False,
            )
            # Add labels if they exist
            try:
                pr.add_to_labels("security", "autoheal", "ai-generated")
            except GithubException:
                pass  # Labels may not exist in the repo

            logger.info(f"Created PR #{pr.number}: {pr.html_url}")
            return pr.html_url
        except GithubException as e:
            logger.error(f"Create PR failed: {e}")
            raise

    async def health_check(self) -> bool:
        """Verify GitHub token and repo access."""
        try:
            repo = self._get_repo()
            _ = repo.full_name
            return True
        except Exception as e:
            logger.warning(f"GitHub health check failed: {e}")
            return False
