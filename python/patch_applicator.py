"""
Patch Applicator for Python Agent
Handles parsing and applying unified diff patches to files.
"""

import ast
import logging
import os
import re
import time
from pathlib import Path
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)


class PatchParseError(Exception):
    """Error parsing patch format."""
    pass


class PatchApplyError(Exception):
    """Error applying patch."""

    def __init__(self, message: str = "", reason: Optional[str] = None):
        super().__init__(message)
        self.reason = reason if isinstance(reason, str) and reason else None


def is_source_stale_can_apply_error(error: Optional[str]) -> bool:
    """True when canApply failed because live file left the patch pre-image."""
    if not error or not isinstance(error, str):
        return False
    e = error.lower()
    return "context mismatch" in e or "hunk starts at line" in e


def _not_writable_result(file_path: Path) -> Tuple[bool, str, None, str]:
    """The write failed: a problem with the file on the site, not with the patch."""
    return (
        False,
        f"The site cannot write to {file_path}. Check the file's permissions or owner, then retry the fix.",
        None,
        "file_not_writable",
    )


LOCK_STALE_SECONDS = 300


class FileLock:
    """File locking mechanism (cross-platform)."""
    
    def __init__(self, file_path: Path):
        self.file_path = file_path
        self.lock_file = Path(str(file_path) + '.lock')
        self.lock_fd = None
    
    def __enter__(self):
        """Acquire lock."""
        try:
            # Left behind by a process that was stopped halfway.
            if time.time() - self.lock_file.stat().st_mtime > LOCK_STALE_SECONDS:
                self.lock_file.unlink()
        except OSError:
            pass
        # Create lock file
        try:
            self.lock_fd = open(self.lock_file, 'x')
            self.lock_fd.write(str(os.getpid()))
            self.lock_fd.flush()
            return self
        except FileExistsError:
            raise PatchApplyError(f"File is locked: {self.file_path}")
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Release lock."""
        if self.lock_fd:
            self.lock_fd.close()
        try:
            self.lock_file.unlink(missing_ok=True)
        except OSError as e:
            # The patch is already decided; the leftover counts as stale after LOCK_STALE_SECONDS.
            logger.warning(f"Could not remove {self.lock_file}: {e}")


def _line_core(line: str) -> str:
    return line.rstrip('\r\n')


def _has_code(segments: List[dict]) -> bool:
    """True when a line has a letter, digit or underscore, so not only blanks and brackets."""
    return any(re.search(r'[A-Za-z0-9_]', seg['text']) for seg in segments)


class Hunk:
    """Represents a hunk (block of changes) in a patch."""

    def __init__(
        self,
        orig_start: int,
        orig_len: int,
        new_start: int,
        new_len: int,
        segments: List[dict],
    ):
        self.orig_start = orig_start
        self.orig_len = orig_len
        self.new_start = new_start
        self.new_len = new_len
        self.segments = segments
        # Set by locate(): the file already has this change, so applying skips it.
        self.already_applied = False
        self._whitespace_only = [s['text'].strip() for s in self._lines('added')] == [
            s['text'].strip() for s in self._lines('removed')
        ]

    def trailing_start(self) -> int:
        """Index after the last change. Context from there on is decorative: AI diffs often invent it."""
        changes = [i for i, seg in enumerate(self.segments) if seg['type'] != 'context']
        return changes[-1] + 1 if changes else 0

    def _lines(self, leave_out: str) -> List[dict]:
        """The code before the change (leave out 'added') or after it (leave out 'removed')."""
        return [seg for seg in self.segments[: self.trailing_start()] if seg['type'] != leave_out]

    def original_lines(self) -> List[str]:
        """The lines this hunk expects to find in the file."""
        return [_line_core(seg['text']) for seg in self._lines('added')]

    def _line_matches(self, line: str, seg: dict, exact: bool) -> bool:
        """Indentation, trailing spaces and blank lines may differ, unless they are the change itself."""
        line, text = _line_core(line), _line_core(seg['text'])
        if line == text:
            return True
        if exact or (self._whitespace_only and seg['type'] != 'context'):
            return False
        return line.strip() == text.strip()

    def _matches(self, file_lines: List[str], start: int, segments: List[dict], exact: bool = False) -> bool:
        return 0 <= start <= len(file_lines) - len(segments) and all(
            self._line_matches(file_lines[start + i], seg, exact) for i, seg in enumerate(segments)
        )

    def _find_original(self, file_lines: List[str]) -> Optional[int]:
        """Where the code before the change is: at the header line, else the best match in the file."""
        header = self.orig_start - 1
        before = self._lines('added')
        if self._matches(file_lines, header, before, exact=True):
            return header
        starts = range(len(file_lines)) if _has_code(before) else [header]
        trailing = self.segments[self.trailing_start():]
        sizes = {len(before), len(self._lines('removed'))}
        return min(
            (start for start in starts if self._matches(file_lines, start, before)),
            key=lambda start: (
                not any(self._matches(file_lines, start + size, trailing) for size in sizes),
                not self._matches(file_lines, start, before, exact=True),
                abs(start - header),
            ),
            default=None,
        )

    def _is_applied_at(self, file_lines: List[str], start: int, exact: bool) -> bool:
        """True when the code after the change is at ``start`` and is specific enough to prove it."""
        after = self._lines('removed')
        if not self._matches(file_lines, start, after, exact):
            return False
        trailing = self.segments[self.trailing_start():]
        if _has_code(after) and _has_code(trailing) and self._matches(file_lines, start + len(after), trailing):
            return True
        return _has_code([seg for seg in after if seg['type'] == 'added']) and (
            exact or start == self.new_start - 1 or _has_code([seg for seg in after if seg['type'] == 'context'])
        )

    def _adopt_file_whitespace(self, file_lines: List[str], start: int) -> None:
        """Anchor the hunk at ``start``, take context from the file and shift the added lines to its indentation."""
        segments: List[dict] = []
        reference: Optional[Tuple[str, str]] = None
        change_seen = removed_seen = False
        trailing_start = self.trailing_start()
        line = start
        for i, seg in enumerate(self.segments):
            if seg['type'] == 'added' or i >= trailing_start:
                change_seen = change_seen or seg['type'] == 'added'
                segments.append(seg)
                continue
            live = _line_core(file_lines[line])
            line += 1
            segments.append({'type': seg['type'], 'text': live})
            # Added lines follow the first removed line, else the context line right above them.
            is_removed = seg['type'] == 'removed'
            if live.strip() and not removed_seen and (is_removed or not change_seen or reference is None):
                reference = (_line_core(seg['text']), live)
                removed_seen = is_removed

        if reference:
            patch_indent, file_indent = (text[: len(text) - len(text.lstrip(' \t'))] for text in reference)
            if patch_indent != file_indent:
                for seg in segments[:trailing_start]:
                    text = seg['text']
                    if seg['type'] == 'added' and text.strip():
                        rest = text[len(patch_indent):] if text.startswith(patch_indent) else text.lstrip(' \t')
                        seg['text'] = file_indent + rest

        self.segments = segments
        self.new_start += start + 1 - self.orig_start
        self.orig_start = start + 1

    def locate(self, file_lines: List[str]) -> Optional[str]:
        """Find this hunk in the file: anchors it there, or marks it as already applied.

        Returns an error when the file has neither the code before the change nor the code after it.
        """
        self.already_applied = False
        header = self.orig_start - 1
        before = self._lines('added')
        start = self._find_original(file_lines)
        is_exact = start is not None and self._matches(file_lines, start, before, exact=True)
        if start != header or not is_exact:
            # The original code may be there again elsewhere, or differ from the new code only in
            # whitespace: the new code wins when it is nearer, or as near and a better match.
            distances = [
                abs(i + 1 - self.new_start)
                for i in range(len(file_lines))
                if self._is_applied_at(file_lines, i, exact=start is not None)
            ]
            self.already_applied = bool(distances) and (
                start is None or min(distances) < abs(start - header) + (not is_exact)
            )
            if self.already_applied:
                return None
            if start is None:
                return self._mismatch_error(file_lines)

        self._adopt_file_whitespace(file_lines, start)
        # A change that only adds lines still finds its original code after it was applied.
        trailing = self.segments[self.trailing_start():]
        after = self._lines('removed')
        grown = len(after) - len(before)
        followed_by_trailing = bool(trailing) and self._matches(file_lines, start + len(before), trailing)
        if grown > 0 and followed_by_trailing:
            # The line added may equal the next one: only both together prove it.
            self.already_applied = (
                self._matches(file_lines, start, after, exact=True)
                and self._matches(file_lines, start + len(after), trailing)
                and _has_code([seg for seg in after if seg['type'] == 'added'] + trailing)
            )
        elif grown > 0:
            self.already_applied = any(
                self._is_applied_at(file_lines, i, exact=True) for i in range(start - grown, start + 1)
            )
        return None

    def _mismatch_error(self, file_lines: List[str]) -> str:
        if self.orig_start < 1:
            return "Invalid start line (must be >= 1)"
        before = self._lines('added')
        start = self.orig_start - 1
        if start + len(before) > len(file_lines):
            return f"Hunk starts at line {self.orig_start} but file has only {len(file_lines)} lines"
        line = next(i for i, seg in enumerate(before) if not self._line_matches(file_lines[start + i], seg, False))
        return f"Context mismatch at line {self.orig_start + line}"


class FilePatch:
    """Represents a patch for a single file."""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.hunks: List[Hunk] = []
    
    def add_hunk(self, hunk: Hunk) -> None:
        """Add a hunk to this patch."""
        self.hunks.append(hunk)

    def is_already_applied(self) -> bool:
        """True when the last check found every change in the file already."""
        return bool(self.hunks) and all(hunk.already_applied for hunk in self.hunks)

    def check_content(self, content: Optional[str]) -> Optional[str]:
        """Locate every hunk in the file text (None = no such file). Returns the error, if any."""
        if content is None:
            if any(hunk.orig_len > 0 for hunk in self.hunks):
                return "File does not exist and patch contains deletions"
            return None
        file_lines = content.split('\n')
        for i, hunk in enumerate(self.hunks):
            error = hunk.locate(file_lines)
            if error:
                return f"Hunk {i+1}: {error}"
        return None

    def can_apply_to(self, file_path: Path) -> Tuple[bool, Optional[str]]:
        """
        Check if this patch can be applied to the file, or already is.
        
        Returns:
            Tuple of (can_apply: bool, error_message: Optional[str])
        """
        try:
            content = file_path.read_text(encoding='utf-8') if file_path.exists() else None
        except Exception as e:
            return False, f"Cannot read file: {e}"
        error = self.check_content(content)
        return error is None, error


class PatchApplicator:
    """Parses and applies unified diff patches."""
    
    def __init__(self):
        """Initialize the patch applicator."""
        logger.info("Initialized PatchApplicator")
    
    def parse_patch(self, patch_text: str) -> List[FilePatch]:
        """
        Parse unified diff format into FilePatch objects.
        
        Args:
            patch_text: Unified diff format patch string
        
        Returns:
            List of FilePatch objects
        
        Raises:
            PatchParseError: If patch cannot be parsed
        """
        file_patches = []
        lines = patch_text.split('\n')
        
        i = 0
        while i < len(lines):
            # Look for file header: --- a/path
            if lines[i].startswith('---'):
                file_path_match = re.match(r'---\s+a/(.+)', lines[i])
                if not file_path_match:
                    # Try without 'a/' prefix
                    file_path_match = re.match(r'---\s+(.+)', lines[i])
                    if not file_path_match:
                        i += 1
                        continue
                
                file_path = file_path_match.group(1).strip()
                
                # Skip to +++ line
                i += 1
                if i >= len(lines) or not lines[i].startswith('+++'):
                    raise PatchParseError(f"Missing +++ line after --- for {file_path}")
                
                # Create FilePatch
                file_patch = FilePatch(file_path)
                
                # Parse hunks
                i += 1
                while i < len(lines):
                    line = lines[i]
                    
                    # Empty line between hunks
                    if not line.strip():
                        i += 1
                        continue
                    
                    # New file header - done with this file
                    if line.startswith('---'):
                        break
                    
                    # Hunk header: @@ -orig_start,orig_len +new_start,new_len @@
                    if line.startswith('@@'):
                        hunk, i = self._parse_hunk(lines, i)
                        file_patch.add_hunk(hunk)
                        continue
                    
                    i += 1
                
                file_patches.append(file_patch)
            else:
                i += 1
        
        if not file_patches:
            raise PatchParseError("No file patches found in patch text")
        
        return file_patches
    
    def _parse_hunk(self, lines: List[str], start_idx: int) -> Tuple[Hunk, int]:
        """Parse a hunk from patch lines; returns (Hunk, next_line_index)."""
        hunk_header = lines[start_idx]
        
        # Parse hunk header: @@ -orig_start,orig_len +new_start,new_len @@ [optional section]
        # Optional trailing text after the second @@ is valid unified-diff (git style).
        match = re.match(r'@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@', hunk_header)
        if not match:
            raise PatchParseError(f"Invalid hunk header: {hunk_header}")
        
        orig_start = int(match.group(1))
        orig_len = int(match.group(2) or 1)
        new_start = int(match.group(3))
        new_len = int(match.group(4) or 1)
        
        segments = []
        
        # Parse hunk content
        i = start_idx + 1
        while i < len(lines):
            line = lines[i]
            
            # End of hunk
            if line.startswith('@@') or line.startswith('---'):
                break
            
            if line.startswith(' '):
                segments.append({'type': 'context', 'text': line[1:]})
            elif line.startswith('-'):
                segments.append({'type': 'removed', 'text': line[1:]})
            elif line.startswith('+'):
                segments.append({'type': 'added', 'text': line[1:]})
            elif line.strip() == '':
                segments.append({'type': 'context', 'text': ''})
            
            i += 1

        # Blank lines after a hunk are not part of it.
        while segments and segments[-1] == {'type': 'context', 'text': ''}:
            segments.pop()
        
        return Hunk(orig_start, orig_len, new_start, new_len, segments), i
    
    def apply_patch(
        self,
        file_patch: FilePatch,
        file_path: Path,
        dry_run: bool = False,
        verify_syntax: bool = True
    ) -> Tuple[bool, str, Optional[List[str]], Optional[str]]:
        """
        Apply a patch to a file.
        
        Args:
            file_patch: FilePatch to apply
            file_path: Path to file to patch
            dry_run: If True, simulate without modifying file
            verify_syntax: If True, validate syntax after application
        
        Returns:
            Tuple of (success, message, syntax_errors, reason).
            ``reason`` is ``source_stale`` when canApply failed on context/hunk drift,
            ``file_not_writable`` when the site may not write the file.
        """
        # Root jail (parity with Node/PHP isPathWithinAllowedRoots). Independent of
        # exclude_paths - empty exclude list must not weaken this check.
        try:
            from lib.file_context_reader import path_is_allowed  # type: ignore
        except ImportError:
            from connectors.python.lib.file_context_reader import path_is_allowed  # type: ignore
        try:
            if not path_is_allowed(Path(file_path)):
                return False, f"Refusing to apply patch outside allowed target roots: {file_path}", None, None
        except OSError as e:
            return False, f"Refusing to apply patch (path check failed): {e}", None, None

        # Check if patch can be applied
        can_apply, error = file_patch.can_apply_to(file_path)
        if not can_apply:
            stale = "source_stale" if is_source_stale_can_apply_error(error) else None
            return False, f"Cannot apply patch: {error}", None, stale
        if file_patch.is_already_applied():
            return True, f"Patch already applied to {file_path}", None, None
        if file_path.exists() and not os.access(file_path, os.W_OK):
            return _not_writable_result(file_path)
        
        if dry_run:
            return True, f"Dry-run: Patch would be applied successfully to {file_path}", None, None
        
        # Acquire file lock
        try:
            with FileLock(file_path):
                # Read original file
                original_content = None
                if file_path.exists():
                    with open(file_path, 'r', encoding='utf-8', newline='') as f:
                        original_content = f.read()
                modified_content = self.apply_to_content(file_patch, original_content or '')
                
                # Write modified file
                with open(file_path, 'w', encoding='utf-8', newline='') as f:
                    f.write(modified_content)
                
                # Verify syntax if requested
                syntax_errors = None
                if verify_syntax:
                    syntax_ok, errors = self._verify_syntax(file_path)
                    if not syntax_ok:
                        # Restore original file
                        if original_content is None:
                            file_path.unlink()
                        else:
                            with open(file_path, 'w', encoding='utf-8', newline='') as f:
                                f.write(original_content)
                        return False, f"Syntax validation failed: {'; '.join(errors)}", errors, None
                    syntax_errors = errors if errors else []
                
                return True, f"Patch applied successfully to {file_path}", syntax_errors, None
                
        except PatchApplyError as e:
            return False, str(e), None, getattr(e, "reason", None)
        except PermissionError:
            logger.error(f"No permission to write {file_path}", exc_info=True)
            return _not_writable_result(file_path)
        except Exception as e:
            logger.error(f"Error applying patch: {e}", exc_info=True)
            return False, f"Error applying patch: {e}", None, None
    
    def apply_to_content(self, file_patch: FilePatch, content: str) -> str:
        """Return the file text with the hunks applied. Run ``check_content`` first: it anchors them."""
        # Work on plain \n and give back the line ending the file uses.
        eol = '\r\n' if content.count('\r\n') * 2 > content.count('\n') else '\n'
        lines = re.findall(r'[^\n]*\n|[^\n]+', content.replace('\r\n', '\n'))
        # Reverse order keeps the line numbers of the hunks still to apply.
        for hunk in sorted(file_patch.hunks, key=lambda h: h.orig_start, reverse=True):
            if not hunk.already_applied:
                lines = self._apply_hunk(hunk, lines)
        return re.sub(r'\r?\n', eol, ''.join(lines))

    def _apply_hunk(self, hunk: Hunk, file_lines: List[str]) -> List[str]:
        """Apply a single hunk to file lines."""
        trailing_start = hunk.trailing_start()
        start_idx = hunk.orig_start - 1
        remaining_start = start_idx + len(hunk.original_lines())
        written = [seg for seg in hunk.segments[:trailing_start] if seg['type'] != 'removed']
        if remaining_start >= len(file_lines):
            # The file ends here: the trailing context may be the part that was cut off.
            written += hunk.segments[trailing_start:]
        return (
            file_lines[:max(start_idx, 0)]
            + [_line_core(seg['text']) + '\n' for seg in written]
            + file_lines[max(remaining_start, 0):]
        )
    
    def _verify_syntax(self, file_path: Path) -> Tuple[bool, List[str]]:
        """
        Verify syntax of a Python file.
        
        Returns:
            Tuple of (is_valid: bool, errors: List[str])
        """
        if not file_path.suffix == '.py':
            # For non-Python files, assume valid
            return True, []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source = f.read()
            
            try:
                ast.parse(source, filename=str(file_path))
                return True, []
            except SyntaxError as e:
                return False, [f"Syntax error at line {e.lineno}: {e.msg}"]
            except Exception as e:
                return False, [f"Parse error: {e}"]
        except Exception as e:
            return False, [f"Cannot read file for syntax check: {e}"]

