"""Real-Windows reparse, identity, race, ACL, and lifecycle tests."""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import traceback
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from unittest.mock import Mock, call

import pytest
from conftest import REPOSITORY_ROOT
from windows_sensitive_fs_helpers import (
    assert_private_file,
    create_acl_directory,
    create_junction,
    has_effective_right,
    remove_junction,
    set_directory_acl,
    set_private_file_acl,
)

from tridentine_calendar_google_sync import _windows_sensitive_files as windows_files
from tridentine_calendar_google_sync import production_execution_journal as journal
from tridentine_calendar_google_sync.sensitive_paths import (
    SensitivePathError,
    atomic_write_integrity_text,
    atomic_write_private_text,
    read_sensitive_bytes,
    validate_sensitive_input_path,
    validate_sensitive_output_path,
)

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="requires real Win32 APIs")


@pytest.fixture
def safe_root(tmp_path: Path) -> Path:
    return create_acl_directory(tmp_path / "phase6d1f-safe")


def test_b1_normal_path_and_private_refresh_pass(safe_root: Path) -> None:
    source = safe_root / "input.bin"
    source.write_bytes(b"synthetic-input")
    assert validate_sensitive_input_path(source) == source
    assert read_sensitive_bytes(source) == b"synthetic-input"

    output = safe_root / "private.txt"
    atomic_write_private_text(output, "first-marker")
    atomic_write_private_text(output, "second-marker", overwrite=True)
    assert (
        read_sensitive_bytes(
            output,
            windows_private_acl=True,
            windows_require_protected_acl=True,
        )
        == b"second-marker"
    )
    assert_private_file(output)


def test_b2_symlink_ancestor_is_blocked(safe_root: Path) -> None:
    target = create_acl_directory(safe_root / "symlink-target")
    link = safe_root / "symlink-parent"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("ordinary symlink creation is unavailable without elevation")
    with pytest.raises(SensitivePathError) as captured:
        validate_sensitive_output_path(link / "marker.txt")
    assert captured.value.code == "sensitive_path_symlink"


def test_b3_junction_ancestor_and_b4_leaf_reparse_are_blocked(safe_root: Path) -> None:
    target = create_acl_directory(safe_root / "junction-target")
    ancestor = safe_root / "junction-parent"
    leaf = safe_root / "junction-leaf"
    create_junction(ancestor, target)
    create_junction(leaf, target)
    try:
        for candidate in (ancestor / "marker.txt", leaf):
            with pytest.raises(SensitivePathError) as captured:
                validate_sensitive_output_path(candidate)
            assert captured.value.code == "sensitive_path_reparse"
    finally:
        remove_junction(ancestor)
        remove_junction(leaf)


def test_b5_junction_redirect_into_repository_is_blocked_without_write(
    safe_root: Path,
) -> None:
    junction = safe_root / "repository-alias"
    target = REPOSITORY_ROOT / "docs"
    candidate_name = "must-not-create-phase6d1f.txt"
    candidate = target / candidate_name
    create_junction(junction, target)
    try:
        with pytest.raises(SensitivePathError) as captured:
            atomic_write_private_text(junction / candidate_name, "synthetic-marker")
        assert captured.value.code == "sensitive_path_reparse"
        assert not candidate.exists()
    finally:
        remove_junction(junction)


def test_b6_validation_then_parent_substitution_cannot_reach_new_sink(
    safe_root: Path,
) -> None:
    original = create_acl_directory(safe_root / "validated-parent")
    moved = safe_root / "validated-parent-old"
    unsafe_sink = create_acl_directory(safe_root / "unsafe-sink", broad_write=True)
    output = original / "marker.txt"
    validate_sensitive_output_path(output)
    os.replace(original, moved)
    create_junction(original, unsafe_sink)
    try:
        with pytest.raises(SensitivePathError) as captured:
            atomic_write_private_text(output, "synthetic-marker")
        assert captured.value.code == "sensitive_path_reparse"
        assert not (unsafe_sink / "marker.txt").exists()
    finally:
        remove_junction(original)


def test_combined_junction_and_broad_acl_attack_reaches_no_unsafe_sink(
    safe_root: Path,
) -> None:
    apparent = create_acl_directory(safe_root / "combined-apparent")
    original = safe_root / "combined-original"
    unsafe_sink = create_acl_directory(
        safe_root / "combined-unsafe-sink",
        broad_read=True,
        broad_write=True,
    )
    output = apparent / "secret-marker.txt"
    validate_sensitive_output_path(output)
    os.replace(apparent, original)
    create_junction(apparent, unsafe_sink)
    try:
        with pytest.raises(SensitivePathError):
            atomic_write_private_text(output, "synthetic-secret-marker")
        assert not (unsafe_sink / "secret-marker.txt").exists()
        assert not tuple(unsafe_sink.glob(".private-write-*.tmp"))
    finally:
        remove_junction(apparent)


def test_ordinary_child_swap_cannot_feed_attacker_selected_bytes(
    safe_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A swapped unopened directory is not followed after parent enumeration."""

    ancestor = create_acl_directory(safe_root / "ordinary-ancestor")
    original_child = create_acl_directory(ancestor / "child")
    moved_child = ancestor / "child-original"
    replacement_child = create_acl_directory(ancestor / "child-replacement")
    source = original_child / "input.bin"
    source.write_bytes(b"trusted-marker")
    (replacement_child / source.name).write_bytes(b"attacker-marker")

    original_lookup = windows_files._directory_child_file_id
    original_read_all = windows_files._read_all
    swap_attempted = False
    swap_succeeded = False
    read_calls = 0

    def swapping_lookup(
        parent_handle: int,
        child_name: str,
        *,
        missing_ok: bool,
    ) -> int | None:
        nonlocal swap_attempted, swap_succeeded
        file_id = original_lookup(parent_handle, child_name, missing_ok=missing_ok)
        if child_name == original_child.name and not swap_attempted:
            swap_attempted = True
            try:
                os.replace(original_child, moved_child)
                os.replace(replacement_child, original_child)
            except OSError:
                if moved_child.exists() and not original_child.exists():
                    os.replace(moved_child, original_child)
            else:
                swap_succeeded = True
        return file_id

    def recording_read_all(handle: int, max_size: int) -> bytes:
        nonlocal read_calls
        read_calls += 1
        return original_read_all(handle, max_size)

    monkeypatch.setattr(windows_files, "_directory_child_file_id", swapping_lookup)
    monkeypatch.setattr(windows_files, "_read_all", recording_read_all)

    try:
        try:
            observed = read_sensitive_bytes(source)
        except SensitivePathError:
            observed = None
        assert swap_attempted
        assert observed != b"attacker-marker"
        if swap_succeeded:
            assert observed is None
            assert read_calls == 0
        else:
            assert observed == b"trusted-marker"
            assert read_calls == 1
    finally:
        if swap_succeeded:
            os.replace(original_child, replacement_child)
            os.replace(moved_child, original_child)


def test_ordinary_leaf_swap_cannot_feed_attacker_selected_bytes(
    safe_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A swapped unopened file is not followed after parent enumeration."""

    parent = create_acl_directory(safe_root / "leaf-swap-parent")
    source = parent / "input.bin"
    moved_source = parent / "input-original.bin"
    replacement_source = parent / "input-replacement.bin"
    source.write_bytes(b"trusted-marker")
    replacement_source.write_bytes(b"attacker-marker")

    original_lookup = windows_files._directory_child_file_id
    original_read_all = windows_files._read_all
    swap_attempted = False
    swap_succeeded = False
    read_calls = 0

    def swapping_lookup(
        parent_handle: int,
        child_name: str,
        *,
        missing_ok: bool,
    ) -> int | None:
        nonlocal swap_attempted, swap_succeeded
        file_id = original_lookup(parent_handle, child_name, missing_ok=missing_ok)
        if child_name == source.name and not swap_attempted:
            swap_attempted = True
            try:
                os.replace(source, moved_source)
                os.replace(replacement_source, source)
            except OSError:
                if moved_source.exists() and not source.exists():
                    os.replace(moved_source, source)
            else:
                swap_succeeded = True
        return file_id

    def recording_read_all(handle: int, max_size: int) -> bytes:
        nonlocal read_calls
        read_calls += 1
        return original_read_all(handle, max_size)

    monkeypatch.setattr(windows_files, "_directory_child_file_id", swapping_lookup)
    monkeypatch.setattr(windows_files, "_read_all", recording_read_all)

    try:
        try:
            observed = read_sensitive_bytes(source)
        except SensitivePathError:
            observed = None
        assert swap_attempted
        assert observed != b"attacker-marker"
        if swap_succeeded:
            assert observed is None
            assert read_calls == 0
        else:
            assert observed == b"trusted-marker"
            assert read_calls == 1
    finally:
        if swap_succeeded:
            os.replace(source, replacement_source)
            os.replace(moved_source, source)


def test_temp_creation_is_bound_to_verified_parent_before_first_write(
    safe_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = safe_root / "prewrite-binding.txt"
    original_lookup = windows_files._directory_child_file_id
    original_write = windows_files._write_all
    temp_lookup_seen = False
    write_calls = 0

    def mismatching_lookup(
        parent_handle: int,
        child_name: str,
        *,
        missing_ok: bool,
    ) -> int | None:
        nonlocal temp_lookup_seen
        file_id = original_lookup(parent_handle, child_name, missing_ok=missing_ok)
        if child_name.startswith(".private-write-") and file_id is not None:
            temp_lookup_seen = True
            return file_id + 1
        return file_id

    def recording_write(handle: int, content: bytes) -> None:
        nonlocal write_calls
        write_calls += 1
        original_write(handle, content)

    monkeypatch.setattr(windows_files, "_directory_child_file_id", mismatching_lookup)
    monkeypatch.setattr(windows_files, "_write_all", recording_write)

    with pytest.raises(SensitivePathError) as captured:
        atomic_write_private_text(output, "synthetic-secret-marker")

    assert captured.value.code == "sensitive_path_identity_mismatch"
    assert temp_lookup_seen
    assert write_calls == 0
    assert not output.exists()
    assert not tuple(safe_root.glob(".private-write-*.tmp"))


def test_publication_uses_verified_absolute_destination(
    safe_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = safe_root / "absolute-publication.txt"
    observed: list[Path] = []
    original_rename = windows_files._rename_handle

    def recording_rename(
        handle: int,
        destination_path: Path,
        *,
        overwrite: bool,
    ) -> None:
        observed.append(destination_path)
        original_rename(
            handle,
            destination_path,
            overwrite=overwrite,
        )

    monkeypatch.setattr(windows_files, "_rename_handle", recording_rename)
    atomic_write_private_text(output, "synthetic-marker")

    assert observed == [output]
    assert observed[0].is_absolute()
    assert observed[0].parent == safe_root


def test_b7_parent_rename_is_detected_before_publication(safe_root: Path) -> None:
    parent = create_acl_directory(safe_root / "bound-parent")
    moved = safe_root / "bound-parent-moved"
    output = parent / "marker.txt"
    started = threading.Event()
    finished = threading.Event()
    results: list[str] = []

    def attacker() -> None:
        started.wait()
        try:
            os.replace(parent, moved)
        except OSError:
            results.append("blocked")
        else:
            results.append("renamed")
        finally:
            finished.set()

    thread = threading.Thread(target=attacker)
    try:
        with windows_files._locked_parent(
            output,
            REPOSITORY_ROOT,
            require_safe_parent_acl=True,
            require_persistent_acls=True,
        ) as bound:
            thread.start()
            started.set()
            assert finished.wait(timeout=5)
            assert results in (["blocked"], ["renamed"])
            if results == ["renamed"]:
                with pytest.raises(windows_files.WindowsSensitiveFileError) as excinfo:
                    windows_files._verify_bound_parent(bound)
                assert excinfo.value.code == "sensitive_path_identity_mismatch"
    finally:
        thread.join(timeout=5)
        if moved.exists() and not parent.exists():
            os.replace(moved, parent)

    assert parent.is_dir()
    assert not moved.exists()
    assert not output.exists()


def test_b8_exclusive_temp_handle_blocks_substitution(safe_root: Path) -> None:
    output = safe_root / "final.txt"
    temp = safe_root / "exclusive.tmp"
    results: list[str] = []
    started = threading.Event()
    finished = threading.Event()

    with windows_files._locked_parent(
        output,
        REPOSITORY_ROOT,
        require_safe_parent_acl=True,
        require_persistent_acls=True,
    ):
        with windows_files._private_security_attributes() as attributes:
            handle = windows_files._create_file(
                temp,
                access=(
                    windows_files._GENERIC_READ
                    | windows_files._GENERIC_WRITE
                    | windows_files._DELETE
                    | windows_files._READ_CONTROL
                    | windows_files._FILE_READ_ATTRIBUTES
                ),
                share=0,
                disposition=windows_files._CREATE_NEW,
                flags=windows_files._FILE_ATTRIBUTE_NORMAL,
                security_attributes=attributes,
            )
        assert handle is not None

        def attacker() -> None:
            started.wait()
            try:
                temp.unlink()
            except OSError:
                results.append("blocked")
            else:
                results.append("deleted")
            finally:
                finished.set()

        thread = threading.Thread(target=attacker)
        with handle:
            thread.start()
            started.set()
            assert finished.wait(timeout=5)
            assert results == ["blocked"]
            value = handle.value
            assert value is not None
            windows_files._write_all(value, b"synthetic-marker")
            windows_files._mark_for_deletion(value)
        thread.join(timeout=5)
    assert not temp.exists()
    assert not output.exists()


def test_hard_link_alias_is_rejected(safe_root: Path) -> None:
    original = safe_root / "original.txt"
    alias = safe_root / "alias.txt"
    atomic_write_private_text(original, "synthetic-marker")
    os.link(original, alias)
    with pytest.raises(SensitivePathError) as captured:
        read_sensitive_bytes(
            alias,
            windows_private_acl=True,
            windows_require_protected_acl=True,
        )
    assert captured.value.code == "sensitive_path_hardlink"


def test_c1_c2_private_file_does_not_inherit_broad_parent_read(tmp_path: Path) -> None:
    parent = create_acl_directory(tmp_path / "broad-read-parent", broad_read=True)
    private = parent / "private.txt"
    public_safe = parent / "public-safe.txt"
    atomic_write_private_text(private, "synthetic-secret-marker")
    atomic_write_integrity_text(public_safe, "sanitized aggregate marker")

    assert_private_file(private)
    assert not has_effective_right(
        private,
        windows_files._WIN_BUILTIN_USERS_SID,
        windows_files._FILE_READ_DATA,
    )
    assert has_effective_right(
        public_safe,
        windows_files._WIN_BUILTIN_USERS_SID,
        windows_files._FILE_READ_DATA,
    )


def test_intermediate_ancestor_broad_rebind_authority_is_rejected(
    safe_root: Path,
) -> None:
    ancestor = create_acl_directory(safe_root / "unsafe-ancestor", broad_write=True)
    parent = create_acl_directory(ancestor / "safe-child")
    output = parent / "marker.txt"

    with pytest.raises(SensitivePathError) as captured:
        atomic_write_private_text(output, "synthetic-marker")

    assert captured.value.code in {
        "sensitive_acl_unsafe",
        "sensitive_ancestor_acl_unsafe",
    }
    assert not output.exists()
    assert not tuple(parent.glob(".private-write-*.tmp"))


@pytest.mark.parametrize("missing", ["owner", "dacl"])
def test_security_info_releases_descriptor_when_output_is_missing(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    descriptor_value = 1
    freed: list[int] = []
    output_pointer = ctypes.POINTER(ctypes.c_void_p)

    def fake_get_security_info(
        _handle,
        _object_type,
        _information,
        owner_out,
        _group_out,
        dacl_out,
        _sacl_out,
        descriptor_out,
    ) -> int:
        ctypes.cast(descriptor_out, output_pointer)[0] = descriptor_value
        if missing != "owner":
            ctypes.cast(owner_out, output_pointer)[0] = 2
        if missing != "dacl":
            ctypes.cast(dacl_out, output_pointer)[0] = 3
        return 0

    def fake_local_free(pointer: int) -> None:
        freed.append(pointer)

    monkeypatch.setattr(windows_files, "_GetSecurityInfo", fake_get_security_info)
    monkeypatch.setattr(windows_files, "_LocalFree", fake_local_free)

    with (
        pytest.raises(windows_files.WindowsSensitiveFileError) as captured,
        windows_files._security_info(0),
    ):
        pytest.fail("incomplete security info must not be yielded")

    assert captured.value.code == "sensitive_acl_invalid"
    assert captured.value.public_message == "sensitive access control is missing or invalid"
    assert freed == [descriptor_value]


def test_c3_parent_broad_write_is_rejected_before_marker(tmp_path: Path) -> None:
    parent = create_acl_directory(tmp_path / "broad-write-parent", broad_write=True)
    output = parent / "marker.txt"
    with pytest.raises(SensitivePathError) as captured:
        atomic_write_private_text(output, "synthetic-marker")
    assert captured.value.code in {"sensitive_acl_unsafe", "sensitive_parent_acl_unsafe"}
    assert not output.exists()
    assert not tuple(parent.glob(".private-write-*.tmp"))


def test_integrity_output_strips_child_only_broad_write_but_preserves_read(
    tmp_path: Path,
) -> None:
    parent = create_acl_directory(
        tmp_path / "inherited-write-parent",
        broad_read=True,
        inherited_broad_write=True,
    )
    output = parent / "sanitized-report.txt"
    atomic_write_integrity_text(output, "sanitized aggregate marker")

    assert has_effective_right(
        output,
        windows_files._WIN_BUILTIN_USERS_SID,
        windows_files._FILE_READ_DATA,
    )
    assert not has_effective_right(
        output,
        windows_files._WIN_BUILTIN_USERS_SID,
        windows_files._INTEGRITY_UNSAFE_MASK,
    )
    handle = windows_files._open_regular_file(output, write=False, missing_ok=False)
    assert handle is not None
    with handle:
        value = handle.value
        assert value is not None
        windows_files._verify_integrity_acl(
            value,
            require_protected=True,
            require_write=False,
        )


def test_parent_acl_recheck_detects_change_before_publish(safe_root: Path) -> None:
    parent = create_acl_directory(safe_root / "recheck-parent")
    output = parent / "final.txt"
    temp = parent / "recheck.tmp"
    with windows_files._locked_parent(
        output,
        REPOSITORY_ROOT,
        require_safe_parent_acl=True,
        require_persistent_acls=True,
    ) as binding:
        with windows_files._private_security_attributes() as attributes:
            handle = windows_files._create_file(
                temp,
                access=(
                    windows_files._GENERIC_READ
                    | windows_files._GENERIC_WRITE
                    | windows_files._DELETE
                    | windows_files._READ_CONTROL
                    | windows_files._FILE_READ_ATTRIBUTES
                ),
                share=0,
                disposition=windows_files._CREATE_NEW,
                flags=windows_files._FILE_ATTRIBUTE_NORMAL,
                security_attributes=attributes,
            )
        assert handle is not None
        with handle:
            value = handle.value
            assert value is not None
            windows_files._write_all(value, b"synthetic-marker")
            set_directory_acl(parent, broad_write=True)
            with pytest.raises(windows_files.WindowsSensitiveFileError):
                windows_files._verify_parent_acl(binding.handle)
            windows_files._mark_for_deletion(value)
    assert not output.exists()


@pytest.mark.parametrize("principal", ["BU", "WD", "AU"])
def test_c4_c5_c6_broad_file_read_is_rejected(
    safe_root: Path,
    principal: str,
) -> None:
    path = safe_root / f"broad-{principal}.txt"
    atomic_write_private_text(path, "synthetic-marker")
    set_private_file_acl(path, broad_principal=principal)
    with pytest.raises(SensitivePathError) as captured:
        read_sensitive_bytes(
            path,
            windows_private_acl=True,
            windows_require_protected_acl=True,
        )
    assert captured.value.code == "sensitive_acl_unsafe"


def test_c9_temp_acl_is_private_before_first_content_byte(safe_root: Path) -> None:
    temp = safe_root / "prewrite.tmp"
    with windows_files._private_security_attributes() as attributes:
        handle = windows_files._create_file(
            temp,
            access=(
                windows_files._GENERIC_READ
                | windows_files._GENERIC_WRITE
                | windows_files._DELETE
                | windows_files._READ_CONTROL
                | windows_files._FILE_READ_ATTRIBUTES
            ),
            share=0,
            disposition=windows_files._CREATE_NEW,
            flags=windows_files._FILE_ATTRIBUTE_NORMAL,
            security_attributes=attributes,
        )
    assert handle is not None
    with handle:
        value = handle.value
        assert value is not None
        assert temp.stat().st_size == 0
        windows_files._verify_private_acl(value, require_protected=True, require_write=True)
        windows_files._mark_for_deletion(value)
    assert not temp.exists()


def test_handle_lifecycle_has_no_net_leak_and_errors_are_redacted(
    safe_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = safe_root / "missing.txt"
    validate_sensitive_output_path(candidate)

    acquisition_apis = ("_CreateFileW", "_OpenFileById", "_OpenProcessToken")
    thread = threading.get_ident()
    invalid_handle_value = windows_files._INVALID_HANDLE_VALUE
    token_pointer = ctypes.POINTER(windows_files.wintypes.HANDLE)
    seen: set[str] = set()
    pending: set[int] = set()
    ambiguous: set[int] = set()
    close_failures = unattributed_closes = observation_errors = 0

    def observe(name, native):
        def wrapped(*args, **kwargs):
            nonlocal close_failures, unattributed_closes, observation_errors
            if threading.get_ident() != thread:
                return native(*args, **kwargs)

            result = native(*args, **kwargs)
            saved_error = ctypes.get_last_error()
            try:
                if name == "_CloseHandle":
                    value = args[0]
                    if not result:
                        close_failures += 1
                    elif value in pending:
                        pending.remove(value)
                    elif value not in ambiguous:
                        unattributed_closes += 1
                    return result

                if name == "_OpenProcessToken":
                    if not result:
                        return result
                    value = ctypes.cast(args[2], token_pointer).contents.value
                else:
                    if result == invalid_handle_value:
                        return result
                    value = result

                if not isinstance(value, int) or value in (0, invalid_handle_value):
                    observation_errors += 1
                    return result

                seen.add(name)
                if value in pending:
                    # A second acquisition without an observed close is ambiguous.
                    pending.remove(value)
                    ambiguous.add(value)
                elif value not in ambiguous:
                    pending.add(value)
            except Exception:
                observation_errors += 1
            finally:
                ctypes.set_last_error(saved_error)
            return result

        return wrapped

    missing_api_iterations = pending_iterations = 0
    with monkeypatch.context() as patch:
        for name in (*acquisition_apis, "_CloseHandle"):
            patch.setattr(windows_files, name, observe(name, getattr(windows_files, name)))
        for _ in range(20):
            seen.clear()
            validate_sensitive_output_path(candidate)
            if not seen.issuperset(acquisition_apis):
                missing_api_iterations += 1
            if pending:
                pending_iterations += 1

    ambiguous_count = len(ambiguous)
    assert observation_errors == 0, "Windows handle observation failed"
    assert missing_api_iterations == 0, "required handle acquisitions were not observed"
    assert close_failures == 0, "a Win32 handle close failed"
    assert ambiguous_count == 0, "a handle value had overlapping observed lifetimes"
    assert unattributed_closes == 0, "a successful close had no observed acquisition"
    assert pending_iterations == 0, "a validation returned with an unclosed handle"

    owned = windows_files._open_directory(safe_root, parent=True)
    owned.close()
    owned.close()
    assert owned.value is None
    with pytest.raises(windows_files.WindowsSensitiveFileError) as invalid_handle:
        windows_files._attributes(windows_files._INVALID_HANDLE_VALUE)
    assert invalid_handle.value.code == "sensitive_path_unavailable"
    assert "S-1-" not in str(invalid_handle.value)

    marker = "private-path-marker"
    bad = safe_root / marker
    create_acl_directory(bad, broad_write=True)
    with pytest.raises(SensitivePathError) as captured:
        atomic_write_private_text(bad / "content-marker", "secret-content-marker")
    rendered = str(captured.value)
    assert str(bad) not in rendered
    assert marker not in rendered
    assert "secret-content-marker" not in rendered
    assert "S-1-" not in rendered


type _JournalCase = tuple[Path, partial[object], str]


@pytest.fixture(params=["read", "append"])
def journal_case(safe_root: Path, request: pytest.FixtureRequest) -> _JournalCase:
    return _journal_case(safe_root, request.param)


def _journal_case(safe_root: Path, operation: str) -> _JournalCase:
    start = datetime(2026, 8, 27, tzinfo=UTC)
    initial = journal.initialize_production_execution_journal(
        target_safe_ref="T-123456789abc",
        run_spec_ref="R-23456789abcd",
        plan_ref="P-3456789abcde",
        approval_material_hash="a" * 64,
        execute_permit_hash="b" * 64,
        patch_hash="c" * 64,
        started_at=start,
    )
    path = journal.create_production_execution_journal_file(safe_root / "private-probe", initial)
    if operation == "read":
        read = partial(journal.load_production_execution_journal_file, path, require_terminal=False)
        return path, read, "production_journal_read_failed"

    updated = journal.append_production_execution_journal_entry(
        initial,
        timestamp=start + timedelta(seconds=1),
        phase=journal.ProductionExecutionJournalPhase.RUN_START,
        status=journal.ProductionExecutionJournalEntryStatus.STARTED,
        api_call_count=0,
        read_retry_count=0,
        mutation_attempt_count=0,
        approval_consumed=False,
        kill_switch_generation=7,
        write_token_generation=9,
    )
    append = partial(journal.append_production_execution_journal_file, path, initial, updated)
    return path, append, "production_journal_append_path_unsafe"


def _assert_journal_refused(
    case: _JournalCase, caplog: pytest.LogCaptureFixture, *, code: str | None = None
) -> None:
    path, run, unsafe = case
    with pytest.raises(journal.ProductionExecutionJournalError) as caught:
        run()
    assert caught.value.code == (code or unsafe)
    rendered = f"{caught.value!r} {caught.value} {caplog.text}"
    rendered += "".join(traceback.format_exception(caught.value))
    assert not any(value in rendered for value in (path.name, "private-fault", "a" * 64))


def test_journal_refuses_incompatible_external_handle(
    journal_case: _JournalCase, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    path, _, _ = journal_case
    before = path.read_bytes()
    open_by_id = windows_files._OpenFileById
    failures = []

    def observe(*args):
        result = open_by_id(*args)
        if result == windows_files._INVALID_HANDLE_VALUE:
            error = ctypes.get_last_error()
            failures.append((error, args[2] & windows_files._DELETE, args[3]))
            ctypes.set_last_error(error)
        return result

    blocker = windows_files._create_file(
        path,
        access=windows_files._GENERIC_READ,
        share=0,
        disposition=windows_files._OPEN_EXISTING,
        flags=windows_files._FILE_ATTRIBUTE_NORMAL,
    )
    assert blocker is not None
    with blocker, monkeypatch.context() as patch:
        patch.setattr(windows_files, "_OpenFileById", observe)
        _assert_journal_refused(journal_case, caplog)
    assert failures == [(32, 0, windows_files._FILE_SHARE_READ | windows_files._FILE_SHARE_WRITE)]
    assert path.read_bytes() == before


@pytest.mark.parametrize("fault", ["transfer", "timeout", None])
def test_journal_descriptor_has_exactly_one_owner(
    journal_case: _JournalCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fault: str | None,
) -> None:
    import msvcrt

    path, run, _ = journal_case
    before = path.read_bytes()
    transfer = msvcrt.open_osfhandle
    handles: list[int] = []
    descriptors: list[int] = []

    def take_handle(handle: int, flags: int) -> int:
        handles.append(handle)
        if fault == "transfer":
            raise OSError("private-fault")
        fd = transfer(handle, flags)
        descriptors.append(fd)
        assert msvcrt.get_osfhandle(fd) == handle
        return fd

    close_handle = Mock(wraps=windows_files._CloseHandle)
    close_fd = Mock(wraps=os.close)
    locking = Mock(wraps=msvcrt.locking)
    if fault == "timeout":
        locking.side_effect = TimeoutError("private-fault")
    with monkeypatch.context() as patch:
        patch.setattr(msvcrt, "open_osfhandle", take_handle)
        patch.setattr(msvcrt, "locking", locking)
        patch.setattr(windows_files, "_CloseHandle", close_handle)
        patch.setattr(os, "close", close_fd)
        if fault is None:
            run()
        else:
            code = "production_journal_lock_failed" if fault == "timeout" else None
            _assert_journal_refused(journal_case, caplog, code=code)

    assert len(handles) == 1
    assert close_handle.call_args_list.count(call(handles[0])) == int(fault == "transfer")
    if fault == "transfer":
        assert not descriptors and not locking.called
    else:
        (fd,) = descriptors
        assert close_fd.call_args_list.count(call(fd)) == 1
        write = run.func is journal.append_production_execution_journal_file
        mode = msvcrt.LK_LOCK if write else msvcrt.LK_RLCK
        expected = [call(fd, mode, 1)]
        if fault is None:
            expected.append(call(fd, msvcrt.LK_UNLCK, 1))
        assert locking.call_args_list == expected
    if fault is not None:
        assert path.read_bytes() == before
    # A leaked handle would prevent this exclusive reopen.
    reopened = windows_files._open_regular_file(path, write=True, missing_ok=False)
    assert reopened is not None
    reopened.close()


@pytest.mark.parametrize("after", ["_lock_descriptor", "_read_locked_journal"])
def test_journal_rechecks_file_id_while_locked(
    journal_case: _JournalCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    after: str,
) -> None:
    path, _, _ = journal_case
    before = path.read_bytes()
    checkpoint = Mock(wraps=getattr(journal, after))
    read = Mock(wraps=journal._read_locked_journal)
    parse = Mock(wraps=journal.parse_production_execution_journal_file_bytes)
    write = Mock(wraps=os.write)
    observations = []
    lookup = windows_files._directory_child_file_id
    changed = False

    def changed_id(parent: int, name: str, *, missing_ok: bool) -> int | None:
        nonlocal changed
        value = lookup(parent, name, missing_ok=missing_ok)
        if checkpoint.called and name == path.name and value is not None:
            changed = True
            observations.append((read.call_count, parse.call_count, write.call_count))
            return value ^ 1
        return value

    with monkeypatch.context() as patch:
        if after == "_lock_descriptor":
            patch.setattr(journal, after, checkpoint)
        else:
            checkpoint = read
        patch.setattr(journal, "_read_locked_journal", read)
        patch.setattr(journal, "parse_production_execution_journal_file_bytes", parse)
        patch.setattr(os, "write", write)
        patch.setattr(windows_files, "_directory_child_file_id", changed_id)
        _assert_journal_refused(journal_case, caplog)
    assert changed
    expected_reads = int(after == "_read_locked_journal")
    assert observations == [(expected_reads, expected_reads, 0)]
    assert read.call_count == parse.call_count == expected_reads
    write.assert_not_called()
    assert path.read_bytes() == before
    actual = journal.load_production_execution_journal_file(path, require_terminal=False)
    assert actual.entries == ()


@pytest.mark.parametrize(
    ("primary", "cleanup"),
    [
        (None, ("unlock",)),
        (None, ("fd_close",)),
        (None, ("parent_close",)),
        (None, ("unlock", "fd_close", "parent_close")),
        ("read", ("unlock", "fd_close", "parent_close")),
        ("write", ("fd_close", "parent_close")),
        ("fsync", ("unlock", "parent_close")),
        ("compare", ("parent_close",)),
    ],
)
def test_journal_cleanup_preserves_progress(
    safe_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    primary: str | None,
    cleanup: tuple[str, ...],
) -> None:
    # A visible entry after an error must never turn into a successful return.
    path, run, _ = _journal_case(safe_root, "append")
    previous = path.read_bytes()
    if primary == "compare":
        run()
    close_fd = os.close
    release = journal._unlock_descriptor
    close_parents = windows_files._close_handles
    calls: list[str] = []

    def finish(name, func, arg):
        calls.append(name)
        func(arg)
        if name in cleanup:
            if name == "parent_close":
                raise windows_files.WindowsSensitiveFileError(
                    "sensitive_handle_close_failed", "private-cleanup"
                )
            raise OSError("private-cleanup")

    write = Mock(wraps=os.write)
    sync = Mock(wraps=os.fsync)
    with monkeypatch.context() as patch:
        patch.setattr(journal, "_unlock_descriptor", lambda fd: finish("unlock", release, fd))
        patch.setattr(os, "close", lambda fd: finish("fd_close", close_fd, fd))
        patch.setattr(
            windows_files, "_close_handles", lambda hs: finish("parent_close", close_parents, hs)
        )
        patch.setattr(os, "write", write)
        patch.setattr(os, "fsync", sync)
        if primary == "read":
            patch.setattr(os, "read", Mock(side_effect=OSError("private-primary")))
        elif primary in ("write", "fsync"):
            (write if primary == "write" else sync).side_effect = OSError("private-primary")
        with pytest.raises(journal.ProductionExecutionJournalError) as caught:
            run()
    assert calls == ["unlock", "fd_close", "parent_close"]
    attempted = primary not in ("read", "compare")
    assert write.call_count == int(attempted)
    assert sync.call_count == int(attempted and primary != "write")
    io = caught.value._io
    assert io is not None and io.stage == (primary or cleanup[0])
    assert io.cleanup_failures == list(cleanup)
    assert (
        io.persistence
        == {
            None: "synced",
            "read": "not_started",
            "compare": "not_started",
            "write": "write_started",
            "fsync": "write_complete",
        }[primary]
    )
    assert caught.value.code == {
        "read": "production_journal_read_failed",
        "compare": "production_journal_stale_append",
        "unlock": "production_journal_unlock_failed",
    }.get(io.stage, "production_journal_append_failed")
    rendered = "".join(traceback.format_exception(caught.value)) + caplog.text
    assert all(value not in rendered for value in ("private-primary", "private-cleanup", path.name))
    loaded = journal.load_production_execution_journal_file(path, require_terminal=False)
    if primary in ("read", "write"):
        assert not loaded.entries and path.read_bytes() == previous
    else:
        assert len(loaded.entries) == 1


@pytest.mark.parametrize("boundary", ["parent", "leaf"])
@pytest.mark.parametrize("secondary", [False, True])
def test_journal_acquisition_preserves_primary_error(
    journal_case: _JournalCase,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    boundary: str,
    secondary: bool,
) -> None:
    path, run, _ = journal_case
    before = path.read_bytes()
    verify_parent = windows_files._verify_repository_boundary
    verify_path = windows_files._verify_handle_path
    close = windows_files._OwnedHandle.close
    close_parents = windows_files._close_handles
    released: list[int] = []
    expected = ["parent_close"]
    if boundary == "leaf":
        expected = ["handle_close", "parent_close", "parent_close"]

    def parent(directory: Path, root: Path) -> None:
        verify_parent(directory, root)
        if boundary == "parent":
            raise OSError("private-acquire")

    def verify(handle: int, target: Path) -> None:
        verify_path(handle, target)
        if boundary == "leaf" and target == path:
            raise OSError("private-acquire")

    def fail_close() -> None:
        raise windows_files.WindowsSensitiveFileError(
            "sensitive_handle_close_failed", "private-close"
        )

    def release(owner: windows_files._OwnedHandle) -> None:
        assert owner.value is not None and owner.value not in released
        released.append(owner.value)
        close(owner)
        assert owner.value is None
        if secondary and boundary == "leaf" and len(released) <= len(expected):
            fail_close()

    def parents(handles: list[windows_files._OwnedHandle]) -> None:
        close_parents(handles)
        if secondary and boundary == "parent":
            fail_close()

    write = Mock(wraps=os.write)
    lock = Mock(wraps=journal._lock_descriptor)
    with monkeypatch.context() as patch:
        patch.setattr(windows_files, "_verify_repository_boundary", parent)
        patch.setattr(windows_files, "_verify_handle_path", verify)
        patch.setattr(windows_files._OwnedHandle, "close", release)
        patch.setattr(windows_files, "_close_handles", parents)
        patch.setattr(journal, "_lock_descriptor", lock)
        patch.setattr(os, "write", write)
        with pytest.raises(journal.ProductionExecutionJournalError) as caught:
            run()

    lock.assert_not_called()
    write.assert_not_called()
    assert len(released) == len(path.parents) + int(boundary == "leaf")
    assert caught.value.code == "production_journal_lock_failed"
    io = caught.value._io
    assert io is not None and io.stage == "acquire" and io.persistence == "not_started"
    assert io.cleanup_failures == (expected if secondary else [])
    rendered = "".join(traceback.format_exception(caught.value)) + caplog.text
    assert all(value not in rendered for value in ("private-acquire", "private-close", path.name))
    assert path.read_bytes() == before
    reopened = windows_files._open_regular_file(path, write=True, missing_ok=False)
    assert reopened is not None
    reopened.close()
