"""Exercise the real Windows writer with in-memory names and synthetic handles."""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from functools import partial
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from tridentine_calendar_google_sync import _windows_sensitive_files as win
from tridentine_calendar_google_sync import sensitive_paths as paths

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="requires Windows writer")

PARENT, TEMP, OLD = 101, 102, 103
TEXT = "synthetic new content"
OLD_BYTES = b"synthetic old content"
WRITERS = [
    pytest.param(paths.atomic_write_private_text, "private ACL", id="private"),
    pytest.param(paths.atomic_write_integrity_text, "integrity ACL", id="integrity"),
]


class Publication:
    def __init__(self, patch: pytest.MonkeyPatch) -> None:
        self.output = Path(r"C:\synthetic-publication\output.txt")
        self.names: dict[Path, int] = {}
        self.content = {OLD: OLD_BYTES}
        self.renames: list[tuple[int, Path, bool]] = []
        self.checks: list[tuple[str, str, int]] = []
        self.fail_at: tuple[str, str, int] | None = None
        self.failure = win.WindowsSensitiveFileError("synthetic_check_failed", "synthetic failure")
        self.close = Mock(return_value=True)
        self.delete = Mock(side_effect=self.delete_by_handle)
        self.write = Mock(side_effect=self.write_content)
        self.create = Mock(side_effect=self.create_temp)
        self.open_existing = Mock(side_effect=self.open_for_inspection)

        # Bypass path-policy filesystem lookups; both public text entry points
        # still dispatch to the real Windows writer, inspector and rename helper.
        patch.setattr(paths, "validate_sensitive_output_path", lambda path, **kwargs: path)
        patch.setattr(win, "_locked_parent", self.locked_parent)
        patch.setattr(win, "_private_security_attributes", lambda: nullcontext(None))
        patch.setattr(win, "_integrity_security_attributes", lambda parent: nullcontext(None))
        patch.setattr(win, "_open_bound_regular_file", self.open_existing)
        patch.setattr(win, "_create_file", self.create)
        patch.setattr(win, "_CloseHandle", self.close)
        patch.setattr(win, "_write_all", self.write)
        patch.setattr(win, "_SetFileInformationByHandle", self.set_info)
        patch.setattr(win, "_mark_for_deletion", self.delete)
        patch.setattr(win, "_verify_child_binding", self.binding)
        patch.setattr(win, "_verify_regular_file", self.regular)
        patch.setattr(win, "_identity", self.identity)
        patch.setattr(win, "_verify_bound_parent", self.parent_check)
        patch.setattr(win, "_verify_private_acl", partial(self.check, "private ACL"))
        patch.setattr(win, "_verify_integrity_acl", partial(self.check, "integrity ACL"))

    @contextmanager
    def locked_parent(self, path, repo, **kwargs):
        assert path == self.output
        with win._OwnedHandle(PARENT):
            yield win._BoundParent(path.parent, PARENT, win._FileIdentity(1, PARENT), ())

    def open_for_inspection(self, parent, path, *, write, **kwargs):
        assert (parent, path, write) == (PARENT, self.output, False)
        handle = self.names.get(path)
        return None if handle is None else win._OwnedHandle(handle)

    def create_temp(self, path, **kwargs):
        assert path.parent == self.output.parent and path != self.output
        assert path not in self.names and TEMP not in self.names.values()
        self.names[path] = TEMP
        self.content[TEMP] = b""
        return win._OwnedHandle(TEMP)

    def check(self, name, handle, **kwargs):
        phase = "after" if self.names.get(self.output) == TEMP else "before"
        event = (phase, name, handle)
        self.checks.append(event)
        if event == self.fail_at:
            raise self.failure

    def parent_check(self, parent):
        self.check("parent", parent.handle)

    def binding(self, parent, handle, name):
        assert parent == PARENT and self.names[self.output.parent / name] == handle
        self.check("binding", handle)

    def regular(self, handle, path):
        assert self.names[path] == handle
        self.check("regular", handle)

    def identity(self, handle):
        self.check("identity", handle)
        return win._FileIdentity(1, handle)

    def write_content(self, handle, content):
        assert handle == TEMP
        self.check("write", handle)
        self.content[handle] = content

    def set_info(self, handle, info_class, buffer, size):
        assert info_class == win._FILE_RENAME_INFO_CLASS
        info = ctypes.cast(buffer, ctypes.POINTER(win._FileRenameInfo)).contents
        offset = win._FileRenameInfo.FileName.offset
        assert offset + info.FileNameLength <= size
        raw = ctypes.string_at(ctypes.addressof(info) + offset, info.FileNameLength)
        destination = Path(raw.decode("utf-16-le"))
        overwrite = bool(info.FlagsOrReplaceIfExists)
        self.renames.append((handle, destination, overwrite))
        if destination in self.names and not overwrite:
            ctypes.set_last_error(win._ERROR_ALREADY_EXISTS)
            return 0
        source = next(path for path, value in self.names.items() if value == handle)
        del self.names[source]
        self.names[destination] = handle
        return 1

    def delete_by_handle(self, handle):
        name = next(path for path, value in self.names.items() if value == handle)
        del self.names[name]

    def postchecks(self):
        return [(name, handle) for phase, name, handle in self.checks if phase == "after"]

    def assert_closed(self):
        self.create.assert_called_once()
        # Each inspection opens OLD afresh in replace mode and just observes
        # an absent destination in create mode.
        old_closes = [call(OLD)] * self.open_existing.call_count if self.checked_old() else []
        assert self.close.call_args_list == [*old_closes, call(TEMP), call(PARENT)]

    def checked_old(self):
        return ("before", "identity", OLD) in self.checks


@pytest.fixture
def publication(monkeypatch: pytest.MonkeyPatch) -> Iterator[Publication]:
    previous_error = ctypes.get_last_error()
    try:
        yield Publication(monkeypatch)
    finally:
        ctypes.set_last_error(previous_error)


@pytest.mark.parametrize(("stage", "expected_writes"), [("binding", 0), ("write", 1)])
def test_prepublication_failure_cleans_only_temp(publication, stage, expected_writes):
    publication.names[publication.output] = OLD
    publication.fail_at = ("before", stage, TEMP)
    with pytest.raises(paths.SensitivePathError) as error:
        paths.atomic_write_private_text(publication.output, TEXT, overwrite=True)

    assert error.value.__cause__ is publication.failure
    assert publication.write.call_count == expected_writes
    assert publication.renames == []
    publication.delete.assert_called_once_with(TEMP)
    assert publication.names == {publication.output: OLD}
    assert publication.content[OLD] == OLD_BYTES
    assert publication.checked_old()
    publication.assert_closed()


def test_rename_preparation_failure_still_cleans_only_temp(publication, monkeypatch):
    native = Mock()
    monkeypatch.setattr(win, "_SetFileInformationByHandle", native)
    monkeypatch.setattr(win, "_validate_path_form", Mock(side_effect=publication.failure))
    with pytest.raises(paths.SensitivePathError) as error:
        paths.atomic_write_private_text(publication.output, TEXT)

    assert error.value.__cause__ is publication.failure
    native.assert_not_called()
    publication.delete.assert_called_once_with(TEMP)
    assert not publication.names
    publication.assert_closed()


@pytest.mark.parametrize("error_code", [80, 183], ids=["file-exists", "already-exists"])
def test_native_create_collision_preserves_competing_object(publication, monkeypatch, error_code):
    def competing_create(*args):
        publication.names[publication.output] = OLD
        result = publication.set_info(*args)
        assert result == 0
        ctypes.set_last_error(error_code)
        return result

    monkeypatch.setattr(win, "_SetFileInformationByHandle", competing_create)
    with pytest.raises(paths.SensitivePathError) as error:
        paths.atomic_write_private_text(publication.output, TEXT)

    assert error.value.code == "sensitive_output_exists"
    assert publication.renames == [(TEMP, publication.output, False)]
    publication.delete.assert_called_once_with(TEMP)
    assert publication.names == {publication.output: OLD}
    assert publication.content[OLD] == OLD_BYTES
    publication.assert_closed()


@pytest.mark.parametrize(("writer", "acl"), WRITERS)
@pytest.mark.parametrize("overwrite", [False, True], ids=["create", "replace"])
@pytest.mark.parametrize("stage", ["binding", "acl"])
def test_failed_published_check_preserves_new_object(publication, writer, acl, overwrite, stage):
    if overwrite:
        publication.names[publication.output] = OLD
    publication.fail_at = ("after", acl if stage == "acl" else stage, TEMP)
    with pytest.raises(paths.SensitivePathError) as error:
        writer(publication.output, TEXT, overwrite=overwrite)

    assert error.value.__cause__ is publication.failure
    assert publication.checks.count(publication.fail_at) == 1
    assert publication.renames == [(TEMP, publication.output, overwrite)]
    publication.delete.assert_not_called()
    publication.write.assert_called_once_with(TEMP, TEXT.encode())
    assert publication.names == {publication.output: TEMP}
    assert publication.content[TEMP] == TEXT.encode()
    publication.assert_closed()


@pytest.mark.parametrize("overwrite", [False, True], ids=["create", "replace"])
@pytest.mark.parametrize("interruption", ["interrupt", "collision-code", "return"])
def test_uncertain_native_outcome_is_never_cleaned_up(
    publication, monkeypatch, interruption, overwrite
):
    if overwrite:
        publication.names[publication.output] = OLD
    failure = (
        win.WindowsSensitiveFileError("sensitive_output_exists", "synthetic failure")
        if interruption == "collision-code"
        else KeyboardInterrupt()
    )

    class InterruptedResult:
        def __bool__(self):
            raise failure

    def interrupted_call(*args):
        # Commit in the fake kernel before Python can record the native result.
        assert publication.set_info(*args) == 1
        if interruption == "return":
            return InterruptedResult()
        raise failure

    monkeypatch.setattr(win, "_SetFileInformationByHandle", interrupted_call)
    expected = paths.SensitivePathError if interruption == "collision-code" else KeyboardInterrupt
    with pytest.raises(expected) as error:
        paths.atomic_write_private_text(publication.output, TEXT, overwrite=overwrite)

    if interruption == "collision-code":
        assert error.value.__cause__ is failure
    else:
        assert error.value is failure
    assert publication.renames == [(TEMP, publication.output, overwrite)]
    publication.delete.assert_not_called()
    assert publication.names == {publication.output: TEMP}
    publication.assert_closed()


@pytest.mark.parametrize("interrupted", [True, False], ids=["interrupt", "unspecified-failure"])
def test_unknown_outcome_with_no_visible_destination_leaves_handle_unmarked(
    publication, monkeypatch, interrupted
):
    def no_observed_publication(*args):
        if interrupted:
            raise KeyboardInterrupt
        ctypes.set_last_error(31)  # ERROR_GEN_FAILURE, without evidence of a collision.
        return 0

    native = Mock(side_effect=no_observed_publication)
    monkeypatch.setattr(win, "_SetFileInformationByHandle", native)
    expected = KeyboardInterrupt if interrupted else paths.SensitivePathError
    with pytest.raises(expected) as error:
        paths.atomic_write_private_text(publication.output, TEXT)

    if not interrupted:
        assert error.value.code == "sensitive_write_failed"
    native.assert_called_once()
    assert native.call_args.args[:2] == (TEMP, win._FILE_RENAME_INFO_CLASS)
    publication.delete.assert_not_called()
    assert publication.output not in publication.names
    assert list(publication.names.values()) == [TEMP]
    publication.assert_closed()


@pytest.mark.parametrize(("writer", "acl"), WRITERS)
@pytest.mark.parametrize("overwrite", [False, True], ids=["create", "replace"])
def test_success_requires_published_binding_and_acl(publication, writer, acl, overwrite):
    if overwrite:
        publication.names[publication.output] = OLD
    assert writer(publication.output, TEXT, overwrite=overwrite) is None

    assert publication.renames == [(TEMP, publication.output, overwrite)]
    assert set(publication.postchecks()) >= {
        ("parent", PARENT),
        ("binding", TEMP),
        ("regular", TEMP),
        (acl, TEMP),
        ("identity", TEMP),
    }
    publication.write.assert_called_once_with(TEMP, TEXT.encode())
    publication.delete.assert_not_called()
    assert publication.names == {publication.output: TEMP}
    assert publication.content[TEMP] == TEXT.encode()
    publication.assert_closed()
