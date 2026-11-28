import pytest
from pydantic import ValidationError as PydanticValidationError

from dfirworkbench.errors import ConflictError, NotFoundError, ValidationError


def test_create_and_list(wb):
    a = wb.create_investigation("Case A", "Alice", severity="critical")
    b = wb.create_investigation("Case B", "Bob")
    listed = wb.list_investigations()
    assert [i["id"] for i in listed] == [a["id"], b["id"]]
    assert listed[0]["severity"] == "critical" and listed[0]["status"] == "open"
    assert listed[0]["created_at"].endswith("Z")


def test_input_validation(wb):
    with pytest.raises(PydanticValidationError):
        wb.create_investigation("   ", "Alice")
    with pytest.raises(PydanticValidationError):
        wb.create_investigation("x" * 201, "Alice")
    with pytest.raises(ValueError):
        wb.create_investigation("Case", "Alice", severity="apocalyptic")


def test_get_unknown_and_malformed_id(wb):
    with pytest.raises(NotFoundError):
        wb.get_investigation("3f2b8c1e-9a4d-4b7e-8f00-123456789abc")
    with pytest.raises(ValidationError):
        wb.get_investigation("../../etc")


def test_closed_investigation_rejects_new_evidence(wb, investigation, make_file):
    wb.set_investigation_status(investigation["id"], "closed", "Lead")
    with pytest.raises(ConflictError):
        wb.add_evidence(investigation["id"], make_file(), "Analyst A")
    actions = [e["action"] for e in wb.audit_entries(investigation["id"])]
    assert actions == ["INVESTIGATION_CREATED", "INVESTIGATION_STATUS_CHANGED"]


def test_evidence_isolated_between_investigations(wb, make_file):
    a = wb.create_investigation("A", "x")
    b = wb.create_investigation("B", "y")
    wb.add_evidence(a["id"], make_file("a.txt", b"aaa"), "x")
    assert len(wb.list_evidence(a["id"])) == 1
    assert wb.list_evidence(b["id"]) == []
    assert wb.audit_entries(b["id"])[-1]["action"] == "INVESTIGATION_CREATED"
